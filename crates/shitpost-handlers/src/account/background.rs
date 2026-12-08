//! The account binary's long-lived loops.
//!
//! Synapse `handlers/deactivate_account.py:DeactivateAccountHandler._user_parter_loop`
//! (+ `_part_user`): `users_pending_deactivation` is a durable queue of
//! deactivated users still joined to rooms; this module drains it, parting
//! each user from every room they are still in. The matching placement is
//! `docs/design/RESOLVED.md` background-workers: "user-parter
//! (`users_pending_deactivation`) + account_validity mailer -> account
//! (`handlers/src/account/background.rs`)", started from
//! `operations/client-server/account/src/main.rs`.
//!
//! The stateless contract applies to loops as well as handlers. This is a
//! durable SQL cursor (the queue row) plus a `worker_locks` advisory lease
//! (`repo::streams::worker_locks`, Synapse's two-minute `ReplicationLocks`
//! semantics) so several account processes may run the loop without
//! duplicating work. Losing the lease is a scheduling hiccup, never a
//! correctness failure: the queue row is only deleted after the parting
//! commits, so a killed process's work is retried by whoever holds the lease
//! next. There is no in-process map, no correctness-bearing timer, and no
//! stream id allocated from process memory.
//!
//! The account-validity mailer half of this placement is a network seam
//! (outbound email — `docs/design/RESOLVED.md` network-seams) and is not
//! implemented here.

use std::time::Duration;

use shitpost_core::{ApiError, Result};
use shitpost_data::DatabaseConnection;
use shitpost_data::repo::{accounts, rooms, streams};
use shitpost_data::sea_orm::TransactionTrait;

use crate::Ctx;

use super::force_leave_rooms;

/// How often a loop without a Redis wake checks the queue. Latency, not
/// correctness: the queue is durable and a missed interval just delays the
/// parting.
const POLL_INTERVAL: Duration = Duration::from_secs(15);

/// The `worker_locks` advisory lease this loop holds while draining.
const LOCK_NAME: &str = "user_parter";
const LOCK_KEY: &str = "";

/// Run the user-parter loop until the process is killed.
///
/// Never returns except on a programming fault; per-pass failures are logged
/// and retried after [`POLL_INTERVAL`]. Each pass also warns accounts that are
/// about to expire, through their server notices room.
pub async fn run(ctx: Ctx) {
    let instance_name = instance_name();
    tracing::info!(instance = %instance_name, "user parter starting");
    loop {
        match drain_pending_deactivations(&ctx.database, &instance_name).await {
            Ok(0) => {}
            Ok(parted) => tracing::info!(parted, "user parter finished a pass"),
            Err(error) => {
                tracing::warn!(%error, "user parter pass failed; will retry");
            }
        }
        match send_expiry_notices(&ctx).await {
            Ok(0) => {}
            Ok(sent) => tracing::info!(sent, "account expiry notices sent"),
            Err(error) => {
                tracing::warn!(%error, "account expiry notices failed; will retry");
            }
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Synapse account-validity mailer: warn each account expiring inside the
/// renewal window once (the `email_sent` flag makes it idempotent).
pub(super) async fn send_expiry_notices(ctx: &Ctx) -> Result<usize> {
    let mut sent = 0;
    for (user_id, _expires_at) in accounts::get_users_expiring_soon(&ctx.database).await? {
        match super::send_server_notice(
            ctx,
            &user_id,
            "Your account is about to expire. Renew it to keep it active.",
        )
        .await
        {
            Ok(()) => {
                accounts::set_renewal_mail_status(&ctx.database, &user_id, true).await?;
                sent += 1;
            }
            Err(error) => {
                // Leave `email_sent` false so the next pass retries.
                tracing::warn!(%user_id, %error, "server notices: expiry");
            }
        }
    }
    Ok(sent)
}

/// One drain pass: hold the advisory lease, part every queued user, release.
/// Returns how many users were parted (0 when the lease is someone else's or
/// the queue is empty).
pub async fn drain_pending_deactivations(
    database: &DatabaseConnection,
    instance_name: &str,
) -> Result<usize> {
    let token = lock_token();
    let now = now_ms();
    let txn = database.begin().await.map_err(db_err)?;
    let acquired = streams::worker_locks::try_acquire_lock(
        &txn,
        LOCK_NAME,
        LOCK_KEY,
        instance_name,
        &token,
        now,
    )
    .await
    .map_err(db_err)?;
    txn.commit().await.map_err(db_err)?;
    if !acquired {
        return Ok(0);
    }

    // The lease is advisory; a takeover mid-pass is safe because each user's
    // parting is idempotent and the queue row is deleted only after it.
    let result = drain_queue(database, instance_name, &token).await;

    let txn = database.begin().await.map_err(db_err)?;
    let _ = streams::worker_locks::release_lock(&txn, LOCK_NAME, LOCK_KEY, &token)
        .await
        .map_err(db_err);
    txn.commit().await.map_err(db_err)?;
    result
}

async fn drain_queue(
    database: &DatabaseConnection,
    instance_name: &str,
    token: &str,
) -> Result<usize> {
    let mut parted = 0;
    while let Some(user_id) = accounts::get_user_pending_deactivation(database).await? {
        // Re-check the lease between users (Synapse `Lock.is_still_valid`):
        // if another process stole it, stop and let them finish the queue.
        if !streams::worker_locks::is_lock_still_valid(database, LOCK_NAME, LOCK_KEY, token)
            .await
            .map_err(db_err)?
        {
            tracing::info!(%instance_name, "user parter lost its lease mid-pass");
            break;
        }
        part_user(database, &user_id).await?;
        // Only now is the work done: delete every matching row (Synapse's
        // `del_user_pending_deactivation` deletes all, duplicates included).
        accounts::del_user_pending_deactivation(database, &user_id).await?;
        parted += 1;
        tracing::info!(user = %user_id, "user parter parted a deactivated user");
    }
    Ok(parted)
}

/// Synapse `DeactivateAccountHandler._part_user`: cause `user_id` to leave
/// every room they are still in.
///
/// Joined rooms are the parter's own share of the deactivation work — pending
/// invites and knocks were already rejected synchronously by
/// `apply_account_deactivation`. The invited/knocked sets are walked here as
/// well so a crash between the synchronous reject and this loop cannot strand
/// a membership row. The leave itself is [`force_leave_rooms`]: the durable
/// membership outcome, with the `m.room.member` event write riding the
/// event-persist seam (see that helper's docs).
///
/// Synapse also redacts the user's membership events when the account was
/// erased; that is an event write on the same seam and is not duplicated here.
async fn part_user(database: &DatabaseConnection, user_id: &str) -> Result<()> {
    let mut room_ids: Vec<String> = rooms::get_rooms_for_user(database, user_id)
        .await
        .map_err(db_err)?
        .into_iter()
        .collect();
    room_ids.extend(
        rooms::get_invited_rooms_for_local_user(database, user_id)
            .await
            .map_err(db_err)?
            .into_iter()
            .chain(
                rooms::get_knocked_at_rooms_for_local_user(database, user_id)
                    .await
                    .map_err(db_err)?,
            ),
    );
    room_ids.sort();
    room_ids.dedup();
    if room_ids.is_empty() {
        return Ok(());
    }
    force_leave_rooms(database, user_id, &room_ids).await
}

/// The instance name the advisory lease is taken under. Stable across
/// restarts of one process so a restarted parter can reclaim its own lease
/// immediately (Synapse's worker name); overridable per deployment.
fn instance_name() -> String {
    std::env::var("SHITPOST_INSTANCE_NAME").unwrap_or_else(|_| "account".to_owned())
}

/// A fresh lease token: 8 random bytes as hex. `getrandom` is already a
/// dependency (the access-token mint uses it).
fn lock_token() -> String {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        // A time-derived token still disambiguates concurrent holders well
        // enough for an advisory lease; the random source refusing to work is
        // a broken machine, not a reason to stop parting users.
        return format!("t{}", now_ms());
    }
    let mut token = String::with_capacity(16);
    for byte in bytes {
        token.push_str(&format!("{byte:02x}"));
    }
    token
}

fn db_err(error: impl std::fmt::Display) -> ApiError {
    ApiError::internal_error(format!("database error: {error}"))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
