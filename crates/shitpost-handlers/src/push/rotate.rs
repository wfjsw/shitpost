//! `event_push_summary` rotation — Synapse
//! `storage/databases/main/event_push_actions.py:_rotate_notifs`.
//!
//! RESOLVED.md `background-workers` places "rotate_notifs / event_push_summary
//! rotation" in the push binary: a thin loop over the durable SQL cursors
//! (the `event_push_summary_stream_ordering` and
//! `event_push_summary_last_receipt_stream_id` singleton rows), guarded by a
//! `worker_locks` advisory lease so two processes do not rotate at once.
//!
//! Each sweep does what Synapse's `looping_call(…, 30s)` does, in order:
//!
//! 1. fold new local read receipts into the summaries until caught up
//!    (`handle_new_receipt_rows_for_notifs` — deletes the now-redundant
//!    `event_push_actions` rows and re-stamps `last_receipt_stream_ordering`);
//! 2. rotate `event_push_actions` into `event_push_summary` until caught up
//!    (`rotate_notifs_txn`);
//! 3. delete the non-highlight actions that rotation has already summarised
//!    (`remove_old_push_actions_that_have_rotated`).
//!
//! The timer only pokes the loop — correctness lives in the cursors, so a
//! missed tick (or a killed process) costs latency, never data.

use std::time::Duration;

use shitpost_data::repo;
use shitpost_data::sea_orm::{DbErr, TransactionTrait};

use crate::Ctx;
use crate::auth::login as credentials;
use std::sync::Arc;

/// Synapse's rotation period (`looping_call(self._rotate_notifs, 30s)`).
pub const ROTATE_INTERVAL: Duration = Duration::from_secs(30);

/// Synapse's `_handle_new_receipts_for_notifs_txn` batch size.
const RECEIPT_BATCH: i64 = 100;

const LOCK_NAME: &str = "rotate_notifs";

/// The loop: sleep, sweep, repeat. Started from the push binary's `main()`.
pub async fn run(ctx: Arc<Ctx>) {
    loop {
        tokio::time::sleep(ROTATE_INTERVAL).await;
        if let Err(error) = run_once(&ctx).await {
            tracing::warn!("rotate_notifs sweep failed: {error}");
        }
    }
}

/// One sweep (Synapse `_rotate_notifs`).
pub async fn run_once(ctx: &Ctx) -> Result<(), DbErr> {
    // One rotation at a time, per Synapse's `_doing_notif_rotation` flag but
    // cross-process: a `worker_locks` lease (advisory; the singleton rows are
    // the real mutex — see `take_summary_lock`).
    let instance = format!("rotate-notifs:{}", std::process::id());
    let token = credentials::random_token(&ctx.database, 16).await?;
    let acquired = {
        let txn = ctx.database.begin().await?;
        let acquired = repo::streams::worker_locks::try_acquire_lock(
            &txn,
            LOCK_NAME,
            "",
            &instance,
            &token,
            repo::auth::now_ms(),
        )
        .await?;
        txn.commit().await?;
        acquired
    };
    if !acquired {
        // Another process is rotating. Not an error.
        return Ok(());
    }

    let result = sweep(ctx).await;

    if let Ok(txn) = ctx.database.begin().await {
        let _ = repo::streams::worker_locks::release_lock(&txn, LOCK_NAME, "", &token).await;
        let _ = txn.commit().await;
    }
    result
}

async fn sweep(ctx: &Ctx) -> Result<(), DbErr> {
    let server_name = ctx.config.server_name.as_str().to_owned();

    // 1. Fold new receipts, in `RECEIPT_BATCH` batches (Synapse loops
    //    `_handle_new_receipts_for_notifs_txn` until it reports caught up).
    loop {
        let cursor = repo::push::get_last_receipt_stream_id(&ctx.database).await?;
        let max_receipt = repo::ephemeral::get_max_receipt_stream_id(&ctx.database).await?;
        let rows = repo::push::get_new_receipt_rows_for_notifs(
            &ctx.database,
            &server_name,
            cursor,
            max_receipt,
            RECEIPT_BATCH,
        )
        .await?;
        if rows.is_empty() {
            break;
        }
        // Synapse: when the batch filled up, continue from the last receipt it
        // actually processed; otherwise the whole window is done.
        let batch_len = rows.len() as i64;
        let new_cursor = if batch_len >= RECEIPT_BATCH {
            rows[rows.len() - 1].stream_id
        } else {
            max_receipt
        };
        let caught_up =
            repo::push::handle_new_receipt_rows_for_notifs(&ctx.database, new_cursor, &rows)
                .await?;
        if caught_up {
            break;
        }
    }

    // 2. Rotate, batch by batch (Synapse's `_rotate_count = 10000` cap per
    //    transaction is inside `rotate_notifs_txn`).
    loop {
        if repo::push::rotate_notifs_txn(&ctx.database).await? {
            break;
        }
    }

    // 3. Drop the summarised rows (Synapse
    //    `_remove_old_push_actions_that_have_rotated`: everything older than a
    //    day that has already been rotated).
    let rotated_upto = repo::push::get_summary_rotated_upto(&ctx.database).await?;
    let day_ago = repo::auth::now_ms() - 24 * 60 * 60 * 1000;
    let day_ago_stream_ordering =
        repo::push::find_first_stream_ordering_after_ts(&ctx.database, day_ago).await?;
    repo::push::remove_old_push_actions_that_have_rotated(
        &ctx.database,
        rotated_upto.min(day_ago_stream_ordering),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, TransactionTrait};

    use super::*;

    async fn test_ctx() -> Ctx {
        let mut opt = ConnectOptions::new("sqlite::memory:".to_owned());
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect");
        for sql in [
            include_str!("../../../shitpost-data/src/migrations/0000-reserved.sql"),
            include_str!("../../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../../shitpost-data/src/migrations/0300_devices.sql"),
            include_str!("../../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../../shitpost-data/src/migrations/0500_events.sql"),
            include_str!("../../../shitpost-data/src/migrations/2500_delayed_events.sql"),
            include_str!("../../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
            include_str!("../../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../../shitpost-data/src/migrations/3000_state_dags.sql"),
            include_str!("../../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../../shitpost-data/src/migrations/0800_ephemeral.sql"),
            include_str!("../../../shitpost-data/src/migrations/0900_account_data.sql"),
            include_str!("../../../shitpost-data/src/migrations/1000_to_device.sql"),
            include_str!("../../../shitpost-data/src/migrations/1100_keys.sql"),
            include_str!("../../../shitpost-data/src/migrations/1200_media.sql"),
            include_str!("../../../shitpost-data/src/migrations/1300_push.sql"),
            include_str!("../../../shitpost-data/src/migrations/1400_directory.sql"),
            include_str!("../../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
            include_str!("../../../shitpost-data/src/migrations/1600_moderation.sql"),
            include_str!("../../../shitpost-data/src/migrations/1700_threads.sql"),
            include_str!("../../../shitpost-data/src/migrations/1800_sticky.sql"),
        ] {
            let stripped: String = sql
                .lines()
                .map(|line| match line.find("--") {
                    Some(idx) => &line[..idx],
                    None => line,
                })
                .collect::<Vec<_>>()
                .join("\n");
            for statement in stripped.split(';') {
                let statement = statement.trim();
                if statement.is_empty() {
                    continue;
                }
                db.execute_unprepared(statement)
                    .await
                    .unwrap_or_else(|err| panic!("statement failed: {err}: {statement}"));
            }
        }
        let config = shitpost_core::Config {
            public_base_url: None,
            ldap: shitpost_core::config::LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            idp: IdpConfig::default(),
            threepid: ThreepidConfig::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: MediaConfig::default(),
            registration: RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: false,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: Duration::from_secs(24 * 60 * 60),
            },
            turn: Box::new(TurnConfig::default()),
            ephemeral: EphemeralConfig {
                typing_timeout: Duration::from_secs(2 * 60),
                presence_timeout: Duration::from_secs(60),
            },

            ..Default::default()
        };
        Ctx::new(config, db).await.unwrap()
    }

    #[tokio::test]
    async fn sweep_rotates_summaries_and_folds_receipts() {
        let ctx = test_ctx().await;
        let db = &ctx.database;
        // One summarised-ready action for bob, one past his read receipt.
        db.execute_unprepared(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, sender, stream_ordering)              VALUES (1, '$e1', 'm.room.message', '!r:example.org', '@alice:example.org', 10)",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, sender, stream_ordering)              VALUES (2, '$e2', 'm.room.message', '!r:example.org', '@alice:example.org', 11)",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO event_push_actions              (room_id, event_id, user_id, actions, stream_ordering, topological_ordering, notif, highlight, unread, thread_id)              VALUES ('!r:example.org', '$e1', '@bob:example.org', '', 10, 1, 1, 0, 1, 'main')",
        )
        .await
        .unwrap();
        let txn = db.begin().await.unwrap();
        repo::push::add_push_actions_to_staging(
            &txn,
            "$e2",
            &[(
                "@bob:example.org".to_owned(),
                vec![serde_json::json!("notify")],
                true,
            )],
            true,
            "main",
            1,
        )
        .await
        .unwrap();
        repo::push::flush_staging_txn(&txn, "!r:example.org", "$e2", 11, 2)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // One sweep: rotation folds both rows into the summary.
        run_once(&ctx).await.unwrap();

        let counts = repo::push::get_unread_event_push_actions_by_room_for_user(
            db,
            "@bob:example.org",
            "!r:example.org",
        )
        .await
        .unwrap();
        assert_eq!(counts.notify_count, 2, "both rows summarised");
        assert_eq!(counts.unread_count, 2);
        // The rotated rows are gone from `event_push_actions`.
        let rows = db
            .query_all_raw(shitpost_data::sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT event_id FROM event_push_actions".to_owned(),
            ))
            .await
            .unwrap();
        assert!(rows.is_empty(), "rotated rows must be deleted: {rows:?}");
    }
}
