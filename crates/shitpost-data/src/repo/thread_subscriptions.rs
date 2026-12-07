//! Repository free functions for the `thread_subscriptions` domain (MSC4306).
//!
//! One table: [`crate::entity::thread_subscriptions`]. Per local user, per
//! room, per thread root. State is `subscribed` (manual or automatic) or an
//! unsubscribed tombstone; the default (no row) is unsubscribed.
//!
//! Manual subscriptions beat automatic ones: an automatic request never
//! downgrades or replaces a manual subscription, while a manual request
//! upgrades an automatic one in place. An automatic request after an
//! unsubscription is accepted only when its cause event is strictly newer
//! (by `(topological_ordering, stream_ordering)`) than the unsubscription
//! snapshot; otherwise it is skipped so a client that re-reads a mention on
//! every sync does not retrigger the subscription forever.
//!
//! Every actual change allocates a `thread_subscriptions_sequence` id inside
//! the caller's transaction and advances the row's `stream_id`; no-op writes
//! allocate none. This is the stream the `/sync` `thread_subscriptions_key`
//! token is minted from.
//!
//! Nothing here federates: subscription state is local to this homeserver.
//!
//! Portability: raw SQL so the `ON CONFLICT` target is the natural key on
//! every backend; the caller's transaction is the serialization point.

use std::collections::HashMap;

use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseTransaction, DbErr, Statement, Value};
use shitpost_core::Result;

/// The `/sync` stream name (Synapse `StreamKeyType.THREAD_SUBSCRIPTIONS`).
pub const STREAM: &str = "thread_subscriptions";

/// The `stream_sequences` allocator row that backs [`STREAM`].
pub const STREAM_SEQUENCE: &str = "thread_subscriptions_sequence";

fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<Value>) -> Statement {
    crate::repo::sql_stmt(db.get_database_backend(), sql, values)
}

/// An automatic subscription's cause event, with the ordering used to compare
/// it against the unsubscription tombstone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutomaticCause {
    pub event_id: String,
    pub topological_ordering: i64,
    pub stream_ordering: i64,
}

/// What [`put`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutOutcome {
    /// A new row was written (subscribe, upgrade, or accepted automatic
    /// resubscription).
    Changed,
    /// The requested state already held; nothing was written.
    Unchanged,
    /// An automatic request whose cause is not newer than the tombstone.
    Conflict,
}

/// One stored subscription state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subscription {
    /// `true` when subscribed.
    pub subscribed: bool,
    /// `true` when the subscription was made automatically.
    pub automatic: bool,
}

/// The current subscription state, or `None` when unsubscribed / no row.
pub async fn get_subscription<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    room_id: &str,
    thread_id: &str,
) -> Result<Option<Subscription>, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT subscribed, automatic FROM thread_subscriptions
             WHERE user_id = ? AND room_id = ? AND thread_id = ?",
            vec![v(user_id), v(room_id), v(thread_id)],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let subscribed: i32 = row.try_get_by_index(0)?;
    let automatic: i32 = row.try_get_by_index(1)?;
    Ok((subscribed != 0).then_some(Subscription {
        subscribed: true,
        automatic: automatic != 0,
    }))
}

/// Subscription state (`true` = subscribed, whatever the mode) for every one
/// of `user_ids` that has a live subscription. Used once per event by the bulk
/// push evaluator.
pub async fn subscribed_users<C: ConnectionTrait>(
    db: &C,
    room_id: &str,
    thread_id: &str,
    user_ids: &[String],
) -> Result<HashMap<String, bool>, DbErr> {
    let mut out = HashMap::new();
    if user_ids.is_empty() {
        return Ok(out);
    }
    for chunk in user_ids.chunks(1000) {
        let marks = vec!["?"; chunk.len()].join(", ");
        let mut args: Vec<Value> = vec![v(room_id), v(thread_id)];
        args.extend(chunk.iter().map(|user_id| v(user_id)));
        let rows = db
            .query_all_raw(stmt(
                db,
                &format!(
                    "SELECT user_id FROM thread_subscriptions
                     WHERE room_id = ? AND thread_id = ? AND subscribed = 1
                       AND user_id IN ({marks})"
                ),
                args,
            ))
            .await?;
        for row in rows {
            out.insert(row.try_get_by_index(0)?, true);
        }
    }
    Ok(out)
}

/// Highest `thread_subscriptions` stream id allocated so far (the token
/// frontier). 0 when the stream never moved.
pub async fn current_token<C: ConnectionTrait>(db: &C) -> Result<i64, DbErr> {
    crate::repo::streams::stream_id_alloc::get_max_allocated(db, STREAM_SEQUENCE).await
}

/// The thread tip ordering, used as the unsubscription snapshot.
async fn thread_ordering(
    txn: &DatabaseTransaction,
    room_id: &str,
    thread_id: &str,
) -> Result<(i64, i64), DbErr> {
    let row = txn
        .query_one_raw(stmt(
            txn,
            "SELECT topological_ordering, stream_ordering FROM threads
             WHERE room_id = ? AND thread_id = ?",
            vec![v(room_id), v(thread_id)],
        ))
        .await?;
    match row {
        Some(row) => Ok((row.try_get_by_index(0)?, row.try_get_by_index(1)?)),
        None => Ok((0, 0)),
    }
}

/// Allocate one `thread_subscriptions` stream id.
async fn next_stream_id(txn: &DatabaseTransaction) -> Result<i64, DbErr> {
    let ids =
        crate::repo::streams::stream_id_alloc::allocate_stream_ids(txn, STREAM_SEQUENCE, 1).await?;
    ids.first()
        .copied()
        .ok_or_else(|| DbErr::Custom("thread_subscriptions stream id".to_owned()))
}

async fn lock_row(
    txn: &DatabaseTransaction,
    user_id: &str,
    room_id: &str,
    thread_id: &str,
) -> Result<Option<(i32, i32, Option<i64>, Option<i64>)>, DbErr> {
    let for_update = matches!(
        txn.get_database_backend(),
        DatabaseBackend::Postgres | DatabaseBackend::MySql
    );
    let sql = if for_update {
        "SELECT subscribed, automatic, unsubscribed_at_topological_ordering,
                unsubscribed_at_stream_ordering
         FROM thread_subscriptions
         WHERE user_id = ? AND room_id = ? AND thread_id = ? FOR UPDATE"
    } else {
        "SELECT subscribed, automatic, unsubscribed_at_topological_ordering,
                unsubscribed_at_stream_ordering
         FROM thread_subscriptions
         WHERE user_id = ? AND room_id = ? AND thread_id = ?"
    };
    let row = txn
        .query_one_raw(stmt(txn, sql, vec![v(user_id), v(room_id), v(thread_id)]))
        .await?;
    row.map(|row| {
        Ok((
            row.try_get_by_index(0)?,
            row.try_get_by_index(1)?,
            row.try_get_by_index(2)?,
            row.try_get_by_index(3)?,
        ))
    })
    .transpose()
}

/// Subscribe `user_id` to the thread. `cause` absent means a manual
/// subscription; present means an automatic one. See the module docs for the
/// state machine.
pub async fn put(
    txn: &DatabaseTransaction,
    user_id: &str,
    room_id: &str,
    thread_id: &str,
    cause: Option<&AutomaticCause>,
) -> Result<PutOutcome, DbErr> {
    let now = crate::repo::auth::now_ms();
    match lock_row(txn, user_id, room_id, thread_id).await? {
        None => {
            let stream_id = next_stream_id(txn).await?;
            txn.execute_raw(stmt(
                txn,
                "INSERT INTO thread_subscriptions
                     (stream_id, room_id, thread_id, user_id, subscribed, automatic,
                      automatic_cause, unsubscribed_at_stream_ordering,
                      unsubscribed_at_topological_ordering, updated_ts)
                 VALUES (?, ?, ?, ?, 1, ?, ?, NULL, NULL, ?)
                 ON CONFLICT (room_id, thread_id, user_id) DO UPDATE SET
                   stream_id = excluded.stream_id,
                   subscribed = 1,
                   automatic = CASE
                     WHEN thread_subscriptions.automatic = 1 AND excluded.automatic = 0 THEN 0
                     ELSE thread_subscriptions.automatic END,
                   automatic_cause = CASE
                     WHEN thread_subscriptions.automatic = 1 AND excluded.automatic = 0 THEN NULL
                     ELSE thread_subscriptions.automatic_cause END,
                   unsubscribed_at_stream_ordering = NULL,
                   unsubscribed_at_topological_ordering = NULL,
                   updated_ts = excluded.updated_ts",
                vec![
                    Value::from(stream_id),
                    v(room_id),
                    v(thread_id),
                    v(user_id),
                    Value::from(i32::from(cause.is_some())),
                    opt_v(cause.map(|cause| cause.event_id.as_str())),
                    Value::from(now),
                ],
            ))
            .await?;
            Ok(PutOutcome::Changed)
        }
        Some((subscribed, automatic, _, _)) if subscribed != 0 => {
            // An automatic request leaves either subscribed state alone; a
            // manual request upgrades automatic to manual and is a no-op for
            // an existing manual subscription.
            if cause.is_some() || automatic == 0 {
                return Ok(PutOutcome::Unchanged);
            }
            let stream_id = next_stream_id(txn).await?;
            txn.execute_raw(stmt(
                txn,
                "UPDATE thread_subscriptions
                 SET stream_id = ?, subscribed = 1, automatic = 0, automatic_cause = NULL,
                     unsubscribed_at_stream_ordering = NULL,
                     unsubscribed_at_topological_ordering = NULL, updated_ts = ?
                 WHERE user_id = ? AND room_id = ? AND thread_id = ?",
                vec![
                    Value::from(stream_id),
                    Value::from(now),
                    v(user_id),
                    v(room_id),
                    v(thread_id),
                ],
            ))
            .await?;
            Ok(PutOutcome::Changed)
        }
        Some((_, _, unsub_topo, unsub_stream)) => {
            let automatic_cause = match cause {
                None => None,
                Some(cause) => {
                    let newer = (cause.topological_ordering, cause.stream_ordering)
                        > (unsub_topo.unwrap_or(0), unsub_stream.unwrap_or(0));
                    if !newer {
                        return Ok(PutOutcome::Conflict);
                    }
                    Some(cause)
                }
            };
            let stream_id = next_stream_id(txn).await?;
            txn.execute_raw(stmt(
                txn,
                "UPDATE thread_subscriptions
                 SET stream_id = ?, subscribed = 1, automatic = ?, automatic_cause = ?,
                     unsubscribed_at_stream_ordering = NULL,
                     unsubscribed_at_topological_ordering = NULL, updated_ts = ?
                 WHERE user_id = ? AND room_id = ? AND thread_id = ?",
                vec![
                    Value::from(stream_id),
                    Value::from(i32::from(automatic_cause.is_some())),
                    opt_v(automatic_cause.map(|cause| cause.event_id.as_str())),
                    Value::from(now),
                    v(user_id),
                    v(room_id),
                    v(thread_id),
                ],
            ))
            .await?;
            Ok(PutOutcome::Changed)
        }
    }
}

/// Unsubscribe. Idempotent: an absent or already-unsubscribed row writes
/// nothing. Returns whether the state changed.
pub async fn delete(
    txn: &DatabaseTransaction,
    user_id: &str,
    room_id: &str,
    thread_id: &str,
) -> Result<bool, DbErr> {
    let Some((subscribed, _, _, _)) = lock_row(txn, user_id, room_id, thread_id).await? else {
        return Ok(false);
    };
    if subscribed == 0 {
        return Ok(false);
    }
    let (topological_ordering, stream_ordering) = thread_ordering(txn, room_id, thread_id).await?;
    let stream_id = next_stream_id(txn).await?;
    txn.execute_raw(stmt(
        txn,
        "UPDATE thread_subscriptions
         SET stream_id = ?, subscribed = 0, automatic = 0, automatic_cause = NULL,
             unsubscribed_at_stream_ordering = ?,
             unsubscribed_at_topological_ordering = ?, updated_ts = ?
         WHERE user_id = ? AND room_id = ? AND thread_id = ?",
        vec![
            Value::from(stream_id),
            Value::from(stream_ordering),
            Value::from(topological_ordering),
            Value::from(crate::repo::auth::now_ms()),
            v(user_id),
            v(room_id),
            v(thread_id),
        ],
    ))
    .await?;
    Ok(true)
}

fn v(value: &str) -> Value {
    Value::from(value.to_owned())
}

fn opt_v(value: Option<&str>) -> Value {
    match value {
        Some(value) => Value::from(value.to_owned()),
        None => Value::String(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{
        ConnectOptions, ConnectionTrait, Database, DatabaseConnection, TransactionTrait,
    };

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:".to_owned());
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect");
        for sql in [
            include_str!("../migrations/0700_streams.sql"),
            include_str!("../migrations/1700_threads.sql"),
            include_str!("../migrations/2700_thread_subscriptions.sql"),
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
                if !statement.is_empty() {
                    db.execute_unprepared(statement).await.expect("migration");
                }
            }
        }
        db
    }

    fn cause(event: &str, topo: i64, stream: i64) -> AutomaticCause {
        AutomaticCause {
            event_id: event.to_owned(),
            topological_ordering: topo,
            stream_ordering: stream,
        }
    }

    async fn tip(db: &DatabaseConnection, topo: i64, stream: i64) {
        db.execute_unprepared(&format!(
            "INSERT INTO threads (room_id, thread_id, latest_event_id, topological_ordering, \
             stream_ordering) VALUES ('!r:test', '$root', '$tip', {topo}, {stream})"
        ))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn manual_beats_automatic_and_never_downgrades() {
        let db = test_db().await;
        assert_eq!(
            get_subscription(&db, "@u:test", "!r:test", "$root")
                .await
                .unwrap(),
            None
        );

        // First write is automatic.
        let txn = db.begin().await.unwrap();
        assert_eq!(
            put(
                &txn,
                "@u:test",
                "!r:test",
                "$root",
                Some(&cause("$e1", 1, 1))
            )
            .await
            .unwrap(),
            PutOutcome::Changed
        );
        txn.commit().await.unwrap();
        let state = get_subscription(&db, "@u:test", "!r:test", "$root")
            .await
            .unwrap()
            .unwrap();
        assert!(state.subscribed && state.automatic);

        // An automatic request leaves it alone.
        let txn = db.begin().await.unwrap();
        assert_eq!(
            put(
                &txn,
                "@u:test",
                "!r:test",
                "$root",
                Some(&cause("$e2", 2, 2))
            )
            .await
            .unwrap(),
            PutOutcome::Unchanged
        );
        txn.commit().await.unwrap();
        let state = get_subscription(&db, "@u:test", "!r:test", "$root")
            .await
            .unwrap()
            .unwrap();
        assert!(state.automatic);

        // A manual request upgrades in place.
        let txn = db.begin().await.unwrap();
        assert_eq!(
            put(&txn, "@u:test", "!r:test", "$root", None)
                .await
                .unwrap(),
            PutOutcome::Changed
        );
        txn.commit().await.unwrap();
        let state = get_subscription(&db, "@u:test", "!r:test", "$root")
            .await
            .unwrap()
            .unwrap();
        assert!(!state.automatic);

        // A later automatic request cannot downgrade manual.
        let txn = db.begin().await.unwrap();
        assert_eq!(
            put(
                &txn,
                "@u:test",
                "!r:test",
                "$root",
                Some(&cause("$e3", 3, 3))
            )
            .await
            .unwrap(),
            PutOutcome::Unchanged
        );
        txn.commit().await.unwrap();
        assert!(
            !get_subscription(&db, "@u:test", "!r:test", "$root")
                .await
                .unwrap()
                .unwrap()
                .automatic
        );
    }

    #[tokio::test]
    async fn unsubscribe_is_idempotent_and_only_changes_once() {
        let db = test_db().await;
        tip(&db, 10, 10).await;
        let txn = db.begin().await.unwrap();
        put(&txn, "@u:test", "!r:test", "$root", None)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let txn = db.begin().await.unwrap();
        assert!(delete(&txn, "@u:test", "!r:test", "$root").await.unwrap());
        txn.commit().await.unwrap();
        assert_eq!(
            get_subscription(&db, "@u:test", "!r:test", "$root")
                .await
                .unwrap(),
            None
        );

        let txn = db.begin().await.unwrap();
        assert!(!delete(&txn, "@u:test", "!r:test", "$root").await.unwrap());
        txn.commit().await.unwrap();
        // A never-subscribed user is also a no-op.
        let txn = db.begin().await.unwrap();
        assert!(!delete(&txn, "@v:test", "!r:test", "$root").await.unwrap());
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn stale_automatic_resubscription_conflicts_but_newer_wins() {
        let db = test_db().await;
        tip(&db, 10, 10).await;
        let txn = db.begin().await.unwrap();
        put(&txn, "@u:test", "!r:test", "$root", None)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let txn = db.begin().await.unwrap();
        delete(&txn, "@u:test", "!r:test", "$root").await.unwrap();
        txn.commit().await.unwrap();
        let after_unsubscribe = current_token(&db).await.unwrap();

        // Same or older than the tombstone ordering: 409, still unsubscribed.
        let txn = db.begin().await.unwrap();
        assert_eq!(
            put(
                &txn,
                "@u:test",
                "!r:test",
                "$root",
                Some(&cause("$old", 10, 10))
            )
            .await
            .unwrap(),
            PutOutcome::Conflict
        );
        txn.commit().await.unwrap();
        assert_eq!(
            get_subscription(&db, "@u:test", "!r:test", "$root")
                .await
                .unwrap(),
            None
        );
        assert_eq!(current_token(&db).await.unwrap(), after_unsubscribe);

        // Newer cause orderings are accepted and mark the row automatic.
        let txn = db.begin().await.unwrap();
        assert_eq!(
            put(
                &txn,
                "@u:test",
                "!r:test",
                "$root",
                Some(&cause("$new", 11, 11))
            )
            .await
            .unwrap(),
            PutOutcome::Changed
        );
        txn.commit().await.unwrap();
        let state = get_subscription(&db, "@u:test", "!r:test", "$root")
            .await
            .unwrap()
            .unwrap();
        assert!(state.subscribed && state.automatic);

        // A manual resubscription never conflicts.
        let txn = db.begin().await.unwrap();
        delete(&txn, "@u:test", "!r:test", "$root").await.unwrap();
        txn.commit().await.unwrap();
        let txn = db.begin().await.unwrap();
        assert_eq!(
            put(&txn, "@u:test", "!r:test", "$root", None)
                .await
                .unwrap(),
            PutOutcome::Changed
        );
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn no_op_writes_allocate_no_stream_id() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        put(&txn, "@u:test", "!r:test", "$root", None)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let token = current_token(&db).await.unwrap();
        assert_eq!(token, 1);

        let txn = db.begin().await.unwrap();
        assert_eq!(
            put(&txn, "@u:test", "!r:test", "$root", None)
                .await
                .unwrap(),
            PutOutcome::Unchanged
        );
        txn.commit().await.unwrap();
        assert_eq!(current_token(&db).await.unwrap(), token);
    }

    #[tokio::test]
    async fn subscribed_users_lists_only_live_subscriptions() {
        let db = test_db().await;
        for (user, automatic) in [("@a:test", false), ("@b:test", true)] {
            let cause = cause("$cause", 1, 1);
            let txn = db.begin().await.unwrap();
            put(&txn, user, "!r:test", "$root", automatic.then_some(&cause))
                .await
                .unwrap();
            txn.commit().await.unwrap();
        }
        let txn = db.begin().await.unwrap();
        put(&txn, "@c:test", "!r:test", "$root", None)
            .await
            .unwrap();
        delete(&txn, "@c:test", "!r:test", "$root").await.unwrap();
        txn.commit().await.unwrap();

        let users = vec![
            "@a:test".to_owned(),
            "@b:test".to_owned(),
            "@c:test".to_owned(),
            "@d:test".to_owned(),
        ];
        let subscribed = subscribed_users(&db, "!r:test", "$root", &users)
            .await
            .unwrap();
        assert_eq!(subscribed.get("@a:test"), Some(&true));
        assert_eq!(subscribed.get("@b:test"), Some(&true));
        assert!(!subscribed.contains_key("@c:test"));
        assert!(!subscribed.contains_key("@d:test"));
    }
}
