//! Repository free functions for the `threads` domain.
//!
//! One table: [`crate::entity::threads`] — the per-room thread tip index.
//! One row per thread root (`thread_id`), holding the latest reply and its
//! (topological_ordering, stream_ordering). Written on m.thread relation
//! persist and repaired/deleted on redaction of thread replies. Read by
//! GET /rooms/{roomId}/threads (recency ordering + pagination).
//!
//! Synapse sources ported here:
//!
//! * `storage/databases/main/relations.py:ThreadsNextBatch` (pagination token)
//!   and `RelationsWorkerStore.get_threads` (~927-990) — [`get_threads`].
//! * `storage/databases/main/events.py:_handle_event_relations` (m.thread
//!   branch, ~3230-3257) — [`upsert_thread_on_thread_relation`].
//! * `storage/databases/main/events.py:_handle_redact_relations` (m.thread
//!   branch, ~3308-3354) — [`recompute_thread_latest_after_redact`].
//!
//! # Out of scope (no seam faked here)
//!
//! `thread_subscriptions` is a hard-banned table family: no table, no token
//! slot. Bundled thread summaries, thread participation predicates and the
//! `get_thread_id` parent walk read `event_relations` (relations domain), not
//! this table — they are deliberately absent. Federation / sliding sync /
//! delayed events / dehydrated devices are likewise absent.
//!
//! # Portability
//!
//! Statements are raw SQL so the conflict targets and the tip-advance
//! predicate match Synapse exactly. PostgreSQL is the reference backend and
//! SQLite is what the tests run; both take the `ON CONFLICT ... DO UPDATE ...
//! WHERE` form of `upsert_thread_on_thread_relation` (Synapse exact). MySQL /
//! MariaDB have no `WHERE` on `ON DUPLICATE KEY UPDATE`, so that branch is the
//! design-sanctioned two-step UPDATE-then-INSERT inside the caller's
//! transaction (see `docs/design/schema-threads.json` open_questions). The
//! caller's persist transaction holds the per-room row lock
//! (repo/persist.rs, `SELECT ... FROM rooms WHERE room_id = ? FOR UPDATE`),
//! which is the real serialization point on every backend.

#![allow(clippy::too_many_arguments)] // signatures match the design

use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseTransaction, DbErr, Statement, Value};
use shitpost_core::Result;
use shitpost_core::types::{ThreadListRow, ThreadsNextBatch};

/// `event_relations.relation_type` for threaded replies (`RelationTypes.THREAD`).
const THREAD_RELATION_TYPE: &str = "m.thread";

/// One `threads` row, including the denormalized tip event id.
///
/// [`ThreadListRow`] (the cross-domain row for the /threads listing) carries
/// only the ordering pair; this is the full row for callers that want the tip
/// event id Synapse writes but never SELECTs on a CS path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadRow {
    pub room_id: String,
    pub thread_id: String,
    pub latest_event_id: String,
    pub topological_ordering: i64,
    pub stream_ordering: i64,
}

/// Build a backend-parameterised statement (`?` placeholders).
fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<Value>) -> Statement {
    crate::repo::sql_stmt(db.get_database_backend(), sql, values)
}

// ---------------------------------------------------------------------------
// Pagination token (Synapse relations.py:ThreadsNextBatch)
// ---------------------------------------------------------------------------

/// Serialize a [`ThreadsNextBatch`] as `'{topological_ordering}_{stream_ordering}'`.
///
/// The type lives in `shitpost_core::types` (shared stream-token vocabulary);
/// this free function is its wire encoding. A handler pairs it with
/// [`parse_threads_next_batch`] for the `from` query parameter and the
/// `next_batch` response field.
pub fn format_threads_next_batch(token: &ThreadsNextBatch) -> String {
    format!("{}_{}", token.topological_ordering, token.stream_ordering)
}

/// Parse a [`ThreadsNextBatch`] from its textual representation.
///
/// Returns `None` on any malformed input, matching Synapse's
/// `ThreadsNextBatch.from_string`, which raises `400 M_INVALID_PARAM`
/// ("Invalid threads token") — the caller maps `None` to
/// `ApiError::bad_request("Invalid threads token")`.
pub fn parse_threads_next_batch(string: &str) -> Option<ThreadsNextBatch> {
    let (topo, stream) = string.split_once('_')?;
    // Synapse splits on '_' and unpacks exactly two ints: a third component
    // or trailing garbage is an error, not a truncation.
    if stream.contains('_') {
        return None;
    }
    let topological_ordering = topo.parse::<i64>().ok()?;
    let stream_ordering = stream.parse::<i64>().ok()?;
    Some(ThreadsNextBatch {
        topological_ordering,
        stream_ordering,
    })
}

// ---------------------------------------------------------------------------
// reads
// ---------------------------------------------------------------------------

/// List thread roots in a room ordered by tip recency —
/// `RelationsWorkerStore.get_threads` (relations.py:927-990).
///
/// Ordering is `topological_ordering DESC, stream_ordering DESC` over the
/// `threads` tip rows. `from_token` is the last-returned tip pair; the
/// pagination predicate is Synapse's exact
/// `topological_ordering <= ? AND stream_ordering < ?`. Fetches `limit + 1`
/// rows and derives `next_batch` from the last row that is being returned
/// (Synapse `rows[-2]` of the limit+1 result) only when a lookahead row
/// exists.
///
/// `limit == 0` returns an empty page and no token (Synapse would index
/// `rows[-2]` out of range — guarded here).
pub async fn get_threads(
    db: &impl ConnectionTrait,
    room_id: &str,
    from_token: Option<ThreadsNextBatch>,
    limit: u32,
) -> Result<(Vec<ThreadListRow>, Option<ThreadsNextBatch>), DbErr> {
    if limit == 0 {
        return Ok((Vec::new(), None));
    }

    let (pagination_clause, pagination_args) = match from_token {
        Some(token) => (
            "AND topological_ordering <= ? AND stream_ordering < ?",
            vec![
                Value::from(token.topological_ordering),
                Value::from(token.stream_ordering),
            ],
        ),
        None => ("", Vec::new()),
    };

    let sql = format!(
        "SELECT thread_id, topological_ordering, stream_ordering
         FROM threads
         WHERE room_id = ? {pagination_clause}
         ORDER BY topological_ordering DESC, stream_ordering DESC
         LIMIT ?"
    );

    let mut values = vec![Value::from(room_id)];
    values.extend(pagination_args);
    values.push(Value::from(i64::from(limit) + 1));

    let rows = db.query_all_raw(stmt(db, &sql, values)).await?;

    let limit = limit as usize;
    let has_lookahead = rows.len() > limit;
    let mut out = Vec::with_capacity(limit);
    for row in rows.iter().take(limit) {
        out.push(ThreadListRow {
            thread_id: row.try_get_by_index(0)?,
            topological_ordering: row.try_get_by_index(1)?,
            stream_ordering: row.try_get_by_index(2)?,
        });
    }

    // Synapse: next_token from rows[-2] of the limit+1 fetch == the last
    // returned row, only when the lookahead row exists.
    let next_batch = if has_lookahead {
        out.last().map(|last| ThreadsNextBatch {
            topological_ordering: last.topological_ordering,
            stream_ordering: last.stream_ordering,
        })
    } else {
        None
    };

    Ok((out, next_batch))
}

/// Fetch one `threads` tip row by its natural key.
///
/// Not a Synapse method name — Synapse never SELECTs a single tip row (its
/// bundled thread summaries recompute from `event_relations`). Provided for
/// callers that want the denormalized `latest_event_id` / tip ordering pair
/// without paginating the room.
pub async fn get_thread(
    db: &impl ConnectionTrait,
    room_id: &str,
    thread_id: &str,
) -> Result<Option<ThreadRow>, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT room_id, thread_id, latest_event_id, topological_ordering, stream_ordering
             FROM threads
             WHERE room_id = ? AND thread_id = ?",
            vec![Value::from(room_id), Value::from(thread_id)],
        ))
        .await?;
    row.map(|row| {
        Ok(ThreadRow {
            room_id: row.try_get_by_index(0)?,
            thread_id: row.try_get_by_index(1)?,
            latest_event_id: row.try_get_by_index(2)?,
            topological_ordering: row.try_get_by_index(3)?,
            stream_ordering: row.try_get_by_index(4)?,
        })
    })
    .transpose()
}

/// Number of thread roots (tips) in a room — the length of an unpaginated
/// [`get_threads`]. No Synapse counterpart (its /threads chunk has no total);
/// provided for admin / debugging surfaces.
pub async fn count_threads(db: &impl ConnectionTrait, room_id: &str) -> Result<u64, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT COUNT(*) FROM threads WHERE room_id = ?",
            vec![Value::from(room_id)],
        ))
        .await?
        .ok_or_else(|| DbErr::Custom("count_threads: no row".to_owned()))?;
    let count: i64 = row.try_get_by_index(0)?;
    Ok(count.max(0) as u64)
}

// ---------------------------------------------------------------------------
// writes (caller's transaction — the persist / redaction path)
// ---------------------------------------------------------------------------

/// On persist of an `m.thread` relation, insert or advance the `threads` tip —
/// `EventsStore._handle_event_relations` (events.py:3230-3257).
///
/// Must run in the same transaction as the `event_relations` insert (the
/// events persist path). The conflict predicate is Synapse's exact SQL:
///
/// ```sql
/// ON CONFLICT (room_id, thread_id) DO UPDATE SET ... WHERE
///     threads.topological_ordering <= excluded.topological_ordering AND
///     threads.stream_ordering < excluded.stream_ordering
/// ```
///
/// i.e. the tip advances only when the new event is not earlier in
/// topological ordering AND strictly later in stream ordering. Synapse's
/// comment claims "newer topo OR equal topo with newer stream", but the SQL
/// is AND — the SQL is what is ported (schema-threads.json open_questions).
/// Without federation backfill (negative stream_ordering) the two only
/// diverge on out-of-order tips, and out-of-order tips are no-ops by
/// construction here.
pub async fn upsert_thread_on_thread_relation(
    txn: &DatabaseTransaction,
    room_id: &str,
    thread_id: &str,
    latest_event_id: &str,
    topological_ordering: i64,
    stream_ordering: i64,
) -> Result<(), DbErr> {
    let values = || {
        vec![
            Value::from(room_id),
            Value::from(thread_id),
            Value::from(latest_event_id),
            Value::from(topological_ordering),
            Value::from(stream_ordering),
        ]
    };

    match txn.get_database_backend() {
        DatabaseBackend::MySql => {
            // MySQL/MariaDB: ON DUPLICATE KEY UPDATE has no WHERE clause, so
            // the advance is the design-sanctioned two-step form: UPDATE with
            // Synapse's tip predicate first (the common case once the thread
            // row exists), and only on no-match INSERT. If the row exists and
            // its tip is newer the predicate matched nothing and the INSERT
            // hits the unique key, which must be a no-op — hence
            // ON DUPLICATE KEY UPDATE self-assign. The caller's persist
            // transaction holds the room row lock, so no other writer can
            // slip a row in between the two statements.
            let updated = txn
                .execute_raw(stmt(
                    txn,
                    "UPDATE threads
                     SET latest_event_id = ?, topological_ordering = ?, stream_ordering = ?
                     WHERE room_id = ? AND thread_id = ?
                       AND topological_ordering <= ? AND stream_ordering < ?",
                    vec![
                        Value::from(latest_event_id),
                        Value::from(topological_ordering),
                        Value::from(stream_ordering),
                        Value::from(room_id),
                        Value::from(thread_id),
                        Value::from(topological_ordering),
                        Value::from(stream_ordering),
                    ],
                ))
                .await?;
            if updated.rows_affected() == 0 {
                txn.execute_raw(stmt(
                    txn,
                    "INSERT INTO threads
                         (room_id, thread_id, latest_event_id, topological_ordering, stream_ordering)
                     VALUES (?, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE room_id = room_id",
                    values(),
                ))
                .await?;
            }
        }
        _ => {
            // PostgreSQL + SQLite: one atomic statement, Synapse exact.
            txn.execute_raw(stmt(
                txn,
                "INSERT INTO threads
                     (room_id, thread_id, latest_event_id, topological_ordering, stream_ordering)
                 VALUES (?, ?, ?, ?, ?)
                 ON CONFLICT (room_id, thread_id)
                 DO UPDATE SET
                     latest_event_id = excluded.latest_event_id,
                     topological_ordering = excluded.topological_ordering,
                     stream_ordering = excluded.stream_ordering
                 WHERE
                     threads.topological_ordering <= excluded.topological_ordering AND
                     threads.stream_ordering < excluded.stream_ordering",
                values(),
            ))
            .await?;
        }
    }
    Ok(())
}

/// After a redaction deletes an `event_relations` `m.thread` row, recompute
/// the `threads` tip from the remaining relations —
/// `EventsStore._handle_redact_relations` (events.py:3308-3354).
///
/// The caller supplies the redacted relation's `relates_to_id` as
/// `thread_id` and has already deleted the redacted event's `event_relations`
/// row (Synapse does both in `_handle_redact_relations`). This recompute
/// selects the newest remaining reply via
///
/// ```sql
/// SELECT event_id, topological_ordering, stream_ordering
/// FROM event_relations INNER JOIN events USING (event_id)
/// WHERE relates_to_id = ? AND relation_type = 'm.thread'
/// ORDER BY topological_ordering DESC, stream_ordering DESC LIMIT 1
/// ```
///
/// and either unconditionally upserts that tip (Synapse `simple_upsert_txn` —
/// the recomputed tip cannot be older than the one being repaired) or deletes
/// the `threads` row when no replies are left.
///
/// The delete is keyed on `(room_id, thread_id)` matching
/// `threads_uniqueness`. Synapse deletes on `thread_id` alone; the tighter
/// key is the placement.json decision (`threads.redact repair key`) and is
/// CS-invisible today.
pub async fn recompute_thread_latest_after_redact(
    txn: &DatabaseTransaction,
    room_id: &str,
    thread_id: &str,
) -> Result<(), DbErr> {
    let row = txn
        .query_one_raw(stmt(
            txn,
            "SELECT event_id, topological_ordering, stream_ordering
             FROM event_relations
             INNER JOIN events USING (event_id)
             WHERE relates_to_id = ? AND relation_type = ?
             ORDER BY topological_ordering DESC, stream_ordering DESC
             LIMIT 1",
            vec![Value::from(thread_id), Value::from(THREAD_RELATION_TYPE)],
        ))
        .await?;

    match row {
        Some(row) => {
            let latest_event_id: String = row.try_get_by_index(0)?;
            let topological_ordering: i64 = row.try_get_by_index(1)?;
            let stream_ordering: i64 = row.try_get_by_index(2)?;
            upsert_thread_tip_unconditional(
                txn,
                room_id,
                thread_id,
                &latest_event_id,
                topological_ordering,
                stream_ordering,
            )
            .await
        }
        None => {
            // No replies left: the thread no longer exists as a tips row.
            txn.execute_raw(stmt(
                txn,
                "DELETE FROM threads WHERE room_id = ? AND thread_id = ?",
                vec![Value::from(room_id), Value::from(thread_id)],
            ))
            .await?;
            Ok(())
        }
    }
}

/// Unconditional tip replacement — Synapse `simple_upsert_txn` on the
/// `(room_id, thread_id)` key. Used by the redaction repair, where the
/// recomputed tip is always the correct value.
async fn upsert_thread_tip_unconditional(
    txn: &DatabaseTransaction,
    room_id: &str,
    thread_id: &str,
    latest_event_id: &str,
    topological_ordering: i64,
    stream_ordering: i64,
) -> Result<(), DbErr> {
    match txn.get_database_backend() {
        DatabaseBackend::MySql => {
            txn.execute_raw(stmt(
                txn,
                "INSERT INTO threads
                     (room_id, thread_id, latest_event_id, topological_ordering, stream_ordering)
                 VALUES (?, ?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE
                     latest_event_id = VALUES(latest_event_id),
                     topological_ordering = VALUES(topological_ordering),
                     stream_ordering = VALUES(stream_ordering)",
                vec![
                    Value::from(room_id),
                    Value::from(thread_id),
                    Value::from(latest_event_id),
                    Value::from(topological_ordering),
                    Value::from(stream_ordering),
                ],
            ))
            .await?;
        }
        _ => {
            txn.execute_raw(stmt(
                txn,
                "INSERT INTO threads
                     (room_id, thread_id, latest_event_id, topological_ordering, stream_ordering)
                 VALUES (?, ?, ?, ?, ?)
                 ON CONFLICT (room_id, thread_id)
                 DO UPDATE SET
                     latest_event_id = excluded.latest_event_id,
                     topological_ordering = excluded.topological_ordering,
                     stream_ordering = excluded.stream_ordering",
                vec![
                    Value::from(room_id),
                    Value::from(thread_id),
                    Value::from(latest_event_id),
                    Value::from(topological_ordering),
                    Value::from(stream_ordering),
                ],
            ))
            .await?;
        }
    }
    Ok(())
}

/// Drop one thread tip row. Room purge / thread-root removal helper; no
/// Synapse counterpart on the CS path (Synapse's redaction repair only
/// deletes when the thread has no replies left — see
/// [`recompute_thread_latest_after_redact`]).
pub async fn delete_thread(
    txn: &DatabaseTransaction,
    room_id: &str,
    thread_id: &str,
) -> Result<(), DbErr> {
    txn.execute_raw(stmt(
        txn,
        "DELETE FROM threads WHERE room_id = ? AND thread_id = ?",
        vec![Value::from(room_id), Value::from(thread_id)],
    ))
    .await?;
    Ok(())
}

/// Drop every thread tip in a room (room purge). Synapse's room-history purge
/// clears derived tables room-by-room in one transaction; this is the
/// `threads` slice of that work.
pub async fn delete_threads_for_room(
    txn: &DatabaseTransaction,
    room_id: &str,
) -> Result<(), DbErr> {
    txn.execute_raw(stmt(
        txn,
        "DELETE FROM threads WHERE room_id = ?",
        vec![Value::from(room_id)],
    ))
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    //! Round-trip coverage for every write/read pair against SQLite
    //! in-memory, running the real `1700_threads.sql` DDL plus minimal
    //! fixtures for the cross-domain tables the redaction repair reads
    //! (`event_relations`, `events` — owned by the events domain; their real
    //! migrations are not this module's concern). These tests pin the SQL
    //! semantics the whole tree depends on: the Synapse tip-advance predicate
    //! (including its AND quirk), recency ordering, the limit+1 next_batch
    //! derivation, and the redaction repair's upsert-or-delete.

    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};

    /// Strip `--` line comments and split on `;` (same splitter as
    /// repo/directory.rs).
    fn split_sql(sql: &str) -> Vec<String> {
        let mut stripped = String::new();
        for line in sql.lines() {
            match line.find("--") {
                Some(idx) => {
                    stripped.push_str(&line[..idx]);
                }
                None => stripped.push_str(line),
            }
            stripped.push('\n');
        }
        stripped
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");

        for file in [
            include_str!("../migrations/0700_streams.sql"),
            include_str!("../migrations/1700_threads.sql"),
            include_str!("../migrations/1900_membership_projection.sql"),
        ] {
            for statement in split_sql(file) {
                db.execute_unprepared(&statement).await.expect("migration");
            }
        }
        // Cross-domain fixtures (events domain owns the real shapes; only the
        // columns the redaction-repair JOIN needs are declared here).
        db.execute_unprepared(
            "CREATE TABLE events (
                event_id TEXT NOT NULL PRIMARY KEY,
                topological_ordering BIGINT NOT NULL,
                stream_ordering BIGINT NOT NULL
            )",
        )
        .await
        .expect("events fixture");
        db.execute_unprepared(
            "CREATE TABLE event_relations (
                event_id TEXT NOT NULL PRIMARY KEY,
                relates_to_id TEXT NOT NULL,
                relation_type TEXT NOT NULL,
                aggregation_key TEXT
            )",
        )
        .await
        .expect("event_relations fixture");
        db
    }

    /// Seed one reply: an `events` row plus its `event_relations` m.thread row
    /// (exactly what the persist path writes before calling this domain).
    async fn seed_reply(
        db: &DatabaseConnection,
        event_id: &str,
        thread_id: &str,
        topological_ordering: i64,
        stream_ordering: i64,
    ) {
        db.execute_unprepared(&format!(
            "INSERT INTO events (event_id, topological_ordering, stream_ordering)
             VALUES ('{event_id}', {topological_ordering}, {stream_ordering})"
        ))
        .await
        .expect("seed events");
        db.execute_unprepared(&format!(
            "INSERT INTO event_relations (event_id, relates_to_id, relation_type)
             VALUES ('{event_id}', '{thread_id}', 'm.thread')"
        ))
        .await
        .expect("seed event_relations");
    }

    async fn delete_relation(db: &DatabaseConnection, event_id: &str) {
        db.execute_unprepared(&format!(
            "DELETE FROM event_relations WHERE event_id = '{event_id}'"
        ))
        .await
        .expect("delete relation");
    }

    async fn tip(db: &DatabaseConnection, room_id: &str, thread_id: &str) -> Option<ThreadRow> {
        get_thread(db, room_id, thread_id).await.unwrap()
    }

    // -- upsert_thread_on_thread_relation ----------------------------------

    #[tokio::test]
    async fn upsert_inserts_then_advances_the_tip() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();

        upsert_thread_on_thread_relation(&txn, "!r:x", "$root", "$e1", 10, 100)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let row = tip(&db, "!r:x", "$root").await.unwrap();
        assert_eq!(row.latest_event_id, "$e1");
        assert_eq!(row.topological_ordering, 10);
        assert_eq!(row.stream_ordering, 100);

        // A strictly newer reply (topo greater, stream greater) advances.
        let txn = db.begin().await.unwrap();
        upsert_thread_on_thread_relation(&txn, "!r:x", "$root", "$e2", 11, 101)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let row = tip(&db, "!r:x", "$root").await.unwrap();
        assert_eq!(row.latest_event_id, "$e2");
        assert_eq!(row.topological_ordering, 11);
        assert_eq!(row.stream_ordering, 101);

        assert_eq!(count_threads(&db, "!r:x").await.unwrap(), 1);
    }

    #[tokio::test]
    async fn upsert_predicate_matches_synapse_sql_exactly() {
        // Synapse's WHERE is
        //   threads.topological_ordering <= excluded.topological_ordering AND
        //   threads.stream_ordering     <  excluded.stream_ordering
        // (the comment says "newer topo OR equal topo with newer stream", but
        // the SQL is AND — the SQL is the contract).
        let db = test_db().await;

        // Case table: (topo, stream, expect advance, why). Every case runs
        // against the SAME base tip (10, 100): the row is rebuilt first so one
        // case's advance cannot become the next case's starting state.
        let cases: &[(i64, i64, bool, &str)] = &[
            (11, 101, true, "strictly later in both"),
            (10, 101, true, "equal topo, later stream"),
            (
                11,
                100,
                false,
                "later topo but NOT later stream -> AND fails",
            ),
            (10, 100, false, "exact replay is a no-op"),
            (10, 99, false, "equal topo, earlier stream"),
            (9, 101, false, "earlier topo"),
            (9, 99, false, "earlier in both"),
        ];
        for (i, &(topo, stream, expect_advance, why)) in cases.iter().enumerate() {
            let event_id = format!("$case{i}");
            let txn = db.begin().await.unwrap();
            delete_thread(&txn, "!r:x", "$root").await.unwrap();
            upsert_thread_on_thread_relation(&txn, "!r:x", "$root", "$e1", 10, 100)
                .await
                .unwrap();
            upsert_thread_on_thread_relation(&txn, "!r:x", "$root", &event_id, topo, stream)
                .await
                .unwrap();
            txn.commit().await.unwrap();

            let row = tip(&db, "!r:x", "$root").await.unwrap();
            let expected = if expect_advance {
                (event_id.as_str(), topo, stream)
            } else {
                ("$e1", 10, 100)
            };
            assert_eq!(
                (
                    row.latest_event_id.as_str(),
                    row.topological_ordering,
                    row.stream_ordering
                ),
                expected,
                "case {i} ({topo}, {stream}): {why}"
            );
        }
    }

    #[tokio::test]
    async fn upsert_is_scoped_to_the_room() {
        // Same thread_id in two rooms: the rows are independent (the unique
        // key is (room_id, thread_id)).
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        upsert_thread_on_thread_relation(&txn, "!a:x", "$root", "$ea", 10, 100)
            .await
            .unwrap();
        upsert_thread_on_thread_relation(&txn, "!b:x", "$root", "$eb", 20, 200)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let a = tip(&db, "!a:x", "$root").await.unwrap();
        let b = tip(&db, "!b:x", "$root").await.unwrap();
        assert_eq!(
            (a.latest_event_id.as_str(), a.stream_ordering),
            ("$ea", 100)
        );
        assert_eq!(
            (b.latest_event_id.as_str(), b.stream_ordering),
            ("$eb", 200)
        );
    }

    // -- get_threads -------------------------------------------------------

    #[tokio::test]
    async fn get_threads_orders_by_tip_recency() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        // Tips: t1 (10, 100), t2 (10, 101) -- topo tie broken by stream,
        // t3 (12, 50), t4 (9, 999) -- older topo loses even with big stream.
        upsert_thread_on_thread_relation(&txn, "!r:x", "$t1", "$e", 10, 100)
            .await
            .unwrap();
        upsert_thread_on_thread_relation(&txn, "!r:x", "$t2", "$e", 10, 101)
            .await
            .unwrap();
        upsert_thread_on_thread_relation(&txn, "!r:x", "$t3", "$e", 12, 50)
            .await
            .unwrap();
        upsert_thread_on_thread_relation(&txn, "!r:x", "$t4", "$e", 9, 999)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let (rows, next) = get_threads(&db, "!r:x", None, 10).await.unwrap();
        let ids: Vec<&str> = rows.iter().map(|r| r.thread_id.as_str()).collect();
        assert_eq!(ids, vec!["$t3", "$t2", "$t1", "$t4"]);
        assert_eq!(next, None, "everything fits: no next_batch");

        // Other rooms do not leak in.
        let (other, _) = get_threads(&db, "!other:x", None, 10).await.unwrap();
        assert!(other.is_empty());
    }

    #[tokio::test]
    async fn get_threads_paginates_with_limit_plus_one() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        // Distinct tips with distinct (topo, stream) pairs, increasing with
        // persist order — the production shape (stream_ordering is a global
        // monotonic event id, so two tips never share a stream value).
        for (i, (topo, stream)) in [(10, 100), (11, 101), (12, 102), (13, 103)]
            .iter()
            .enumerate()
        {
            upsert_thread_on_thread_relation(&txn, "!r:x", &format!("$t{i}"), "$e", *topo, *stream)
                .await
                .unwrap();
        }
        txn.commit().await.unwrap();

        // Page 1 of 3: lookahead exists -> next_batch from the last returned
        // row (t1, tip (11, 101)), matching Synapse rows[-2] of the 4-row fetch.
        let (page1, next1) = get_threads(&db, "!r:x", None, 3).await.unwrap();
        let ids1: Vec<&str> = page1.iter().map(|r| r.thread_id.as_str()).collect();
        assert_eq!(ids1, vec!["$t3", "$t2", "$t1"]);
        let next1 = next1.expect("next_batch");
        assert_eq!(
            (next1.topological_ordering, next1.stream_ordering),
            (11, 101)
        );

        // Page 2: predicate topological_ordering <= 11 AND stream_ordering < 101
        // yields exactly the remaining tip (t0, (10, 100)) -- and no lookahead,
        // so no further token.
        let (page2, next2) = get_threads(&db, "!r:x", Some(next1), 3).await.unwrap();
        let ids2: Vec<&str> = page2.iter().map(|r| r.thread_id.as_str()).collect();
        assert_eq!(ids2, vec!["$t0"]);
        assert_eq!(next2, None);
    }

    #[tokio::test]
    async fn get_threads_pagination_predicate_is_synapses_and_quirk() {
        // Synapse's from_token clause is `topological_ordering <= ? AND
        // stream_ordering < ?`, not the "strictly after (topo, stream) in
        // (topo DESC, stream DESC)" that a lexicographic cursor would use.
        // A tip with an EARLIER topo but a LATER stream than the token is
        // therefore skipped. That is Synapse exact (relations.py:940-946) and
        // is pinned here so a future "fix" is a conscious divergence.
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        upsert_thread_on_thread_relation(&txn, "!r:x", "$new_topo_old_stream", "$e", 10, 100)
            .await
            .unwrap();
        upsert_thread_on_thread_relation(&txn, "!r:x", "$old_topo_new_stream", "$e", 9, 200)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // Full listing is ordered by (topo DESC, stream DESC): the depth-10
        // tip first even though its stream is older.
        let (all, _) = get_threads(&db, "!r:x", None, 10).await.unwrap();
        let ids: Vec<&str> = all.iter().map(|r| r.thread_id.as_str()).collect();
        assert_eq!(ids, vec!["$new_topo_old_stream", "$old_topo_new_stream"]);

        // Paginating past the first row SKIPS the second one: its stream (200)
        // is not < the token's stream (100).
        let (page, next) = get_threads(
            &db,
            "!r:x",
            Some(ThreadsNextBatch {
                topological_ordering: 10,
                stream_ordering: 100,
            }),
            10,
        )
        .await
        .unwrap();
        assert!(page.is_empty(), "Synapse's AND predicate drops this row");
        assert_eq!(next, None);
    }

    #[tokio::test]
    async fn get_threads_zero_limit_is_empty() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        upsert_thread_on_thread_relation(&txn, "!r:x", "$t0", "$e", 1, 1)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let (rows, next) = get_threads(&db, "!r:x", None, 0).await.unwrap();
        assert!(rows.is_empty());
        assert_eq!(next, None);
    }

    // -- recompute_thread_latest_after_redact ------------------------------

    #[tokio::test]
    async fn redact_repairs_the_tip_to_the_newest_remaining_reply() {
        let db = test_db().await;

        // Thread $root with three replies; persist order t1 < t2 < t3.
        seed_reply(&db, "$r1", "$root", 10, 100).await;
        seed_reply(&db, "$r2", "$root", 11, 101).await;
        seed_reply(&db, "$r3", "$root", 12, 102).await;

        let txn = db.begin().await.unwrap();
        upsert_thread_on_thread_relation(&txn, "!r:x", "$root", "$r3", 12, 102)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // Redact the tip ($r3): the caller deletes its relation row first,
        // then asks for the repair.
        delete_relation(&db, "$r3").await;
        let txn = db.begin().await.unwrap();
        recompute_thread_latest_after_redact(&txn, "!r:x", "$root")
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let row = tip(&db, "!r:x", "$root").await.unwrap();
        assert_eq!(
            (
                row.latest_event_id.as_str(),
                row.topological_ordering,
                row.stream_ordering
            ),
            ("$r2", 11, 101),
            "tip must fall back to the newest remaining reply"
        );

        // Redacting a NON-latest reply is a repair to the same tip (Synapse:
        // "this might be the same current latest event").
        delete_relation(&db, "$r1").await;
        let txn = db.begin().await.unwrap();
        recompute_thread_latest_after_redact(&txn, "!r:x", "$root")
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let row = tip(&db, "!r:x", "$root").await.unwrap();
        assert_eq!(
            (
                row.latest_event_id.as_str(),
                row.topological_ordering,
                row.stream_ordering
            ),
            ("$r2", 11, 101)
        );
    }

    #[tokio::test]
    async fn redact_deletes_the_thread_row_when_no_replies_remain() {
        let db = test_db().await;

        // Room !a:x has thread $root with one reply. Room !b:x has an
        // unrelated thread $other whose reply must survive the repair, plus a
        // row that shares $root's thread_id. (Sharing a thread_id across rooms
        // cannot happen in real Matrix — thread_id is a globally unique event
        // id — but the repair DELETE is keyed (room_id, thread_id) per
        // placement.json `threads.redact repair key`, where Synapse deletes on
        // thread_id alone. The sibling row pins that tightening.)
        seed_reply(&db, "$r1", "$root", 10, 100).await;
        seed_reply(&db, "$x1", "$other", 10, 100).await;

        let txn = db.begin().await.unwrap();
        upsert_thread_on_thread_relation(&txn, "!a:x", "$root", "$r1", 10, 100)
            .await
            .unwrap();
        upsert_thread_on_thread_relation(&txn, "!b:x", "$other", "$x1", 10, 100)
            .await
            .unwrap();
        upsert_thread_on_thread_relation(&txn, "!b:x", "$root", "$z1", 10, 100)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        delete_relation(&db, "$r1").await;
        let txn = db.begin().await.unwrap();
        recompute_thread_latest_after_redact(&txn, "!a:x", "$root")
            .await
            .unwrap();
        txn.commit().await.unwrap();

        assert_eq!(tip(&db, "!a:x", "$root").await, None, "thread gone");
        assert_eq!(
            tip(&db, "!b:x", "$root").await.unwrap().latest_event_id,
            "$z1",
            "same thread_id in another room is untouched (repair key is (room_id, thread_id))"
        );
        assert_eq!(
            tip(&db, "!b:x", "$other").await.unwrap().latest_event_id,
            "$x1",
            "other threads in other rooms are untouched"
        );
        assert_eq!(count_threads(&db, "!b:x").await.unwrap(), 2);
    }

    #[tokio::test]
    async fn redact_ignores_non_thread_relations() {
        // The repair query filters relation_type = 'm.thread'; an m.replace or
        // m.annotation row for the same parent must not become the tip.
        let db = test_db().await;

        seed_reply(&db, "$r1", "$root", 10, 100).await;
        db.execute_unprepared(
            "INSERT INTO event_relations (event_id, relates_to_id, relation_type)
             VALUES ('$edit', '$root', 'm.replace')",
        )
        .await
        .expect("seed edit");
        db.execute_unprepared(
            "INSERT INTO events (event_id, topological_ordering, stream_ordering)
             VALUES ('$edit', 99, 999)",
        )
        .await
        .expect("seed edit event");

        let txn = db.begin().await.unwrap();
        upsert_thread_on_thread_relation(&txn, "!r:x", "$root", "$r1", 10, 100)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        delete_relation(&db, "$r1").await;
        let txn = db.begin().await.unwrap();
        recompute_thread_latest_after_redact(&txn, "!r:x", "$root")
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // Only the m.thread reply counted; with it gone the thread row goes
        // away even though the m.replace child still exists.
        assert_eq!(tip(&db, "!r:x", "$root").await, None);
    }

    // -- delete helpers ----------------------------------------------------

    #[tokio::test]
    async fn delete_thread_and_delete_threads_for_room() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        upsert_thread_on_thread_relation(&txn, "!r:x", "$t0", "$e", 1, 1)
            .await
            .unwrap();
        upsert_thread_on_thread_relation(&txn, "!r:x", "$t1", "$e", 2, 2)
            .await
            .unwrap();
        upsert_thread_on_thread_relation(&txn, "!s:x", "$t0", "$e", 1, 1)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let txn = db.begin().await.unwrap();
        delete_thread(&txn, "!r:x", "$t0").await.unwrap();
        txn.commit().await.unwrap();
        assert_eq!(count_threads(&db, "!r:x").await.unwrap(), 1);

        let txn = db.begin().await.unwrap();
        delete_threads_for_room(&txn, "!r:x").await.unwrap();
        txn.commit().await.unwrap();
        assert_eq!(count_threads(&db, "!r:x").await.unwrap(), 0);
        assert_eq!(
            count_threads(&db, "!s:x").await.unwrap(),
            1,
            "other rooms untouched"
        );
    }

    // -- pagination token --------------------------------------------------

    #[tokio::test]
    async fn threads_next_batch_token_round_trips() {
        let token = ThreadsNextBatch {
            topological_ordering: -5,
            stream_ordering: 12345,
        };
        let encoded = format_threads_next_batch(&token);
        assert_eq!(encoded, "-5_12345");
        assert_eq!(parse_threads_next_batch(&encoded), Some(token));

        assert_eq!(
            parse_threads_next_batch("0_0").map(|t| (t.topological_ordering, t.stream_ordering)),
            Some((0, 0))
        );

        // Anything that is not exactly two plain signed integers is a 400.
        // (Slightly stricter than Synapse's Python `int()`, which also eats
        // surrounding whitespace; the wire form we emit never contains any.)
        for bad in [
            "", "_", "1", "1_2_3", "1_", "_2", "a_b", "1.5_2", " 1_2", "1_2 ",
        ] {
            assert_eq!(parse_threads_next_batch(bad), None, "must reject {bad:?}");
        }
    }
}
