//! Repository free functions for the `streams` domain.
//!
//! Nested modules mirror the design's `sub_area::function` names and keep
//! `worker_locks::renew_lock` and `worker_read_write_locks::renew_lock`
//! (and their release/reap siblings) apart in one file. Call sites are
//! `streams::worker_locks::renew_lock(...)` and friends.
//!
//! # Stream id allocation (docs/design/RESOLVED.md `multiwriter-gap-skip`)
//!
//! Every stream is multi-writer and every id is allocated from a
//! `stream_sequences` row inside the caller's persist transaction:
//!
//! ```text
//! UPDATE stream_sequences SET last_id = last_id + n WHERE stream_name = ?
//! RETURNING last_id
//! ```
//!
//! The row lock serialises allocation per stream for the duration of that
//! transaction, so ids commit in allocation order and a rollback gives the
//! ids back — no holes, no reservation table, no process-local counter. The
//! same transaction upserts the writer's `stream_positions` watermark and
//! writes the stream's rows. Postgres SEQUENCE objects are not used.
//!
//! The current token of a stream is `MAX(stream_positions.stream_id)` over
//! the writer rows (0 if none): every id at or below that maximum has
//! committed, and an idle writer can never stall the frontier. Backfill
//! allocates downward with the same row lock; its current token is the MIN.
//!
//! # Locks are advisory only
//!
//! [`WorkerLockGuard`] and the `worker_locks` / `worker_read_write_locks`
//! tables are **advisory** leases with Synapse's two minute timeout. They
//! schedule mutual exclusion among background loops and nothing else: a
//! stolen lease can never commit a second critical section, because every
//! critical section is itself serialised by its own row lock or unique
//! constraint inside a transaction. There is no RAII here (release is a
//! plain function; a `Drop` cannot talk to the database) — callers hold
//! `(lock_name, lock_key, token)` and release explicitly. Never CS-visible.
//!
//! # Portability
//!
//! Statements are raw SQL so the conflict targets match Synapse exactly.
//! PostgreSQL is the reference backend and SQLite is what the tests run;
//! `UPDATE ... RETURNING` and `ON CONFLICT` have a small MySQL branch
//! (`UPDATE` + `SELECT`, `INSERT IGNORE` / `ON DUPLICATE KEY UPDATE` no-ops)
//! with identical semantics — the same transaction's row lock is the real
//! serialization point on every backend. See `migrations/0700_streams.sql`.

#![allow(clippy::too_many_arguments)] // signatures match the design

use sea_orm::{ConnectionTrait, DatabaseBackend, DbErr, Statement, Value};
use shitpost_core::Result;

/// Synapse `_LOCK_TIMEOUT` (`storage/databases/main/lock.py`): a lock whose
/// `last_renewed_ts` is older than this is stale and may be stolen or reaped.
pub const LOCK_TIMEOUT_MS: i64 = 2 * 60 * 1000;

/// The `stream_sequences` row that backs `instance_map.instance_id`
/// allocation (our portable replacement for Synapse's
/// `instance_map_instance_id_seq`).
pub const INSTANCE_ID_SEQUENCE: &str = "instance_map_instance_id_seq";

/// Advisory-only record of a held `worker_locks` / `worker_read_write_locks`
/// lease.
///
/// A plain value: it holds no connection and no `Drop` guard, because a
/// database release cannot run from `Drop` and this crate must not hide a
/// linearizer. Callers mint `token`, keep this (or the raw tuple), renew
/// periodically, and call `release_lock` explicitly. Losing the lease is a
/// scheduling hiccup, never a correctness failure — see the module docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerLockGuard {
    pub lock_name: String,
    pub lock_key: String,
    /// Random string minted per acquire; compared on renew/release.
    pub token: String,
    /// `true` for a `worker_read_write_locks` write lock, `false` for a read
    /// lock or a plain `worker_locks` mutex.
    pub read_write: bool,
    pub write: bool,
}

impl WorkerLockGuard {
    pub fn new(
        lock_name: impl Into<String>,
        lock_key: impl Into<String>,
        token: impl Into<String>,
    ) -> Self {
        Self {
            lock_name: lock_name.into(),
            lock_key: lock_key.into(),
            token: token.into(),
            read_write: false,
            write: false,
        }
    }

    pub fn read_write(
        lock_name: impl Into<String>,
        lock_key: impl Into<String>,
        token: impl Into<String>,
        write: bool,
    ) -> Self {
        Self {
            lock_name: lock_name.into(),
            lock_key: lock_key.into(),
            token: token.into(),
            read_write: true,
            write,
        }
    }
}

/// Build a backend-parameterised statement (`?` placeholders).
fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<Value>) -> Statement {
    crate::repo::sql_stmt(db.get_database_backend(), sql, values)
}

/// True when `err` is a unique-key / primary-key violation.
fn is_unique_violation(err: &DbErr) -> bool {
    matches!(
        err.sql_err(),
        Some(sea_orm::SqlErr::UniqueConstraintViolation(_))
    )
}

/// NULL-able TEXT holding a JSON array of strings (`cache_invalidation_stream_by_instance.keys`).
fn json_text(value: Option<String>) -> Value {
    match value {
        Some(s) => Value::String(Some(s)),
        None => Value::String(None),
    }
}

/// `cache_invalidation_stream_by_instance.keys`: JSON array <-> `Vec<String>`
/// (Synapse uses `TEXT[]`; see `migrations/0700_streams.sql`).
fn encode_keys(keys: Option<&[String]>) -> Result<Option<String>, DbErr> {
    keys.map(|k| {
        serde_json::to_string(k).map_err(|e| DbErr::Json(format!("cache invalidation keys: {e}")))
    })
    .transpose()
}

fn decode_keys(keys: Option<String>) -> Result<Option<Vec<String>>, DbErr> {
    keys.map(|s| {
        serde_json::from_str(&s).map_err(|e| DbErr::Json(format!("cache invalidation keys: {e}")))
    })
    .transpose()
}

/// NULL-able BIGINT (`cache_invalidation_stream_by_instance.invalidation_ts`).
fn opt_ts(value: Option<i64>) -> Value {
    match value {
        Some(v) => Value::from(v),
        None => Value::BigInt(None),
    }
}

/// Allocate `n` ids from the `stream_sequences` row `sequence_name`.
///
/// `positive == true` hands out `n` increasing ids and bumps `last_id` up;
/// `positive == false` (backfill) hands out `n` decreasing ids in allocation
/// order and bumps `last_id` down. Runs on any connection or transaction; the
/// caller's persist transaction is what makes the allocation rollback-safe.
pub(crate) async fn allocate_ids(
    db: &impl ConnectionTrait,
    sequence_name: &str,
    n: i64,
    positive: bool,
) -> Result<Vec<i64>, DbErr> {
    if n <= 0 {
        return Ok(Vec::new());
    }

    // Provision the sequence row on first use. `ON CONFLICT DO NOTHING` (or
    // `INSERT IGNORE` on MySQL) keeps this exception-free: a unique-violation
    // error would abort a caller's PostgreSQL transaction.
    match db.get_database_backend() {
        DatabaseBackend::MySql => {
            db.execute_raw(stmt(
                db,
                "INSERT IGNORE INTO stream_sequences (stream_name, last_id) VALUES (?, 0)",
                vec![sequence_name.into()],
            ))
            .await?;
        }
        _ => {
            db.execute_raw(stmt(
                db,
                "INSERT INTO stream_sequences (stream_name, last_id) VALUES (?, 0)
                 ON CONFLICT (stream_name) DO NOTHING",
                vec![sequence_name.into()],
            ))
            .await?;
        }
    }

    let delta_sql = if positive {
        "UPDATE stream_sequences SET last_id = last_id + ? WHERE stream_name = ?"
    } else {
        "UPDATE stream_sequences SET last_id = last_id - ? WHERE stream_name = ?"
    };

    // MySQL has no `UPDATE ... RETURNING`. The UPDATE still takes the row
    // lock for the transaction, so the following SELECT reads our own value
    // and no other allocator can interleave — identical semantics.
    let last_id: i64 = match db.get_database_backend() {
        DatabaseBackend::MySql => {
            let updated = db
                .execute_raw(stmt(db, delta_sql, vec![n.into(), sequence_name.into()]))
                .await?;
            if updated.rows_affected() == 0 {
                return Err(DbErr::RecordNotFound(format!(
                    "stream_sequences: {sequence_name}"
                )));
            }
            let row = db
                .query_one_raw(stmt(
                    db,
                    "SELECT last_id FROM stream_sequences WHERE stream_name = ?",
                    vec![sequence_name.into()],
                ))
                .await?
                .ok_or_else(|| {
                    DbErr::RecordNotFound(format!("stream_sequences: {sequence_name}"))
                })?;
            row.try_get_by_index(0)?
        }
        _ => {
            let row = db
                .query_one_raw(stmt(
                    db,
                    &format!("{delta_sql} RETURNING last_id"),
                    vec![n.into(), sequence_name.into()],
                ))
                .await?
                .ok_or_else(|| {
                    DbErr::RecordNotFound(format!("stream_sequences: {sequence_name}"))
                })?;
            row.try_get_by_index(0)?
        }
    };

    // Allocation order: the first id handed out is the one adjacent to the
    // previous watermark. Positive streams grow upward, backfill downward.
    let ids: Vec<i64> = if positive {
        (last_id - n + 1..=last_id).collect()
    } else {
        (last_id..=last_id + n - 1).rev().collect()
    };
    Ok(ids)
}

pub mod stream_positions {
    use super::{INSTANCE_ID_SEQUENCE, allocate_ids, stmt};
    use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseTransaction, DbErr, Value};
    use shitpost_core::Result;
    use std::collections::HashMap;

    /// Resolve (or allocate) the immutable numeric id for a stream-writer
    /// instance name. Backs `MultiWriterStreamToken` encode.
    ///
    /// Upserts only on miss so the id sequence is not burned on the hot path
    /// (Synapse `stream.py::get_id_for_instance`). The candidate id comes
    /// from the [`INSTANCE_ID_SEQUENCE`] allocator row; the
    /// `ON CONFLICT (instance_name) DO NOTHING` insert is exception-free so
    /// two processes racing on the same name resolve to one id without
    /// poisoning a caller's PostgreSQL transaction.
    pub async fn get_id_for_instance(
        db: &impl ConnectionTrait,
        instance_name: &str,
    ) -> Result<i64, DbErr> {
        if let Some(id) = select_id_for_name(db, instance_name).await? {
            return Ok(id);
        }

        let candidate = allocate_ids(db, INSTANCE_ID_SEQUENCE, 1, true).await?[0];

        let inserted = match db.get_database_backend() {
            DatabaseBackend::MySql => db
                .execute_raw(stmt(
                    db,
                    "INSERT INTO instance_map (instance_id, instance_name) VALUES (?, ?)
                     ON DUPLICATE KEY UPDATE instance_id = instance_id",
                    vec![candidate.into(), instance_name.into()],
                ))
                .await?
                .rows_affected(),
            _ => db
                .execute_raw(stmt(
                    db,
                    "INSERT INTO instance_map (instance_id, instance_name) VALUES (?, ?)
                     ON CONFLICT (instance_name) DO NOTHING",
                    vec![candidate.into(), instance_name.into()],
                ))
                .await?
                .rows_affected(),
        };
        if inserted > 0 {
            return Ok(candidate);
        }

        // Lost the name race: the winner's id is authoritative and the
        // candidate id is simply never used (ids are unique, never gap-free).
        select_id_for_name(db, instance_name)
            .await?
            .ok_or_else(|| DbErr::RecordNotFound(format!("instance_map: {instance_name}")))
    }

    /// Record a directory-assigned writer ID for use when the directory is
    /// temporarily unavailable. Keep an older SQL ID as a decoding alias when
    /// it differs, and reject an ID already owned by another writer.
    pub async fn record_instance(
        db: &impl ConnectionTrait,
        instance_name: &str,
        instance_id: i64,
    ) -> Result<(), DbErr> {
        match db.get_database_backend() {
            DatabaseBackend::MySql => {
                db.execute_raw(stmt(
                    db,
                    "INSERT INTO instance_map_aliases (instance_id, instance_name) VALUES (?, ?) \
                     ON DUPLICATE KEY UPDATE instance_name = instance_name",
                    vec![instance_id.into(), instance_name.into()],
                ))
                .await?;
            }
            _ => {
                db.execute_raw(stmt(
                    db,
                    "INSERT INTO instance_map_aliases (instance_id, instance_name) VALUES (?, ?) \
                     ON CONFLICT (instance_id) DO NOTHING",
                    vec![instance_id.into(), instance_name.into()],
                ))
                .await?;
            }
        }
        let row = db
            .query_one_raw(stmt(
                db,
                "SELECT instance_name FROM instance_map_aliases WHERE instance_id = ?",
                vec![instance_id.into()],
            ))
            .await?;
        let actual = row
            .map(|row| row.try_get_by_index::<String>(0))
            .transpose()?
            .unwrap_or_default();
        if actual != instance_name {
            return Err(DbErr::Custom(format!(
                "instance id {instance_id} belongs to {actual}, not {instance_name}"
            )));
        }
        Ok(())
    }

    async fn select_id_for_name(
        db: &impl ConnectionTrait,
        instance_name: &str,
    ) -> Result<Option<i64>, DbErr> {
        let row = db
            .query_one_raw(stmt(
                db,
                "SELECT instance_id FROM ( \
                     SELECT instance_id, instance_name FROM instance_map \
                     UNION \
                     SELECT instance_id, instance_name FROM instance_map_aliases \
                 ) AS m WHERE m.instance_name = ? ORDER BY m.instance_id LIMIT 1",
                vec![instance_name.into()],
            ))
            .await?;
        match row {
            Some(row) => Ok(Some(row.try_get_by_index(0)?)),
            None => Ok(None),
        }
    }

    /// Reverse of [`get_id_for_instance`]; used by `MultiWriterStreamToken`
    /// decode and `StreamInstances` construction.
    pub async fn get_name_from_instance_id(
        db: &impl ConnectionTrait,
        instance_id: i64,
    ) -> Result<String, DbErr> {
        let row = db
            .query_one_raw(stmt(
                db,
                "SELECT instance_name FROM ( \
                     SELECT instance_id, instance_name FROM instance_map \
                     UNION \
                     SELECT instance_id, instance_name FROM instance_map_aliases \
                 ) AS m WHERE m.instance_id = ?",
                vec![instance_id.into()],
            ))
            .await?
            .ok_or_else(|| DbErr::RecordNotFound(format!("instance_map: {instance_id}")))?;
        row.try_get_by_index(0)
    }

    /// Every writer name that has a `stream_positions` row, including names
    /// not yet present in `instance_map`.
    pub async fn get_instance_names(db: &impl ConnectionTrait) -> Result<Vec<String>, DbErr> {
        let rows = db
            .query_all_raw(stmt(
                db,
                "SELECT DISTINCT instance_name FROM stream_positions ORDER BY instance_name",
                vec![],
            ))
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(row.try_get("", "instance_name")?);
        }
        Ok(out)
    }

    /// Load the full `instance_map` as `StreamInstances` input, ordered by id.
    /// Token encode/decode is a pure function of (token, instances); the map
    /// is never cached in process memory.
    pub async fn get_all_instances(db: &impl ConnectionTrait) -> Result<Vec<(i64, String)>, DbErr> {
        let rows = db
            .query_all_raw(stmt(
                db,
                "SELECT instance_id, instance_name FROM instance_map \
                 UNION \
                 SELECT instance_id, instance_name FROM instance_map_aliases \
                 ORDER BY instance_id ASC",
                vec![],
            ))
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push((row.try_get_by_index(0)?, row.try_get_by_index(1)?));
        }
        Ok(out)
    }

    /// Upsert this writer's `stream_positions` row, moving it only in the
    /// stream's direction (`<` for positive streams, `>` for backfill) —
    /// Synapse `_update_stream_positions_table_txn`.
    ///
    /// MUST run in the same transaction as the stream write so the position
    /// never advances past an unpersisted id — pass the writing
    /// `&DatabaseTransaction`, never a bare connection. The parameter is
    /// `&impl ConnectionTrait` only so the sibling write helpers that already
    /// take a generic connection can forward theirs; the contract is what
    /// keeps multiwriter-gap-skip true. Returns the number of rows changed:
    /// `1` when the watermark moved (insert or advance), `0` when the
    /// requested id was not beyond the current watermark.
    pub async fn advance_stream_position(
        txn: &impl ConnectionTrait,
        stream_name: &str,
        instance_name: &str,
        stream_id: i64,
        positive: bool,
    ) -> Result<u64, DbErr> {
        let cmp = if positive { "<" } else { ">" };
        let res = txn
            .execute_raw(stmt(
                txn,
                &format!(
                    "INSERT INTO stream_positions (stream_name, instance_name, stream_id)
                     VALUES (?, ?, ?)
                     ON CONFLICT (stream_name, instance_name)
                     DO UPDATE SET stream_id = EXCLUDED.stream_id
                     WHERE stream_positions.stream_id {cmp} EXCLUDED.stream_id"
                ),
                vec![stream_name.into(), instance_name.into(), stream_id.into()],
            ))
            .await?;
        Ok(res.rows_affected())
    }

    /// Per-writer positions for one stream
    /// (`MultiWriterIdGenerator._load_current_ids`). The current token is the
    /// maximum across writers (see [`get_current_token`]); the decoded map is
    /// what `MultiWriterStreamToken` encodes.
    pub async fn get_positions_for_stream(
        db: &impl ConnectionTrait,
        stream_name: &str,
    ) -> Result<HashMap<String, i64>, DbErr> {
        let rows = db
            .query_all_raw(stmt(
                db,
                "SELECT instance_name, stream_id FROM stream_positions WHERE stream_name = ?",
                vec![stream_name.into()],
            ))
            .await?;
        let mut out = HashMap::with_capacity(rows.len());
        for row in rows {
            out.insert(row.try_get_by_index(0)?, row.try_get_by_index(1)?);
        }
        Ok(out)
    }

    /// Current token of a stream: `MAX(stream_positions.stream_id)` over the
    /// writer rows (0 when the stream has never been written).
    ///
    /// Because ids are allocated in the same transaction that advances the
    /// watermark, every id at or below this maximum has committed — there is
    /// no Synapse-style in-memory gap-skip to port and no MIN floor for an
    /// idle writer to stall the frontier on.
    pub async fn get_current_token(
        db: &impl ConnectionTrait,
        stream_name: &str,
    ) -> Result<i64, DbErr> {
        let row = db
            .query_one_raw(stmt(
                db,
                "SELECT MAX(stream_id) FROM stream_positions WHERE stream_name = ?",
                vec![stream_name.into()],
            ))
            .await?;
        match row {
            Some(row) => Ok(row.try_get_by_index::<Option<i64>>(0)?.unwrap_or(0)),
            None => Ok(0),
        }
    }

    /// One writer's watermark for a stream (0 when it has never written).
    /// Backs `MultiWriterIdGenerator.get_current_token_for_writer`.
    pub async fn get_current_token_for_writer(
        db: &impl ConnectionTrait,
        stream_name: &str,
        instance_name: &str,
    ) -> Result<i64, DbErr> {
        let row = db
            .query_one_raw(stmt(
                db,
                "SELECT stream_id FROM stream_positions WHERE stream_name = ? AND instance_name = ?",
                vec![stream_name.into(), instance_name.into()],
            ))
            .await?;
        match row {
            Some(row) => Ok(row.try_get_by_index(0)?),
            None => Ok(0),
        }
    }

    /// Delete `stream_positions` rows whose `instance_name` is not in the
    /// configured writer set (`MultiWriterIdGenerator._load_current_ids`
    /// startup hygiene). Stale rows for de-configured writers are never
    /// trusted again: a re-added writer starts fresh rather than resuming a
    /// stale position.
    pub async fn delete_stale_stream_positions(
        txn: &DatabaseTransaction,
        stream_name: &str,
        keep: &[String],
    ) -> Result<u64, DbErr> {
        let res = if keep.is_empty() {
            txn.execute_raw(stmt(
                txn,
                "DELETE FROM stream_positions WHERE stream_name = ?",
                vec![stream_name.into()],
            ))
            .await?
        } else {
            let mut values = Vec::with_capacity(keep.len() + 1);
            values.push(stream_name.into());
            values.extend(keep.iter().map(|name| Value::from(name.as_str())));
            let placeholders = vec!["?"; keep.len()].join(", ");
            txn.execute_raw(stmt(
                txn,
                &format!(
                    "DELETE FROM stream_positions
                     WHERE stream_name = ? AND instance_name NOT IN ({placeholders})"
                ),
                values,
            ))
            .await?
        };
        Ok(res.rows_affected())
    }
}

pub mod stream_id_alloc {
    use super::{allocate_ids, stmt};
    use sea_orm::{ConnectionTrait, DatabaseTransaction, DbErr};
    use shitpost_core::Result;

    /// Allocate `n` ids from the named stream sequence inside the caller's
    /// transaction. PostgreSQL would use `nextval`; we bump a
    /// `stream_sequences` row instead so one allocator works on all three
    /// backends and so a rollback hands the ids back (see the module docs).
    ///
    /// Returns the ids in allocation order: increasing, `[last_id - n + 1,
    /// ..., last_id]` of the new watermark. The sequences themselves are
    /// provisioned (or seeded) by the owning stream domain; a missing row is
    /// created at 0 on first allocation.
    pub async fn allocate_stream_ids(
        txn: &DatabaseTransaction,
        sequence_name: &str,
        n: u32,
    ) -> Result<Vec<i64>, DbErr> {
        allocate_ids(txn, sequence_name, i64::from(n), true).await
    }

    /// Backfill counterpart of [`allocate_stream_ids`]: ids decrease
    /// (`last_id` moves down) and are returned in allocation order — the
    /// first id handed out is the closest to zero (`[last_id + n - 1, ...,
    /// last_id]` of the new watermark). The backfill stream's current token
    /// is the MIN of the watermarks.
    pub async fn allocate_stream_ids_downward(
        txn: &DatabaseTransaction,
        sequence_name: &str,
        n: u32,
    ) -> Result<Vec<i64>, DbErr> {
        allocate_ids(txn, sequence_name, i64::from(n), false).await
    }

    /// Highest id handed out from the named sequence so far (0 when the
    /// sequence has never allocated). Synapse's
    /// `MultiWriterIdGenerator.get_max_allocated`.
    pub async fn get_max_allocated(
        db: &impl ConnectionTrait,
        sequence_name: &str,
    ) -> Result<i64, DbErr> {
        let row = db
            .query_one_raw(stmt(
                db,
                "SELECT last_id FROM stream_sequences WHERE stream_name = ?",
                vec![sequence_name.into()],
            ))
            .await?;
        match row {
            Some(row) => Ok(row.try_get_by_index(0)?),
            None => Ok(0),
        }
    }
}

pub mod cache_invalidation {
    use super::{decode_keys, encode_keys, json_text, opt_ts, stmt};
    use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseTransaction, DbErr};
    use shitpost_core::Result;

    /// Append one cache-invalidation row. Called from inside the same
    /// transaction as the durable write that made the cache stale
    /// (Synapse `_send_invalidation_to_replication`).
    ///
    /// Idempotent by `stream_id` uniqueness: a duplicate id is dropped, not
    /// an error, so a retried write cannot poison the caller's transaction
    /// and rows are only ever cache hints. `keys = None` means "invalidate
    /// everything for `cache_func`".
    pub async fn insert_invalidation(
        txn: &DatabaseTransaction,
        stream_id: i64,
        instance_name: &str,
        cache_func: &str,
        keys: Option<&[String]>,
        invalidation_ts: i64,
    ) -> Result<(), DbErr> {
        insert_invalidation_rows(
            txn,
            instance_name,
            &[InvalidationRow {
                stream_id,
                cache_func: cache_func.to_owned(),
                keys: keys.map(|k| k.to_vec()),
                invalidation_ts: Some(invalidation_ts),
            }],
        )
        .await
    }

    /// One cache-invalidation row for [`insert_invalidation_rows`].
    #[derive(Clone, Debug, PartialEq)]
    pub struct InvalidationRow {
        /// Pre-allocated `cache_invalidation_stream_seq` id (same
        /// transaction).
        pub stream_id: i64,
        pub cache_func: String,
        /// `None` = invalidate everything for `cache_func`.
        pub keys: Option<Vec<String>>,
        /// Wall-clock ms; retention only, never ordering.
        pub invalidation_ts: Option<i64>,
    }

    /// Bulk form of [`insert_invalidation`]
    /// (Synapse `_send_invalidation_to_replication_bulk`). Same transaction
    /// as the durable write; same duplicate-id drop.
    pub async fn insert_invalidation_rows(
        txn: &DatabaseTransaction,
        instance_name: &str,
        rows: &[InvalidationRow],
    ) -> Result<(), DbErr> {
        for row in rows {
            let keys = encode_keys(row.keys.as_deref())?;
            match txn.get_database_backend() {
                DatabaseBackend::MySql => {
                    txn.execute_raw(stmt(
                        txn,
                        "INSERT INTO cache_invalidation_stream_by_instance
                         (stream_id, instance_name, cache_func, keys, invalidation_ts)
                         VALUES (?, ?, ?, ?, ?)
                         ON DUPLICATE KEY UPDATE stream_id = stream_id",
                        vec![
                            row.stream_id.into(),
                            instance_name.into(),
                            row.cache_func.as_str().into(),
                            json_text(keys),
                            opt_ts(row.invalidation_ts),
                        ],
                    ))
                    .await?;
                }
                _ => {
                    txn.execute_raw(stmt(
                        txn,
                        "INSERT INTO cache_invalidation_stream_by_instance
                         (stream_id, instance_name, cache_func, keys, invalidation_ts)
                         VALUES (?, ?, ?, ?, ?)
                         ON CONFLICT (stream_id) DO NOTHING",
                        vec![
                            row.stream_id.into(),
                            instance_name.into(),
                            row.cache_func.as_str().into(),
                            json_text(keys),
                            opt_ts(row.invalidation_ts),
                        ],
                    ))
                    .await?;
                }
            }
        }
        Ok(())
    }

    /// Drain invalidations produced by one writer since `last_id`
    /// (exclusive), ordered by `stream_id` — Synapse `get_all_updated_caches`.
    /// Returns `(stream_id, cache_func, keys, invalidation_ts)` rows.
    ///
    /// Bounds are intentionally not current-token-capped: invalidations are
    /// idempotent, so duplicates are fine and latency is not.
    pub async fn get_all_updated_caches(
        txn: &DatabaseTransaction,
        instance_name: &str,
        last_id: i64,
        limit: u32,
    ) -> Result<Vec<(i64, String, Option<Vec<String>>, Option<i64>)>, DbErr> {
        get_all_updated_caches_conn(txn, instance_name, last_id, limit).await
    }

    /// Connection-taking twin of [`get_all_updated_caches`] for readers that
    /// are not already inside a transaction.
    pub async fn get_all_updated_caches_conn(
        db: &impl ConnectionTrait,
        instance_name: &str,
        last_id: i64,
        limit: u32,
    ) -> Result<Vec<(i64, String, Option<Vec<String>>, Option<i64>)>, DbErr> {
        let rows = db
            .query_all_raw(stmt(
                db,
                "SELECT stream_id, cache_func, keys, invalidation_ts
                 FROM cache_invalidation_stream_by_instance
                 WHERE stream_id > ? AND instance_name = ?
                 ORDER BY stream_id ASC
                 LIMIT ?",
                vec![
                    last_id.into(),
                    instance_name.into(),
                    i64::from(limit).into(),
                ],
            ))
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push((
                row.try_get_by_index(0)?,
                row.try_get_by_index(1)?,
                decode_keys(row.try_get_by_index(2)?)?,
                row.try_get_by_index(3)?,
            ));
        }
        Ok(out)
    }

    /// Delete expired invalidation rows — Synapse
    /// `_clean_up_batch_of_old_cache_invalidations` (7d retention).
    ///
    /// Batched exactly like Synapse: find the earliest `stream_id`, take the
    /// highest expired id within `[earliest, earliest + batch]` as the
    /// cutoff, and delete the contiguous `stream_id` range up to it. Rows
    /// with a NULL `invalidation_ts` are never expired (SQL NULL comparison),
    /// matching Synapse. Returns the number of rows deleted; background-task
    /// driven.
    pub async fn clean_up_cache_invalidations(
        txn: &DatabaseTransaction,
        before_ts: i64,
        batch: u32,
    ) -> Result<u64, DbErr> {
        let earliest: Option<i64> = match txn
            .query_one_raw(stmt(
                txn,
                "SELECT MIN(stream_id) FROM cache_invalidation_stream_by_instance",
                vec![],
            ))
            .await?
        {
            Some(row) => row.try_get_by_index(0)?,
            None => None,
        };
        let Some(earliest) = earliest else {
            return Ok(0);
        };

        let cutoff: Option<i64> = match txn
            .query_one_raw(stmt(
                txn,
                "SELECT stream_id FROM cache_invalidation_stream_by_instance
                 WHERE stream_id <= ? AND invalidation_ts <= ?
                 ORDER BY stream_id DESC
                 LIMIT 1",
                vec![(earliest + i64::from(batch)).into(), before_ts.into()],
            ))
            .await?
        {
            Some(row) => row.try_get_by_index(0)?,
            None => None,
        };
        let Some(cutoff) = cutoff else {
            return Ok(0);
        };

        let res = txn
            .execute_raw(stmt(
                txn,
                "DELETE FROM cache_invalidation_stream_by_instance
                 WHERE ? <= stream_id AND stream_id <= ?",
                vec![earliest.into(), cutoff.into()],
            ))
            .await?;
        Ok(res.rows_affected())
    }
}

pub mod worker_locks {
    use super::{LOCK_TIMEOUT_MS, is_unique_violation, stmt};
    use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseTransaction, DbErr};
    use shitpost_core::Result;

    /// Try to take the `(lock_name, lock_key)` mutex on behalf of
    /// `instance_name` with a fresh `token`.
    ///
    /// Single statement, Synapse `LockStore._try_acquire_lock`: insert, or
    /// steal when the existing row has timed out (`last_renewed_ts` older
    /// than [`LOCK_TIMEOUT_MS`]) or belongs to this instance name (a process
    /// that was killed and restarted). `Ok(true)` iff acquired. Advisory
    /// only — see the module docs.
    pub async fn try_acquire_lock(
        txn: &DatabaseTransaction,
        lock_name: &str,
        lock_key: &str,
        instance_name: &str,
        token: &str,
        now: i64,
    ) -> Result<bool, DbErr> {
        let cutoff = now - LOCK_TIMEOUT_MS;
        let acquired = match txn.get_database_backend() {
            // MySQL has no `ON CONFLICT ... DO UPDATE ... WHERE`; the
            // conditional UPDATE-then-INSERT has the same semantics and the
            // unique index on (lock_name, lock_key) closes the race.
            DatabaseBackend::MySql => {
                let updated = txn
                    .execute_raw(stmt(
                        txn,
                        "UPDATE worker_locks
                         SET token = ?, instance_name = ?, last_renewed_ts = ?
                         WHERE lock_name = ? AND lock_key = ?
                           AND (last_renewed_ts < ? OR instance_name = ?)",
                        vec![
                            token.into(),
                            instance_name.into(),
                            now.into(),
                            lock_name.into(),
                            lock_key.into(),
                            cutoff.into(),
                            instance_name.into(),
                        ],
                    ))
                    .await?
                    .rows_affected();
                if updated > 0 {
                    updated
                } else {
                    match txn
                        .execute_raw(stmt(
                            txn,
                            "INSERT INTO worker_locks
                             (lock_name, lock_key, instance_name, token, last_renewed_ts)
                             VALUES (?, ?, ?, ?, ?)
                             ON DUPLICATE KEY UPDATE token = token",
                            vec![
                                lock_name.into(),
                                lock_key.into(),
                                instance_name.into(),
                                token.into(),
                                now.into(),
                            ],
                        ))
                        .await
                    {
                        Ok(res) => res.rows_affected(),
                        Err(err) if is_unique_violation(&err) => 0,
                        Err(err) => return Err(err),
                    }
                }
            }
            _ => txn
                .execute_raw(stmt(
                    txn,
                    "INSERT INTO worker_locks
                     (lock_name, lock_key, instance_name, token, last_renewed_ts)
                     VALUES (?, ?, ?, ?, ?)
                     ON CONFLICT (lock_name, lock_key)
                     DO UPDATE SET
                         token = EXCLUDED.token,
                         instance_name = EXCLUDED.instance_name,
                         last_renewed_ts = EXCLUDED.last_renewed_ts
                     WHERE worker_locks.last_renewed_ts < ?
                        OR worker_locks.instance_name = EXCLUDED.instance_name",
                    vec![
                        lock_name.into(),
                        lock_key.into(),
                        instance_name.into(),
                        token.into(),
                        now.into(),
                        cutoff.into(),
                    ],
                ))
                .await?
                .rows_affected(),
        };
        Ok(acquired > 0)
    }

    /// Bump `last_renewed_ts` iff the row still holds `token`.
    /// `Ok(false)` means the lock was stolen (or reaped) — drop the lease.
    pub async fn renew_lock(
        txn: &DatabaseTransaction,
        lock_name: &str,
        lock_key: &str,
        token: &str,
        now: i64,
    ) -> Result<bool, DbErr> {
        let res = txn
            .execute_raw(stmt(
                txn,
                "UPDATE worker_locks SET last_renewed_ts = ?
                 WHERE lock_name = ? AND lock_key = ? AND token = ?",
                vec![now.into(), lock_name.into(), lock_key.into(), token.into()],
            ))
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Delete the row iff `token` matches. Idempotent: returns the number of
    /// rows deleted (0 when someone else already stole or released it).
    pub async fn release_lock(
        txn: &DatabaseTransaction,
        lock_name: &str,
        lock_key: &str,
        token: &str,
    ) -> Result<u64, DbErr> {
        let res = txn
            .execute_raw(stmt(
                txn,
                "DELETE FROM worker_locks WHERE lock_name = ? AND lock_key = ? AND token = ?",
                vec![lock_name.into(), lock_key.into(), token.into()],
            ))
            .await?;
        Ok(res.rows_affected())
    }

    /// Delete rows whose `last_renewed_ts` is older than `before_ts` (callers
    /// pass `now - LOCK_TIMEOUT_MS`). Background reaper; there is no
    /// in-process timer that is load-bearing.
    pub async fn reap_stale_locks(txn: &DatabaseTransaction, before_ts: i64) -> Result<u64, DbErr> {
        let res = txn
            .execute_raw(stmt(
                txn,
                "DELETE FROM worker_locks WHERE last_renewed_ts < ?",
                vec![before_ts.into()],
            ))
            .await?;
        Ok(res.rows_affected())
    }

    /// True when `token` is still the holder of `(lock_name, lock_key)`.
    /// Synapse's `Lock.is_still_valid`; lets a loop re-check its lease
    /// between items instead of trusting a local flag.
    pub async fn is_lock_still_valid(
        db: &impl ConnectionTrait,
        lock_name: &str,
        lock_key: &str,
        token: &str,
    ) -> Result<bool, DbErr> {
        let row = db
            .query_one_raw(stmt(
                db,
                "SELECT token FROM worker_locks WHERE lock_name = ? AND lock_key = ?",
                vec![lock_name.into(), lock_key.into()],
            ))
            .await?;
        match row {
            Some(row) => Ok(row.try_get_by_index::<String>(0)? == token),
            None => Ok(false),
        }
    }
}

pub mod worker_read_write_locks {
    use super::stmt;
    use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseTransaction, DbErr, Value};
    use shitpost_core::Result;

    /// Try to take `(lock_name, lock_key)` in read (`write == false`, shared)
    /// or write (`write == true`, exclusive) mode.
    ///
    /// Synapse does this with one INSERT whose constraints fail when the
    /// lock is held (`_try_acquire_read_write_lock_txn`); the mutual FKs
    /// against `worker_read_write_locks_mode` and the partial write-UNIQUE
    /// do the rejecting. We carry neither (no FKs, no partial index on
    /// SQLite), so the mode row is the serialization point instead — the
    /// upsert below only succeeds when the requested mode is free:
    ///
    /// * write: succeeds only when it inserts a **fresh** mode row, i.e. the
    ///   lock was completely free. Never steals.
    /// * read: joins an existing **read** mode (and bumps its token, which
    ///   takes the mode row lock so concurrent acquires serialise); fails on
    ///   a write mode.
    ///
    /// The holder row is written in the same transaction, and
    /// [`release_lock`] / [`reap_stale_locks`] keep the mode row in step
    /// (including Synapse's delta/80/04 delete-time token rematch). A
    /// failure is reported as `Err` (the design's "IntegrityError = failed
    /// acquire"): nothing is left behind. Advisory only.
    pub async fn try_acquire_read_write_lock(
        txn: &DatabaseTransaction,
        lock_name: &str,
        lock_key: &str,
        write: bool,
        instance_name: &str,
        token: &str,
        now: i64,
    ) -> Result<(), DbErr> {
        let acquired = upsert_mode_row(txn, lock_name, lock_key, write, token).await?;
        if !acquired {
            return Err(DbErr::Custom("read_write_lock_already_held".to_owned()));
        }
        txn.execute_raw(stmt(
            txn,
            "INSERT INTO worker_read_write_locks
             (lock_name, lock_key, instance_name, write_lock, token, last_renewed_ts)
             VALUES (?, ?, ?, ?, ?, ?)",
            vec![
                lock_name.into(),
                lock_key.into(),
                instance_name.into(),
                write.into(),
                token.into(),
                now.into(),
            ],
        ))
        .await?;
        Ok(())
    }

    /// Atomically acquire several read/write locks, all-or-nothing
    /// (Synapse `try_acquire_multi_read_write_lock`). On failure the locks
    /// acquired by this call are released again before returning `Err`, so a
    /// caller who commits anyway cannot observe a partial acquire. Locks are
    /// taken in (lock_name, lock_key) order so two concurrent multi-acquires
    /// cannot deadlock on the mode rows.
    pub async fn try_acquire_multi_read_write_lock(
        txn: &DatabaseTransaction,
        locks: &[(String, String, bool)],
        instance_name: &str,
        token: &str,
        now: i64,
    ) -> Result<(), DbErr> {
        let mut ordered: Vec<&(String, String, bool)> = locks.iter().collect();
        ordered.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));

        let mut taken: Vec<&(String, String, bool)> = Vec::with_capacity(ordered.len());
        for lock in ordered {
            match try_acquire_read_write_lock(
                txn,
                &lock.0,
                &lock.1,
                lock.2,
                instance_name,
                token,
                now,
            )
            .await
            {
                Ok(()) => taken.push(lock),
                Err(err) => {
                    for lock in taken.iter().rev() {
                        let _ = release_lock(txn, &lock.0, &lock.1, token).await?;
                    }
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    /// Bump `last_renewed_ts` iff the row still holds `token`.
    /// `Ok(false)` means the lease is gone — drop it.
    pub async fn renew_lock(
        txn: &DatabaseTransaction,
        lock_name: &str,
        lock_key: &str,
        token: &str,
        now: i64,
    ) -> Result<bool, DbErr> {
        let res = txn
            .execute_raw(stmt(
                txn,
                "UPDATE worker_read_write_locks SET last_renewed_ts = ?
                 WHERE lock_name = ? AND lock_key = ? AND token = ?",
                vec![now.into(), lock_name.into(), lock_key.into(), token.into()],
            ))
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Delete the holder row iff `token` matches, then re-attach the mode
    /// row to a remaining holder or drop it. Idempotent; returns the number
    /// of holder rows deleted.
    ///
    /// The mode maintenance is what Synapse's delete trigger does
    /// (delta/80/04): pick any remaining holder's token as the mode token,
    /// or delete the mode row when none remain so the lock is completely
    /// free again. Synapse's extra "only if mode.token == OLD.token" guard is
    /// a trigger deadlock workaround; here every release repairs the
    /// invariant unconditionally (lock ordering is holders -> mode) and
    /// [`reap_stale_locks`] sweeps any orphan.
    pub async fn release_lock(
        txn: &DatabaseTransaction,
        lock_name: &str,
        lock_key: &str,
        token: &str,
    ) -> Result<u64, DbErr> {
        let res = txn
            .execute_raw(stmt(
                txn,
                "DELETE FROM worker_read_write_locks
                 WHERE lock_name = ? AND lock_key = ? AND token = ?",
                vec![lock_name.into(), lock_key.into(), token.into()],
            ))
            .await?;
        if res.rows_affected() > 0 {
            maintain_mode_row(txn, lock_name, lock_key).await?;
        }
        Ok(res.rows_affected())
    }

    /// Delete holder rows whose `last_renewed_ts` is older than `before_ts`
    /// (callers pass `now - LOCK_TIMEOUT_MS`), repair their mode rows, and
    /// sweep mode rows left without any holder. Background reaper.
    pub async fn reap_stale_locks(txn: &DatabaseTransaction, before_ts: i64) -> Result<u64, DbErr> {
        let stale = txn
            .query_all_raw(stmt(
                txn,
                "SELECT DISTINCT lock_name, lock_key FROM worker_read_write_locks
                 WHERE last_renewed_ts < ?",
                vec![before_ts.into()],
            ))
            .await?;
        let mut keys: Vec<(String, String)> = Vec::with_capacity(stale.len());
        for row in stale {
            keys.push((row.try_get_by_index(0)?, row.try_get_by_index(1)?));
        }

        let res = txn
            .execute_raw(stmt(
                txn,
                "DELETE FROM worker_read_write_locks WHERE last_renewed_ts < ?",
                vec![before_ts.into()],
            ))
            .await?;

        for (lock_name, lock_key) in &keys {
            maintain_mode_row(txn, lock_name, lock_key).await?;
        }

        // Orphan sweep: a crash between statements must not leave a mode row
        // that no holder references (it would make the lock unacquirable).
        txn.execute_raw(stmt(
            txn,
            "DELETE FROM worker_read_write_locks_mode
             WHERE NOT EXISTS (
                 SELECT 1 FROM worker_read_write_locks
                 WHERE worker_read_write_locks.lock_name = worker_read_write_locks_mode.lock_name
                   AND worker_read_write_locks.lock_key = worker_read_write_locks_mode.lock_key
             )",
            vec![],
        ))
        .await?;

        Ok(res.rows_affected())
    }

    /// True when `token` is still one of the holders of `(lock_name, lock_key)`.
    pub async fn is_lock_still_valid(
        db: &impl ConnectionTrait,
        lock_name: &str,
        lock_key: &str,
        token: &str,
    ) -> Result<bool, DbErr> {
        let row = db
            .query_one_raw(stmt(
                db,
                "SELECT 1 FROM worker_read_write_locks
                 WHERE lock_name = ? AND lock_key = ? AND token = ?",
                vec![lock_name.into(), lock_key.into(), token.into()],
            ))
            .await?;
        Ok(row.is_some())
    }

    /// One mode upsert = one acquire attempt. Returns whether the mode was
    /// free for `write`. Exception-free (`ON CONFLICT ... WHERE`, or the
    /// MySQL no-op-duplicate form) so a failed acquire cannot abort a
    /// caller's PostgreSQL transaction.
    async fn upsert_mode_row(
        txn: &DatabaseTransaction,
        lock_name: &str,
        lock_key: &str,
        write: bool,
        token: &str,
    ) -> Result<bool, DbErr> {
        let res = match txn.get_database_backend() {
            // ON DUPLICATE KEY UPDATE assigns the existing value when the
            // mode is held in a way we must not join (a write acquire seeing
            // any mode row; a read acquire seeing a write mode), so
            // `rows_affected == 0` means "not acquired". MySQL counts
            // *changed* rows, and these no-op assignments change nothing.
            DatabaseBackend::MySql => {
                let join_reads = if write {
                    "token = token"
                } else {
                    "token = IF(worker_read_write_locks_mode.write_lock = 0, VALUES(token), worker_read_write_locks_mode.token)"
                };
                txn.execute_raw(stmt(
                    txn,
                    &format!(
                        "INSERT INTO worker_read_write_locks_mode
                         (lock_name, lock_key, write_lock, token)
                         VALUES (?, ?, ?, ?)
                         ON DUPLICATE KEY UPDATE {join_reads}"
                    ),
                    vec![
                        lock_name.into(),
                        lock_key.into(),
                        write.into(),
                        token.into(),
                    ],
                ))
                .await?
            }
            _ => {
                // Write: `WHERE FALSE` never steals an existing mode row, so
                // the insert only reports success when the lock was free.
                // Read: join an existing read mode (and take its row lock by
                // updating the token) or insert a fresh read mode.
                let conflict_guard = if write {
                    "FALSE"
                } else {
                    "worker_read_write_locks_mode.write_lock = EXCLUDED.write_lock"
                };
                txn.execute_raw(stmt(
                    txn,
                    &format!(
                        "INSERT INTO worker_read_write_locks_mode
                         (lock_name, lock_key, write_lock, token)
                         VALUES (?, ?, ?, ?)
                         ON CONFLICT (lock_name, lock_key)
                         DO UPDATE SET token = EXCLUDED.token
                         WHERE {conflict_guard}"
                    ),
                    vec![
                        lock_name.into(),
                        lock_key.into(),
                        write.into(),
                        token.into(),
                    ],
                ))
                .await?
            }
        };
        Ok(res.rows_affected() > 0)
    }

    /// Keep `worker_read_write_locks_mode` pointing at a live holder of
    /// `(lock_name, lock_key)`, or delete it when the lock is completely
    /// free (Synapse's upsert/delete triggers, done in the repository
    /// because we carry no triggers and no FKs).
    async fn maintain_mode_row(
        txn: &DatabaseTransaction,
        lock_name: &str,
        lock_key: &str,
    ) -> Result<(), DbErr> {
        let remaining = txn
            .query_one_raw(stmt(
                txn,
                "SELECT token FROM worker_read_write_locks
                 WHERE lock_name = ? AND lock_key = ?
                 LIMIT 1",
                vec![lock_name.into(), lock_key.into()],
            ))
            .await?;
        match remaining {
            Some(row) => {
                let token: String = row.try_get_by_index(0)?;
                txn.execute_raw(stmt(
                    txn,
                    "UPDATE worker_read_write_locks_mode SET token = ?
                     WHERE lock_name = ? AND lock_key = ?",
                    vec![Value::from(token), lock_name.into(), lock_key.into()],
                ))
                .await?;
            }
            None => {
                txn.execute_raw(stmt(
                    txn,
                    "DELETE FROM worker_read_write_locks_mode
                     WHERE lock_name = ? AND lock_key = ?",
                    vec![lock_name.into(), lock_key.into()],
                ))
                .await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    //! Round-trip coverage for every write/read pair against SQLite
    //! in-memory, running the real `0700_streams.sql` DDL. These tests pin
    //! the SQL semantics the whole tree depends on: monotonic watermarks,
    //! rollback-safe allocation, idempotent cache rows, and the lock
    //! acquire/renew/release/reap state machine (including the mode-row
    //! invariant of `worker_read_write_locks`).

    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};
    use std::collections::HashMap;

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        apply_migration(&db).await;
        db
    }

    /// Run `migrations/0700_streams.sql` on `db` (comment lines stripped so
    /// the commented-out PostgreSQL-only partial index is not executed).
    async fn apply_migration(db: &DatabaseConnection) {
        let sql = concat!(
            include_str!("../migrations/0700_streams.sql"),
            "\n",
            include_str!("../migrations/1900_membership_projection.sql"),
            "\n",
            include_str!("../migrations/3100_instance_aliases.sql")
        );
        let body: String = sql
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        for chunk in body.split(';') {
            let chunk = chunk.trim();
            if chunk.is_empty() {
                continue;
            }
            db.execute_unprepared(chunk)
                .await
                .expect("migration statement");
        }
    }

    fn keys(v: &[&str]) -> Option<Vec<String>> {
        Some(v.iter().map(|s| (*s).to_owned()).collect())
    }

    #[tokio::test]
    async fn record_instance_preserves_aliases_and_checks_id_ownership() {
        let db = test_db().await;
        stream_positions::record_instance(&db, "master", 7)
            .await
            .unwrap();
        stream_positions::record_instance(&db, "master", 9)
            .await
            .unwrap();
        stream_positions::record_instance(&db, "master", 9)
            .await
            .unwrap();
        let mut ids = stream_positions::get_all_instances(&db)
            .await
            .unwrap()
            .into_iter()
            .filter(|(_, name)| name == "master")
            .map(|(id, _)| id)
            .collect::<Vec<_>>();
        ids.sort();
        assert_eq!(ids, [7, 9]);
        assert!(
            stream_positions::record_instance(&db, "other", 9)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn instance_map_round_trip() {
        let db = test_db().await;

        let a1 = stream_positions::get_id_for_instance(&db, "worker-a")
            .await
            .unwrap();
        let a2 = stream_positions::get_id_for_instance(&db, "worker-a")
            .await
            .unwrap();
        assert_eq!(a1, a2, "same name must map to the same id (no serial burn)");

        let b = stream_positions::get_id_for_instance(&db, "worker-b")
            .await
            .unwrap();
        assert_ne!(a1, b);

        assert_eq!(
            stream_positions::get_name_from_instance_id(&db, a1)
                .await
                .unwrap(),
            "worker-a"
        );
        assert_eq!(
            stream_positions::get_name_from_instance_id(&db, b)
                .await
                .unwrap(),
            "worker-b"
        );
        let err = stream_positions::get_name_from_instance_id(&db, 999)
            .await
            .unwrap_err();
        assert!(matches!(err, DbErr::RecordNotFound(_)));

        assert_eq!(
            stream_positions::get_all_instances(&db).await.unwrap(),
            vec![(a1, "worker-a".to_owned()), (b, "worker-b".to_owned())]
        );
    }

    #[tokio::test]
    async fn instance_id_allocation_is_rollback_safe() {
        let db = test_db().await;

        let txn = db.begin().await.unwrap();
        let id = stream_positions::get_id_for_instance(&txn, "worker-a")
            .await
            .unwrap();
        txn.rollback().await.unwrap();

        // The rolled-back id is given back: the next allocation reuses the
        // slot instead of leaving a hole (allocation lives in the caller's
        // transaction).
        let id2 = stream_positions::get_id_for_instance(&db, "worker-a")
            .await
            .unwrap();
        assert_eq!(id, id2);
    }

    #[tokio::test]
    async fn advance_stream_position_is_monotonic_per_direction() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();

        assert_eq!(
            stream_positions::advance_stream_position(&txn, "events", "worker-a", 5, true)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            stream_positions::advance_stream_position(&txn, "events", "worker-a", 3, true)
                .await
                .unwrap(),
            0,
            "a positive stream must never move backwards"
        );
        assert_eq!(
            stream_positions::advance_stream_position(&txn, "events", "worker-a", 7, true)
                .await
                .unwrap(),
            1
        );

        assert_eq!(
            stream_positions::advance_stream_position(&txn, "backfill", "worker-a", -5, false)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            stream_positions::advance_stream_position(&txn, "backfill", "worker-a", -3, false)
                .await
                .unwrap(),
            0,
            "a backfill stream must never move towards zero"
        );
        txn.commit().await.unwrap();

        assert_eq!(
            stream_positions::get_current_token_for_writer(&db, "events", "worker-a")
                .await
                .unwrap(),
            7
        );
        assert_eq!(
            stream_positions::get_current_token_for_writer(&db, "backfill", "worker-a")
                .await
                .unwrap(),
            -5
        );
    }

    #[tokio::test]
    async fn positions_and_current_token_are_max_across_writers() {
        let db = test_db().await;

        assert_eq!(
            stream_positions::get_current_token(&db, "to_device")
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            stream_positions::get_positions_for_stream(&db, "to_device")
                .await
                .unwrap(),
            HashMap::new()
        );

        let txn = db.begin().await.unwrap();
        stream_positions::advance_stream_position(&txn, "to_device", "worker-a", 4, true)
            .await
            .unwrap();
        stream_positions::advance_stream_position(&txn, "to_device", "worker-b", 9, true)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let mut expected = HashMap::new();
        expected.insert("worker-a".to_owned(), 4_i64);
        expected.insert("worker-b".to_owned(), 9);
        assert_eq!(
            stream_positions::get_positions_for_stream(&db, "to_device")
                .await
                .unwrap(),
            expected
        );
        assert_eq!(
            stream_positions::get_current_token(&db, "to_device")
                .await
                .unwrap(),
            9
        );
    }

    #[tokio::test]
    async fn delete_stale_stream_positions_keeps_configured_writers() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        for (instance, id) in [("worker-a", 1), ("worker-b", 2), ("worker-c", 3)] {
            stream_positions::advance_stream_position(&txn, "events", instance, id, true)
                .await
                .unwrap();
        }
        let deleted = stream_positions::delete_stale_stream_positions(
            &txn,
            "events",
            &["worker-a".to_owned(), "worker-c".to_owned()],
        )
        .await
        .unwrap();
        assert_eq!(deleted, 1);
        txn.commit().await.unwrap();

        let positions = stream_positions::get_positions_for_stream(&db, "events")
            .await
            .unwrap();
        assert_eq!(positions.len(), 2);
        assert!(!positions.contains_key("worker-b"));

        // An empty keep set clears the stream entirely (startup of a solo writer).
        let txn = db.begin().await.unwrap();
        let deleted = stream_positions::delete_stale_stream_positions(&txn, "events", &[])
            .await
            .unwrap();
        assert_eq!(deleted, 2);
        txn.commit().await.unwrap();
        assert!(
            stream_positions::get_positions_for_stream(&db, "events")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn allocate_stream_ids_hands_out_gap_free_ranges() {
        let db = test_db().await;

        let txn = db.begin().await.unwrap();
        let ids = stream_id_alloc::allocate_stream_ids(&txn, "events_stream_seq", 3)
            .await
            .unwrap();
        assert_eq!(ids, vec![1, 2, 3]);
        let ids = stream_id_alloc::allocate_stream_ids(&txn, "events_stream_seq", 2)
            .await
            .unwrap();
        assert_eq!(ids, vec![4, 5]);
        txn.commit().await.unwrap();

        assert_eq!(
            stream_id_alloc::get_max_allocated(&db, "events_stream_seq")
                .await
                .unwrap(),
            5
        );
        assert_eq!(
            stream_id_alloc::get_max_allocated(&db, "never_used")
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn allocate_stream_ids_is_rollback_safe() {
        let db = test_db().await;

        let txn = db.begin().await.unwrap();
        let ids = stream_id_alloc::allocate_stream_ids(&txn, "to_device_sequence", 2)
            .await
            .unwrap();
        assert_eq!(ids, vec![1, 2]);
        txn.rollback().await.unwrap();

        // No reservation table, no hole: the rolled-back ids come back.
        let txn = db.begin().await.unwrap();
        let ids = stream_id_alloc::allocate_stream_ids(&txn, "to_device_sequence", 2)
            .await
            .unwrap();
        assert_eq!(ids, vec![1, 2]);
        txn.commit().await.unwrap();

        let txn = db.begin().await.unwrap();
        let ids = stream_id_alloc::allocate_stream_ids(&txn, "to_device_sequence", 1)
            .await
            .unwrap();
        assert_eq!(ids, vec![3]);
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn allocate_stream_ids_downward_allocates_towards_negative() {
        let db = test_db().await;

        let txn = db.begin().await.unwrap();
        let ids =
            stream_id_alloc::allocate_stream_ids_downward(&txn, "events_backfill_stream_seq", 3)
                .await
                .unwrap();
        // Allocation order: the first id handed out is closest to zero.
        assert_eq!(ids, vec![-1, -2, -3]);
        let ids =
            stream_id_alloc::allocate_stream_ids_downward(&txn, "events_backfill_stream_seq", 2)
                .await
                .unwrap();
        assert_eq!(ids, vec![-4, -5]);
        txn.commit().await.unwrap();

        assert_eq!(
            stream_id_alloc::get_max_allocated(&db, "events_backfill_stream_seq")
                .await
                .unwrap(),
            -5
        );
    }

    #[tokio::test]
    async fn cache_invalidation_round_trip() {
        let db = test_db().await;

        let txn = db.begin().await.unwrap();
        stream_id_alloc::allocate_stream_ids(&txn, "cache_invalidation_stream_seq", 2)
            .await
            .unwrap();
        cache_invalidation::insert_invalidation(
            &txn,
            1,
            "worker-a",
            "get_room_name",
            keys(&["!room:example.com"]).as_deref(),
            1_000,
        )
        .await
        .unwrap();
        cache_invalidation::insert_invalidation(&txn, 2, "worker-a", "get_user_by_id", None, 1_001)
            .await
            .unwrap();
        // Idempotent by stream_id: the duplicate is dropped, not an error.
        cache_invalidation::insert_invalidation(
            &txn,
            1,
            "worker-a",
            "get_room_name",
            keys(&["duplicate"]).as_deref(),
            1_002,
        )
        .await
        .unwrap();
        cache_invalidation::insert_invalidation(&txn, 3, "worker-b", "other", None, 1_003)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let txn = db.begin().await.unwrap();
        let updates = cache_invalidation::get_all_updated_caches(&txn, "worker-a", 0, 10)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(
            updates,
            vec![
                (
                    1,
                    "get_room_name".to_owned(),
                    keys(&["!room:example.com"]),
                    Some(1_000)
                ),
                (2, "get_user_by_id".to_owned(), None, Some(1_001)),
            ],
            "rows drain in stream_id order and per writer"
        );

        let txn = db.begin().await.unwrap();
        let updates = cache_invalidation::get_all_updated_caches(&txn, "worker-a", 1, 10)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(updates.len(), 1, "last_id is exclusive");
        assert_eq!(updates[0].0, 2);

        let txn = db.begin().await.unwrap();
        let updates = cache_invalidation::get_all_updated_caches(&txn, "worker-a", 0, 1)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(updates.len(), 1, "limit is honoured");
    }

    #[tokio::test]
    async fn cache_invalidation_bulk_and_cleanup() {
        let db = test_db().await;

        let txn = db.begin().await.unwrap();
        cache_invalidation::insert_invalidation_rows(
            &txn,
            "worker-a",
            &[
                cache_invalidation::InvalidationRow {
                    stream_id: 1,
                    cache_func: "get_members".to_owned(),
                    keys: keys(&["!room:example.com"]),
                    invalidation_ts: Some(10),
                },
                cache_invalidation::InvalidationRow {
                    stream_id: 2,
                    cache_func: "get_members".to_owned(),
                    keys: keys(&["!other:example.com"]),
                    invalidation_ts: Some(20),
                },
                cache_invalidation::InvalidationRow {
                    stream_id: 3,
                    cache_func: "unread".to_owned(),
                    keys: None,
                    invalidation_ts: Some(30),
                },
            ],
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();

        // A batch that expires only the first two rows deletes the
        // contiguous stream_id range up to the cutoff (Synapse's cleanup).
        let txn = db.begin().await.unwrap();
        let deleted = cache_invalidation::clean_up_cache_invalidations(&txn, 25, 100)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(deleted, 2);

        let updates = cache_invalidation::get_all_updated_caches_conn(&db, "worker-a", 0, 10)
            .await
            .unwrap();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].0, 3);
        assert_eq!(updates[0].1, "unread");

        // Nothing expired -> nothing deleted.
        let txn = db.begin().await.unwrap();
        let deleted = cache_invalidation::clean_up_cache_invalidations(&txn, 5, 100)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(deleted, 0);
    }

    #[tokio::test]
    async fn worker_locks_acquire_renew_release() {
        let db = test_db().await;

        let txn = db.begin().await.unwrap();
        assert!(
            worker_locks::try_acquire_lock(&txn, "notify", "room", "worker-a", "token-a", 1_000)
                .await
                .unwrap()
        );
        txn.commit().await.unwrap();

        let txn = db.begin().await.unwrap();
        assert!(
            !worker_locks::try_acquire_lock(&txn, "notify", "room", "worker-b", "token-b", 1_100)
                .await
                .unwrap(),
            "a live lease must block another instance"
        );
        // Synapse lets the same instance name take its own lock over (a
        // restarted process must not dead-lock against its predecessor).
        assert!(
            worker_locks::try_acquire_lock(&txn, "notify", "room", "worker-a", "token-a2", 1_100)
                .await
                .unwrap()
        );
        txn.commit().await.unwrap();

        let txn = db.begin().await.unwrap();
        assert!(
            !worker_locks::renew_lock(&txn, "notify", "room", "token-a", 1_200)
                .await
                .unwrap(),
            "the stolen token must not renew"
        );
        assert!(
            worker_locks::renew_lock(&txn, "notify", "room", "token-a2", 1_200)
                .await
                .unwrap()
        );
        assert!(
            worker_locks::is_lock_still_valid(&txn, "notify", "room", "token-a2")
                .await
                .unwrap()
        );
        assert_eq!(
            worker_locks::release_lock(&txn, "notify", "room", "token-a")
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            worker_locks::release_lock(&txn, "notify", "room", "token-a2")
                .await
                .unwrap(),
            1
        );
        txn.commit().await.unwrap();

        assert!(
            !worker_locks::is_lock_still_valid(&db, "notify", "room", "token-a2")
                .await
                .unwrap()
        );

        let txn = db.begin().await.unwrap();
        assert!(
            worker_locks::try_acquire_lock(&txn, "notify", "room", "worker-b", "token-b", 1_300)
                .await
                .unwrap(),
            "the lock must be free after release"
        );
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn worker_locks_timeout_and_reap() {
        let db = test_db().await;

        let txn = db.begin().await.unwrap();
        assert!(
            worker_locks::try_acquire_lock(&txn, "notify", "room", "worker-a", "token-a", 1_000)
                .await
                .unwrap()
        );
        txn.commit().await.unwrap();

        // At the exact timeout boundary the lease still holds; one ms later
        // it is stealable. `cutoff` is Synapse's `now - _LOCK_TIMEOUT`.
        let txn = db.begin().await.unwrap();
        let boundary = 1_000 + LOCK_TIMEOUT_MS;
        assert!(
            !worker_locks::try_acquire_lock(
                &txn, "notify", "room", "worker-b", "token-b", boundary
            )
            .await
            .unwrap()
        );
        assert!(
            worker_locks::try_acquire_lock(
                &txn,
                "notify",
                "room",
                "worker-b",
                "token-b",
                boundary + 1
            )
            .await
            .unwrap()
        );
        txn.commit().await.unwrap();

        // The stolen lease was renewed at boundary + 1, so it is fresh: the
        // reaper takes `last_renewed_ts < before_ts` (callers pass
        // `now - LOCK_TIMEOUT_MS`).
        let txn = db.begin().await.unwrap();
        let reaped = worker_locks::reap_stale_locks(&txn, boundary + 1)
            .await
            .unwrap();
        assert_eq!(reaped, 0, "a fresh lease is not reaped");
        assert!(
            worker_locks::try_acquire_lock(
                &txn,
                "notify",
                "other",
                "worker-a",
                "token-c",
                boundary + 1
            )
            .await
            .unwrap()
        );
        let reaped = worker_locks::reap_stale_locks(&txn, boundary + 2)
            .await
            .unwrap();
        assert_eq!(reaped, 2, "both leases expire together");
        txn.commit().await.unwrap();

        let txn = db.begin().await.unwrap();
        assert!(
            worker_locks::try_acquire_lock(
                &txn,
                "notify",
                "room",
                "worker-c",
                "token-d",
                boundary + 3
            )
            .await
            .unwrap(),
            "the lock must be free after the reaper ran"
        );
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn read_write_locks_readers_share_writer_excludes() {
        let db = test_db().await;

        let txn = db.begin().await.unwrap();
        worker_read_write_locks::try_acquire_read_write_lock(
            &txn,
            "state",
            "!room:example.com",
            false,
            "worker-a",
            "token-a",
            1_000,
        )
        .await
        .unwrap();
        worker_read_write_locks::try_acquire_read_write_lock(
            &txn,
            "state",
            "!room:example.com",
            false,
            "worker-b",
            "token-b",
            1_000,
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();

        // Readers coexist; a writer cannot barge in.
        let txn = db.begin().await.unwrap();
        let err = worker_read_write_locks::try_acquire_read_write_lock(
            &txn,
            "state",
            "!room:example.com",
            true,
            "worker-c",
            "token-c",
            1_100,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, DbErr::Custom(_)),
            "write must fail while readers hold"
        );
        txn.commit().await.unwrap();

        // Drop one reader: still read-held.
        let txn = db.begin().await.unwrap();
        assert_eq!(
            worker_read_write_locks::release_lock(&txn, "state", "!room:example.com", "token-a")
                .await
                .unwrap(),
            1
        );
        let err = worker_read_write_locks::try_acquire_read_write_lock(
            &txn,
            "state",
            "!room:example.com",
            true,
            "worker-c",
            "token-c",
            1_200,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DbErr::Custom(_)));
        txn.commit().await.unwrap();

        // Drop the last reader: the mode row goes with it and a writer is free.
        let txn = db.begin().await.unwrap();
        assert_eq!(
            worker_read_write_locks::release_lock(&txn, "state", "!room:example.com", "token-b")
                .await
                .unwrap(),
            1
        );
        worker_read_write_locks::try_acquire_read_write_lock(
            &txn,
            "state",
            "!room:example.com",
            true,
            "worker-c",
            "token-c",
            1_300,
        )
        .await
        .unwrap();
        // A reader cannot join a write lock.
        let err = worker_read_write_locks::try_acquire_read_write_lock(
            &txn,
            "state",
            "!room:example.com",
            false,
            "worker-a",
            "token-a",
            1_300,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DbErr::Custom(_)));
        txn.commit().await.unwrap();

        assert!(
            worker_read_write_locks::is_lock_still_valid(
                &db,
                "state",
                "!room:example.com",
                "token-c"
            )
            .await
            .unwrap()
        );
        assert!(
            !worker_read_write_locks::is_lock_still_valid(
                &db,
                "state",
                "!room:example.com",
                "token-a"
            )
            .await
            .unwrap()
        );
    }

    #[tokio::test]
    async fn read_write_locks_renew_release_is_token_scoped() {
        let db = test_db().await;

        let txn = db.begin().await.unwrap();
        worker_read_write_locks::try_acquire_read_write_lock(
            &txn, "state", "k", true, "worker-a", "token-a", 1_000,
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();

        let txn = db.begin().await.unwrap();
        assert!(
            !worker_read_write_locks::renew_lock(&txn, "state", "k", "token-wrong", 1_100)
                .await
                .unwrap()
        );
        assert!(
            worker_read_write_locks::renew_lock(&txn, "state", "k", "token-a", 1_100)
                .await
                .unwrap()
        );
        assert_eq!(
            worker_read_write_locks::release_lock(&txn, "state", "k", "token-wrong")
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            worker_read_write_locks::release_lock(&txn, "state", "k", "token-a")
                .await
                .unwrap(),
            1
        );
        // Idempotent release leaves the lock completely free.
        assert_eq!(
            worker_read_write_locks::release_lock(&txn, "state", "k", "token-a")
                .await
                .unwrap(),
            0
        );
        worker_read_write_locks::try_acquire_read_write_lock(
            &txn, "state", "k", true, "worker-b", "token-b", 1_200,
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn multi_read_write_lock_is_all_or_nothing() {
        let db = test_db().await;

        // First, hold one of the two locks so the multi-acquire must fail.
        let txn = db.begin().await.unwrap();
        worker_read_write_locks::try_acquire_read_write_lock(
            &txn, "state", "room-2", false, "worker-x", "token-x", 1_000,
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();

        let txn = db.begin().await.unwrap();
        let err = worker_read_write_locks::try_acquire_multi_read_write_lock(
            &txn,
            &[
                ("state".to_owned(), "room-1".to_owned(), true),
                ("state".to_owned(), "room-2".to_owned(), true),
            ],
            "worker-a",
            "token-a",
            1_100,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DbErr::Custom(_)));
        txn.commit().await.unwrap();

        // room-1 must NOT be left held by the failed call.
        let txn = db.begin().await.unwrap();
        worker_read_write_locks::try_acquire_read_write_lock(
            &txn, "state", "room-1", true, "worker-b", "token-b", 1_200,
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();

        // Free the contested lock and retry: all-or-nothing succeeds.
        let txn = db.begin().await.unwrap();
        worker_read_write_locks::release_lock(&txn, "state", "room-2", "token-x")
            .await
            .unwrap();
        worker_read_write_locks::try_acquire_multi_read_write_lock(
            &txn,
            &[
                ("state".to_owned(), "room-2".to_owned(), true),
                ("state".to_owned(), "room-3".to_owned(), true),
            ],
            "worker-a",
            "token-a",
            1_300,
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn read_write_locks_reap_cleans_mode_rows() {
        let db = test_db().await;

        let txn = db.begin().await.unwrap();
        worker_read_write_locks::try_acquire_read_write_lock(
            &txn, "state", "k", true, "worker-a", "token-a", 1_000,
        )
        .await
        .unwrap();
        worker_read_write_locks::try_acquire_read_write_lock(
            &txn, "state", "j", false, "worker-b", "token-b", 1_000,
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();

        let txn = db.begin().await.unwrap();
        // `before_ts` is the cutoff (`now - LOCK_TIMEOUT_MS`): a row is
        // reaped when `last_renewed_ts < before_ts`.
        let reaped = worker_read_write_locks::reap_stale_locks(&txn, 1_000)
            .await
            .unwrap();
        assert_eq!(reaped, 0);
        txn.commit().await.unwrap();

        let txn = db.begin().await.unwrap();
        let reaped = worker_read_write_locks::reap_stale_locks(&txn, 1_001)
            .await
            .unwrap();
        assert_eq!(reaped, 2);
        txn.commit().await.unwrap();

        // Without the mode rows being reaped too, these acquires would fail
        // against orphaned mode rows.
        let txn = db.begin().await.unwrap();
        worker_read_write_locks::try_acquire_read_write_lock(
            &txn, "state", "k", true, "worker-c", "token-c", 2_000,
        )
        .await
        .unwrap();
        worker_read_write_locks::try_acquire_read_write_lock(
            &txn, "state", "j", true, "worker-c", "token-c", 2_000,
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
    }
}
