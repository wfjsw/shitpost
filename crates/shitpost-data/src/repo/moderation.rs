//! Repository free functions for the `moderation` domain.
//!
//! Ports the CS report paths (`rest/client/report.py`,
//! `storage/databases/main/{event,room,user}_reports` stores) and the admin
//! user-flag toggles to free functions over SeaORM connections. No `&self`,
//! no caches, no process-local state.
//!
//! Report ids are allocated from the durable `stream_sequences` rows
//! `event_reports_id_seq` / `room_reports_id_seq` / `user_reports_id_seq`
//! (the "IdGenerator -> DB sequence / max-id inside a transaction"
//! substitution for Synapse's process-local `IdGenerator`). The counter bump
//! is one atomic `last_id = last_id + 1` statement, so it is rollback-safe
//! and cannot hand out the same id twice when two processes race — provided
//! the caller runs it **inside the transaction that owns the insert** (pass
//! that `&DatabaseTransaction` here; it satisfies `&impl ConnectionTrait`).
//! From a bare connection the bump and the readback are two statements and
//! can race; the report handlers always have a transaction open.
//!
//! `users` is NOT this domain's table (accounts owns the CREATE TABLE
//! including `shadow_banned` / `suspended` / `locked`); the set/get functions
//! below are free functions on that row — and they are the ONE owner of the
//! flag writes (`accounts` delegates here), so every caller shares one error
//! contract. Rejected/outlier events are excluded from report queries by
//! [`event_is_reportable`] (always-true filters, RESOLVED
//! `events-rejection-outlier`).

#![allow(clippy::too_many_arguments)] // signatures match the design

use crate::entity::{event_reports, room_reports, user_reports, users};
use sea_orm::entity::prelude::*;
use sea_orm::{IntoActiveModel, Set, Statement};
use shitpost_core::{ApiError, Result};

fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<sea_orm::Value>) -> Statement {
    crate::repo::sql_stmt(db.get_database_backend(), sql, values)
}

/// Bump the named `stream_sequences` row and return its new `last_id`.
/// See the module docs for the transaction requirement — this is the shared
/// `streams::allocate_ids` allocator (provision-on-first-use + row-locking
/// bump), not a second copy of it.
async fn next_report_id(db: &impl ConnectionTrait, sequence_name: &str) -> Result<i64, DbErr> {
    let mut ids = crate::repo::streams::allocate_ids(db, sequence_name, 1, true).await?;
    ids.pop()
        .ok_or_else(|| DbErr::Custom(format!("{sequence_name}: allocator returned no id")))
}

/// Insert a row into `event_reports` (reportEvent). Allocates the report id
/// from the `event_reports_id_seq` durable sequence. Returns the new id.
pub async fn add_event_report(
    conn: &impl ConnectionTrait,
    room_id: &str,
    event_id: &str,
    user_id: &str,
    reason: Option<&str>,
    content: serde_json::Value,
    received_ts: i64,
) -> Result<i64, DbErr> {
    let id = next_report_id(conn, "event_reports_id_seq").await?;
    let content = if content.is_null() {
        None
    } else {
        Some(
            serde_json::to_string(&content)
                .map_err(|e| DbErr::Custom(format!("event_reports.content: {e}")))?,
        )
    };
    event_reports::Entity::insert(event_reports::ActiveModel {
        id: Set(id),
        received_ts: Set(received_ts),
        room_id: Set(room_id.to_owned()),
        event_id: Set(event_id.to_owned()),
        user_id: Set(user_id.to_owned()),
        reason: Set(reason.map(str::to_owned)),
        content: Set(content),
    })
    .exec(conn)
    .await?;
    Ok(id)
}

/// Insert a row into `room_reports` (reportRoom). Allocates the report id
/// from the `room_reports_id_seq` durable sequence. Returns the new id.
pub async fn add_room_report(
    conn: &impl ConnectionTrait,
    room_id: &str,
    user_id: &str,
    reason: &str,
    received_ts: i64,
) -> Result<i64, DbErr> {
    let id = next_report_id(conn, "room_reports_id_seq").await?;
    room_reports::Entity::insert(room_reports::ActiveModel {
        id: Set(id),
        received_ts: Set(received_ts),
        room_id: Set(room_id.to_owned()),
        user_id: Set(user_id.to_owned()),
        reason: Set(reason.to_owned()),
    })
    .exec(conn)
    .await?;
    Ok(id)
}

/// Insert a row into `user_reports` (reportUser). Allocates the report id
/// from the `user_reports_id_seq` durable sequence. Returns the new id.
pub async fn add_user_report(
    conn: &impl ConnectionTrait,
    target_user_id: &str,
    user_id: &str,
    reason: &str,
    received_ts: i64,
) -> Result<i64, DbErr> {
    let id = next_report_id(conn, "user_reports_id_seq").await?;
    user_reports::Entity::insert(user_reports::ActiveModel {
        id: Set(id),
        received_ts: Set(received_ts),
        target_user_id: Set(target_user_id.to_owned()),
        user_id: Set(user_id.to_owned()),
        reason: Set(reason.to_owned()),
    })
    .exec(conn)
    .await?;
    Ok(id)
}

fn db_err(error: DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

/// The `events` half of reportEvent's gate (Synapse
/// `EventsWorkerStore.get_event(allow_none=True, check_room_id=...)` with
/// `allow_rejected=False`): the row exists, is not rejected, is not an
/// outlier, and belongs to `room_id`. Folded to a predicate because the
/// report body is the raw request, not the event — the handler only needs a
/// yes/no.
///
/// Redacted events remain reportable: Synapse's `show_redacted=False` is
/// `EventRedactBehaviour.redact`, which returns the redacted *form* rather
/// than `None` (`storage/databases/main/events_worker.py`, the
/// `redact_behaviour == redact` arm), so `ReportEventRestServlet` files the
/// report and stores the raw request body.
pub async fn event_is_reportable(
    conn: &impl ConnectionTrait,
    room_id: &str,
    event_id: &str,
) -> Result<bool, DbErr> {
    let row = conn
        .query_one_raw(stmt(
            conn,
            "SELECT 1 FROM events WHERE event_id = ? AND room_id = ? \
             AND NOT outlier AND rejection_reason IS NULL AND NOT soft_failed",
            vec![event_id.into(), room_id.into()],
        ))
        .await?;
    Ok(row.is_some())
}

/// Update one `users` flag column on `user_id`'s row.
///
/// Synapse `simple_update_one_txn` (and this tree's
/// `accounts::set_users_column`): a missing row is
/// `ApiError::not_found("No row found")`, never a silent no-op. A 0-row
/// update (the row deleted between the read and the write) is the same
/// error. `refuse_deactivated` adds admin.yaml's lock/suspend contract —
/// "The user ID is not found, or is deactivated." is one `404 M_NOT_FOUND`
/// for both, so the toggle cannot be used to enumerate deactivated accounts.
async fn set_users_flag(
    conn: &impl ConnectionTrait,
    user_id: &str,
    refuse_deactivated: bool,
    edit: impl FnOnce(&mut users::ActiveModel),
) -> Result<()> {
    let row = users::Entity::find_by_id(user_id.to_owned())
        .one(conn)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("No row found"))?;
    if refuse_deactivated && row.deactivated == 1 {
        return Err(ApiError::not_found("No row found"));
    }
    let mut am: users::ActiveModel = row.into_active_model();
    edit(&mut am);
    am.update(conn).await.map_err(|error| match error {
        DbErr::RecordNotUpdated => ApiError::not_found("No row found"),
        other => db_err(other),
    })?;
    Ok(())
}

/// Update `users.shadow_banned`. Registration's INSERT of the column is the
/// account domain's write path; this is the post-create toggle (spam-checker /
/// module). Synapse `set_shadow_banned` (registration.py:716) via
/// `simple_update_one_txn`: missing row is a 404.
pub async fn set_shadow_banned(
    conn: &impl ConnectionTrait,
    user_id: &str,
    shadow_banned: bool,
) -> Result<()> {
    set_users_flag(conn, user_id, false, |am| {
        am.shadow_banned = Set(Some(shadow_banned));
    })
    .await
}

/// Update `users.suspended` (setAdminSuspendUser).
///
/// Synapse `set_user_suspended_status` (registration.py:2333) raises
/// `StoreError(404)` when no row matched; admin.yaml additionally 404s a
/// deactivated account, which this cut enforces at the repo boundary so a
/// handler cannot answer `200` for a write that did not happen.
pub async fn set_user_suspended_status(
    conn: &impl ConnectionTrait,
    user_id: &str,
    suspended: bool,
) -> Result<()> {
    set_users_flag(conn, user_id, true, |am| {
        am.suspended = Set(suspended);
    })
    .await
}

/// Update `users.locked` (setAdminLockUser).
///
/// Same contract as [`set_user_suspended_status`]: missing or deactivated is
/// `ApiError::not_found`, never `Ok(())`.
pub async fn set_user_locked_status(
    conn: &impl ConnectionTrait,
    user_id: &str,
    locked: bool,
) -> Result<()> {
    set_users_flag(conn, user_id, true, |am| {
        am.locked = Set(locked);
    })
    .await
}

/// Read `users.suspended` (getAdminSuspendUser). `None` when the user is
/// absent.
pub async fn get_user_suspended_status(
    conn: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Option<bool>, DbErr> {
    let row = users::Entity::find_by_id(user_id.to_owned())
        .one(conn)
        .await?;
    Ok(row.map(|m| m.suspended))
}

/// Read `users.locked` (getAdminLockUser). `None` when the user is absent.
pub async fn get_user_locked_status(
    conn: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Option<bool>, DbErr> {
    let row = users::Entity::find_by_id(user_id.to_owned())
        .one(conn)
        .await?;
    Ok(row.map(|m| m.locked))
}

// ---------------------------------------------------------------------------
// Admin report queue
// ---------------------------------------------------------------------------

/// One page of the abuse-report queue, newest first. `kind` is `event`,
/// `user` or `room`; the admin console lists all three.
pub async fn admin_reports(
    db: &impl ConnectionTrait,
    kind: &str,
    offset: u64,
    limit: u64,
) -> Result<(Vec<serde_json::Value>, u64), DbErr> {
    let (count_sql, sql) = match kind {
        "user" => (
            "SELECT COUNT(*) AS total FROM user_reports",
            "SELECT id, received_ts, target_user_id AS subject, user_id, reason, NULL AS content \
             FROM user_reports ORDER BY id DESC LIMIT ? OFFSET ?",
        ),
        "room" => (
            "SELECT COUNT(*) AS total FROM room_reports",
            "SELECT id, received_ts, room_id AS subject, user_id, reason, NULL AS content \
             FROM room_reports ORDER BY id DESC LIMIT ? OFFSET ?",
        ),
        _ => (
            "SELECT COUNT(*) AS total FROM event_reports",
            "SELECT id, received_ts, event_id AS subject, user_id, reason, content \
             FROM event_reports ORDER BY id DESC LIMIT ? OFFSET ?",
        ),
    };
    let backend = db.get_database_backend();
    let count = db
        .query_one_raw(crate::repo::sql_stmt(backend, count_sql, Vec::new()))
        .await?
        .and_then(|row| row.try_get::<i64>("", "total").ok())
        .unwrap_or(0) as u64;
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            backend,
            sql,
            vec![(limit as i64).into(), (offset as i64).into()],
        ))
        .await?;
    let reports = rows
        .into_iter()
        .map(|row| {
            let id: i64 = row.try_get("", "id")?;
            let received_ts: i64 = row.try_get("", "received_ts")?;
            let subject: String = row.try_get("", "subject")?;
            let user_id: String = row.try_get("", "user_id")?;
            let reason: Option<String> = row.try_get("", "reason")?;
            let content: Option<String> = row.try_get("", "content")?;
            Ok(serde_json::json!({
                "kind": kind,
                "id": id,
                "received_ts": received_ts,
                "subject": subject,
                "user_id": user_id,
                "reason": reason,
                "content": content.and_then(|value| serde_json::from_str::<serde_json::Value>(&value).ok()),
            }))
        })
        .collect::<std::result::Result<Vec<_>, DbErr>>()?;
    Ok((reports, count))
}

#[cfg(test)]
mod tests {
    //! Round-trip coverage against SQLite in-memory running the real
    //! 0100_accounts + 0700_streams + 1600_moderation DDL: monotonic report
    //! ids, row contents, and the user-flag toggles.

    use super::*;
    use sea_orm::{ActiveModelTrait, ConnectOptions, Database, DatabaseConnection};

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../migrations/0100_accounts.sql"),
            include_str!("../migrations/0500_events.sql"),
            include_str!("../migrations/2400_event_soft_failed.sql"),
            include_str!("../migrations/0700_streams.sql"),
            include_str!("../migrations/1900_membership_projection.sql"),
            include_str!("../migrations/1600_moderation.sql"),
        ] {
            let body: String = file
                .lines()
                .filter(|line| !line.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n");
            for chunk in body.split(';') {
                let chunk = chunk.trim();
                if chunk.is_empty() {
                    continue;
                }
                db.execute_unprepared(chunk).await.expect("migration");
            }
        }
        db
    }

    async fn add_user(db: &DatabaseConnection, name: &str) {
        users::ActiveModel {
            name: Set(name.to_owned()),
            password_hash: Set(None),
            creation_ts: Set(Some(1)),
            admin: Set(0),
            upgrade_ts: Set(None),
            is_guest: Set(0),
            appservice_id: Set(None),
            consent_version: Set(None),
            consent_server_notice_sent: Set(None),
            consent_ts: Set(None),
            user_type: Set(None),
            deactivated: Set(0),
            shadow_banned: Set(None),
            approved: Set(None),
            locked: Set(false),
            suspended: Set(false),
        }
        .insert(db)
        .await
        .expect("insert user");
    }

    #[tokio::test]
    async fn reports_allocate_monotonic_ids_and_persist() {
        let db = test_db().await;

        let id1 = add_event_report(
            &db,
            "!r:hs",
            "$e1",
            "@a:hs",
            Some("spam"),
            serde_json::json!({"body": "buy"}),
            1000,
        )
        .await
        .unwrap();
        let id2 = add_event_report(
            &db,
            "!r:hs",
            "$e2",
            "@a:hs",
            None,
            serde_json::Value::Null,
            1001,
        )
        .await
        .unwrap();
        assert_eq!((id1, id2), (1, 2), "ids come from the durable sequence");

        let rid = add_room_report(&db, "!r:hs", "@a:hs", "bad room", 1002)
            .await
            .unwrap();
        assert_eq!(rid, 1, "room_reports has its own sequence");
        let uid = add_user_report(&db, "@t:hs", "@a:hs", "bad user", 1003)
            .await
            .unwrap();
        assert_eq!(uid, 1);

        let row = event_reports::Entity::find_by_id(id1)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.event_id, "$e1");
        assert_eq!(row.reason.as_deref(), Some("spam"));
        assert!(row.content.unwrap().contains("buy"));

        let row = event_reports::Entity::find_by_id(id2)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.reason, None);
        assert_eq!(row.content, None);
    }

    #[tokio::test]
    async fn user_flag_toggles() {
        let db = test_db().await;
        add_user(&db, "@a:hs").await;

        assert_eq!(
            get_user_suspended_status(&db, "@a:hs").await.unwrap(),
            Some(false)
        );
        assert_eq!(
            get_user_locked_status(&db, "@a:hs").await.unwrap(),
            Some(false)
        );
        assert_eq!(
            get_user_suspended_status(&db, "@missing:hs").await.unwrap(),
            None
        );

        set_user_suspended_status(&db, "@a:hs", true).await.unwrap();
        set_user_locked_status(&db, "@a:hs", true).await.unwrap();
        set_shadow_banned(&db, "@a:hs", true).await.unwrap();

        assert_eq!(
            get_user_suspended_status(&db, "@a:hs").await.unwrap(),
            Some(true)
        );
        assert_eq!(
            get_user_locked_status(&db, "@a:hs").await.unwrap(),
            Some(true)
        );
        let row = users::Entity::find_by_id("@a:hs".to_owned())
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.shadow_banned, Some(true));

        set_user_suspended_status(&db, "@a:hs", false)
            .await
            .unwrap();
        assert_eq!(
            get_user_suspended_status(&db, "@a:hs").await.unwrap(),
            Some(false)
        );
    }

    /// `simple_update_one_txn` parity: a missing users row is a 404, not a
    /// silent no-op. admin.yaml's deactivated 404 rides along for lock/suspend.
    #[tokio::test]
    async fn user_flag_setters_error_when_nothing_was_written() {
        let db = test_db().await;
        add_user(&db, "@a:hs").await;
        // A deactivated account is not lockable or suspendable (admin.yaml:
        // "not found, or is deactivated" share one 404).
        let row = users::Entity::find_by_id("@a:hs".to_owned())
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let mut am: users::ActiveModel = row.into_active_model();
        am.deactivated = Set(1);
        am.update(&db).await.unwrap();

        for err in [
            set_user_suspended_status(&db, "@ghost:hs", true).await,
            set_user_locked_status(&db, "@ghost:hs", true).await,
            set_shadow_banned(&db, "@ghost:hs", true).await,
            set_user_suspended_status(&db, "@a:hs", true).await,
            set_user_locked_status(&db, "@a:hs", true).await,
        ] {
            let err = err.unwrap_err();
            assert_eq!(
                err.0.status_code,
                ruma::exports::http::StatusCode::NOT_FOUND
            );
        }
        // Deactivation does not block the shadow-ban toggle (module API).
        set_shadow_banned(&db, "@a:hs", true).await.unwrap();
    }

    /// reportEvent's event gate: unknown, other-room, rejected, and outlier
    /// events are not reportable; a plain event in the room is.
    #[tokio::test]
    async fn event_is_reportable_follows_the_events_flags() {
        let db = test_db().await;
        db.execute_unprepared(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             origin_server_ts, sender, stream_ordering) \
             VALUES (1, '$ok', 'm.room.message', '!r:hs', 0, 1, 1, '@a:hs', 1), \
                    (2, '$outlier', 'm.room.member', '!r:hs', 1, 2, 1, '@a:hs', 2), \
                    (3, '$rejected', 'm.room.message', '!r:hs', 0, 3, 1, '@a:hs', 3), \
                    (4, '$other', 'm.room.message', '!s:hs', 0, 4, 1, '@a:hs', 4)",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "UPDATE events SET rejection_reason = 'auth_error' WHERE event_id = '$rejected'",
        )
        .await
        .unwrap();

        assert!(event_is_reportable(&db, "!r:hs", "$ok").await.unwrap());
        assert!(!event_is_reportable(&db, "!r:hs", "$missing").await.unwrap());
        assert!(!event_is_reportable(&db, "!s:hs", "$ok").await.unwrap());
        assert!(!event_is_reportable(&db, "!r:hs", "$outlier").await.unwrap());
        assert!(
            !event_is_reportable(&db, "!r:hs", "$rejected")
                .await
                .unwrap()
        );
        assert!(event_is_reportable(&db, "!s:hs", "$other").await.unwrap());
    }
}
