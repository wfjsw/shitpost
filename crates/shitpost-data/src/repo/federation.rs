//! Inbound federation transaction dedupe.

use sea_orm::{ConnectionTrait, DbErr};

use crate::repo::sql_stmt;

pub async fn get_transaction(
    db: &impl ConnectionTrait,
    origin: &str,
    txn_id: &str,
) -> Result<Option<(i32, String)>, DbErr> {
    let row = db
        .query_one_raw(sql_stmt(
            db.get_database_backend(),
            "SELECT status, response_json FROM federation_transactions \
             WHERE origin = ? AND txn_id = ?",
            vec![origin.into(), txn_id.into()],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some((row.try_get_by_index(0)?, row.try_get_by_index(1)?)))
}

pub enum Claim {
    New,
    Existing(i32, String),
}

/// Insert the pending row first; the primary key serialises concurrent
/// retries of the same `(origin, txn_id)`.
pub async fn claim(db: &impl ConnectionTrait, origin: &str, txn_id: &str) -> Result<Claim, DbErr> {
    let changed = db
        .execute_raw(sql_stmt(
            db.get_database_backend(),
            "INSERT INTO federation_transactions              (origin, txn_id, status, response_json, created_ts) VALUES (?, ?, 0, '', ?)              ON CONFLICT (origin, txn_id) DO NOTHING",
            vec![origin.into(), txn_id.into(), crate::repo::auth::now_ms().into()],
        ))
        .await?
        .rows_affected();
    if changed == 1 {
        return Ok(Claim::New);
    }
    match get_transaction(db, origin, txn_id).await? {
        Some((status, response)) => Ok(Claim::Existing(status, response)),
        None => Ok(Claim::New),
    }
}

pub async fn complete_transaction(
    db: &impl ConnectionTrait,
    origin: &str,
    txn_id: &str,
    status: i32,
    response: &str,
) -> Result<(), DbErr> {
    db.execute_raw(sql_stmt(
        db.get_database_backend(),
        "UPDATE federation_transactions SET status = ?, response_json = ?          WHERE origin = ? AND txn_id = ?",
        vec![status.into(), response.into(), origin.into(), txn_id.into()],
    ))
    .await?;
    Ok(())
}

pub async fn put_transaction(
    db: &impl ConnectionTrait,
    origin: &str,
    txn_id: &str,
    status: i32,
    response: &str,
) -> Result<(), DbErr> {
    db.execute_raw(sql_stmt(
        db.get_database_backend(),
        "INSERT INTO federation_transactions \
         (origin, txn_id, status, response_json, created_ts) VALUES (?, ?, ?, ?, ?)",
        vec![
            origin.into(),
            txn_id.into(),
            status.into(),
            response.into(),
            crate::repo::auth::now_ms().into(),
        ],
    ))
    .await?;
    Ok(())
}

pub async fn delete_before(db: &impl ConnectionTrait, before: i64) -> Result<u64, DbErr> {
    Ok(db
        .execute_raw(sql_stmt(
            db.get_database_backend(),
            "DELETE FROM federation_transactions WHERE created_ts < ?",
            vec![before.into()],
        ))
        .await?
        .rows_affected())
}
