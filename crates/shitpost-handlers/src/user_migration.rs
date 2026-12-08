//! Fenced user move state machine and write queue.
//!
//! Contract: `docs/design/adr-user-migration.md`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ruma::api::error::ErrorKind;
use serde_json::{Value, json};
use shitpost_cluster::PlacementState;
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;

use crate::Ctx;

const COOLDOWN: Duration = Duration::from_secs(30 * 24 * 3600);
const MIN_AGE: Duration = Duration::from_secs(72 * 3600);
const ACTIVITY_DAYS: u64 = 7;
const MAX_QUEUE: i64 = 10_000;

fn now_ms() -> i64 {
    repo::auth::now_ms()
}

fn ago(ms: i64) -> Duration {
    Duration::from_millis(now_ms().saturating_sub(ms).max(0) as u64)
}

pub async fn status(ctx: &Ctx, user_id: &str) -> Result<Value> {
    repo::user_migration::get(&ctx.database, user_id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("No user move."))
}

pub async fn start(ctx: &Ctx, user_id: &str, target: &str, force: bool) -> Result<Value> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    if target == cluster.self_region() {
        return Err(ApiError::invalid_param("Target is the current region."));
    }
    if !cluster.region_urls().contains_key(target) {
        return Err(ApiError::invalid_param("Unknown target region."));
    }
    let placement = cluster
        .directory()
        .get_user(user_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::not_found("User not found."))?;
    if placement.region != cluster.self_region() {
        return Err(ApiError::invalid_param(
            "Run the move against the user's current home.",
        ));
    }
    if placement.state != PlacementState::Settled {
        return Err(ApiError::new(
            axum::http::StatusCode::CONFLICT,
            ErrorKind::Unknown,
            "A move is already in progress.",
        ));
    }
    let previous = repo::user_migration::get(&ctx.database, user_id)
        .await
        .map_err(db)?;
    let orphan = previous
        .as_ref()
        .is_some_and(|journal| matches!(journal["state"].as_str(), Some("moving" | "copying")));
    if !force
        && !orphan
        && previous
            .as_ref()
            .is_some_and(|journal| ago(journal["updated_ts"].as_i64().unwrap_or(0)) < COOLDOWN)
    {
        return Err(ApiError::forbidden("User moved within the cooldown."));
    }
    if !force {
        if ago(placement.updated_at) < MIN_AGE {
            return Err(ApiError::forbidden("User moved too recently."));
        }
        let days = repo::user_migration::activity_days(&ctx.database, user_id, target)
            .await
            .map_err(db)?;
        if days < ACTIVITY_DAYS {
            return Err(ApiError::forbidden(
                "Not enough activity in the target region; use force.",
            ));
        }
    }
    if previous.is_some() {
        repo::user_migration::delete(&ctx.database, user_id)
            .await
            .map_err(db)?;
    }
    let move_id = move_id();
    let fence = placement.fence + 1;
    repo::user_migration::begin(
        &ctx.database,
        &move_id,
        user_id,
        cluster.self_region(),
        target,
        fence,
    )
    .await
    .map_err(db)?;
    let updated = match cluster
        .update_user(
            user_id,
            placement.fence,
            cluster.self_region(),
            PlacementState::Moving,
        )
        .await
    {
        Ok(updated) => updated,
        Err(error) => {
            let _ = repo::user_migration::delete(&ctx.database, user_id).await;
            return Err(ApiError::internal_error(error.to_string()));
        }
    };
    if updated.fence != fence {
        let _ = repo::user_migration::delete(&ctx.database, user_id).await;
        return Err(ApiError::new(
            axum::http::StatusCode::CONFLICT,
            ErrorKind::Unknown,
            "Placement changed; retry.",
        ));
    }
    Ok(json!({"move_id": move_id, "state": "moving", "fence": updated.fence}))
}

pub async fn rollback(ctx: &Ctx, user_id: &str) -> Result<Value> {
    let journal = status(ctx, user_id).await?;
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let placement = cluster
        .directory()
        .get_user(user_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::not_found("User not found."))?;
    if placement.state != PlacementState::Moving || placement.region != cluster.self_region() {
        return Err(ApiError::forbidden("The move is already switched."));
    }
    let target = journal["target"]
        .as_str()
        .ok_or_else(|| ApiError::internal_error("journal target"))?;
    crate::internal::call_delete_user(ctx, target, user_id, placement.fence).await?;
    let source = cluster.self_region().to_owned();
    let mut tokens = repo::auth::user_access_tokens(&ctx.database, user_id)
        .await
        .map_err(db)?;
    tokens.extend(
        repo::auth::user_refresh_tokens(&ctx.database, user_id)
            .await
            .map_err(db)?,
    );
    for token in tokens {
        cluster
            .directory()
            .set_token_region(&shitpost_cluster::token::hash(&token), &source)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
    }
    for media_id in repo::media::get_local_media_ids_for_user(&ctx.database, user_id)
        .await
        .map_err(db)?
    {
        let Some(media) = cluster
            .media_placement(&media_id)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?
        else {
            continue;
        };
        if media.region == source {
            continue;
        }
        let updated = cluster
            .update_media(&media_id, media.fence, &source, PlacementState::Settled)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        if updated.region != source {
            return Err(ApiError::new(
                axum::http::StatusCode::CONFLICT,
                ErrorKind::Unknown,
                "Media placement changed; retry.",
            ));
        }
    }
    let updated = cluster
        .update_user(
            user_id,
            placement.fence,
            cluster.self_region(),
            PlacementState::Settled,
        )
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    repo::user_migration::set_state(&ctx.database, user_id, "rolled_back", updated.fence, None)
        .await
        .map_err(db)?;
    repo::user_migration::clear_queue(&ctx.database, user_id)
        .await
        .map_err(db)?;
    Ok(json!({"state": "rolled_back", "fence": updated.fence}))
}

pub async fn switch(ctx: &Ctx, user_id: &str) -> Result<Value> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let journal = status(ctx, user_id).await?;
    if journal["state"] == "draining" {
        return Ok(json!({"state": "draining", "fence": journal["fence"]}));
    }
    let target = journal["target"]
        .as_str()
        .ok_or_else(|| ApiError::internal_error("journal target"))?;
    if !matches!(journal["state"].as_str(), Some("moving" | "copying")) {
        return Err(ApiError::forbidden("The move is not ready to switch."));
    }
    let placement = cluster
        .directory()
        .get_user(user_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::not_found("User not found."))?;
    if placement.region != cluster.self_region() || placement.state != PlacementState::Moving {
        return Err(ApiError::invalid_param("Switch on the moving source."));
    }
    crate::internal::call_replay(ctx, target, user_id, placement.fence).await?;
    for media_id in repo::media::get_local_media_ids_for_user(&ctx.database, user_id)
        .await
        .map_err(db)?
    {
        let Some(media) = cluster
            .media_placement(&media_id)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?
        else {
            continue;
        };
        if media.region == target {
            continue;
        }
        let updated = cluster
            .update_media(&media_id, media.fence, target, PlacementState::Settled)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        if updated.region != target {
            return Err(ApiError::new(
                axum::http::StatusCode::CONFLICT,
                ErrorKind::Unknown,
                "Media placement changed; retry.",
            ));
        }
    }
    for token in repo::auth::user_access_tokens(&ctx.database, user_id)
        .await
        .map_err(db)?
    {
        cluster
            .directory()
            .set_token_region(&shitpost_cluster::token::hash(&token), target)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
    }
    for token in repo::auth::user_refresh_tokens(&ctx.database, user_id)
        .await
        .map_err(db)?
    {
        cluster
            .directory()
            .set_token_region(&shitpost_cluster::token::hash(&token), target)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
    }
    let updated = cluster
        .update_user(user_id, placement.fence, target, PlacementState::Draining)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if updated.region != target {
        return Err(ApiError::new(
            axum::http::StatusCode::CONFLICT,
            ErrorKind::Unknown,
            "Placement changed; retry.",
        ));
    }
    repo::user_migration::set_state(&ctx.database, user_id, "draining", updated.fence, None)
        .await
        .map_err(db)?;
    Ok(json!({"state": "draining", "fence": updated.fence}))
}

pub async fn finish(ctx: &Ctx, user_id: &str) -> Result<Value> {
    let journal = status(ctx, user_id).await?;
    if journal["state"] == "settled" {
        return Ok(json!({"state": "settled"}));
    }
    if journal["state"] != "draining" {
        return Err(ApiError::forbidden("The move is not draining."));
    }
    let target = journal["target"]
        .as_str()
        .ok_or_else(|| ApiError::internal_error("journal target"))?
        .to_owned();
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let placement = cluster
        .directory()
        .get_user(user_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::not_found("User not found."))?;
    if !matches!(
        placement.state,
        PlacementState::Draining | PlacementState::Settled
    ) || placement.region == cluster.self_region()
        || placement.region != target
    {
        return Err(ApiError::invalid_param("Finish on the draining source."));
    }
    let updated = cluster
        .update_user(
            user_id,
            placement.fence,
            &target,
            shitpost_cluster::PlacementState::Settled,
        )
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if updated.fence != placement.fence + 1 {
        return Err(ApiError::new(
            axum::http::StatusCode::CONFLICT,
            ErrorKind::Unknown,
            "Placement changed; retry.",
        ));
    }
    // The placement is settled, so only rows from requests already in flight
    // can still land. Replay until the head stops moving, then ack.
    let mut head = repo::user_migration::queue_head(&ctx.database, user_id)
        .await
        .map_err(db)?
        .unwrap_or(0);
    loop {
        crate::internal::call_replay(ctx, &target, user_id, updated.fence).await?;
        let next = repo::user_migration::queue_head(&ctx.database, user_id)
            .await
            .map_err(db)?
            .unwrap_or(0);
        if next <= head {
            head = next;
            break;
        }
        head = next;
    }
    repo::user_migration::ack_queue_through(&ctx.database, user_id, head)
        .await
        .map_err(db)?;
    repo::user_migration::set_state(&ctx.database, user_id, "settled", updated.fence, None)
        .await
        .map_err(db)?;
    Ok(json!({"state": "settled"}))
}

#[allow(clippy::too_many_arguments)]
pub async fn enqueue(
    ctx: &Ctx,
    user_id: &str,
    request_id: &str,
    method: &str,
    path: &str,
    body: &str,
    status: i32,
    authorization: &str,
) -> Result<()> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let placement = cluster
        .directory()
        .get_user(user_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let Some(placement) = placement else {
        return Ok(());
    };
    let journal = repo::user_migration::get(&ctx.database, user_id)
        .await
        .map_err(db)?;
    let active = match placement.state {
        PlacementState::Moving => placement.region == cluster.self_region(),
        // A request routed before the switch can append after it. Keep
        // accepting on the old home until GC drops the journal.
        PlacementState::Draining | PlacementState::Settled => journal
            .as_ref()
            .is_some_and(|journal| journal["source"].as_str() == Some(cluster.self_region())),
        _ => false,
    };
    if !active {
        return Ok(());
    }
    if placement.state != PlacementState::Moving {
        let inserted = repo::user_migration::enqueue_if_source(
            &ctx.database,
            user_id,
            cluster.self_region(),
            request_id,
            method,
            path,
            body,
            status,
            authorization,
            MAX_QUEUE,
        )
        .await
        .map_err(db)?;
        if !inserted {
            return Err(ApiError::new(
                axum::http::StatusCode::INSUFFICIENT_STORAGE,
                ErrorKind::Unknown,
                "User move queue is full.",
            ));
        }
        return Ok(());
    }
    if repo::user_migration::queue_len(&ctx.database, user_id)
        .await
        .map_err(db)?
        >= MAX_QUEUE
    {
        return Err(ApiError::new(
            axum::http::StatusCode::INSUFFICIENT_STORAGE,
            ErrorKind::Unknown,
            "User move queue is full.",
        ));
    }
    repo::user_migration::enqueue(
        &ctx.database,
        user_id,
        request_id,
        method,
        path,
        body,
        status,
        authorization,
    )
    .await
    .map(|_| ())
    .map_err(db)
}

fn move_id() -> String {
    let mut bytes = [0u8; 16];
    let _ = getrandom::fill(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub async fn queue(ctx: &Ctx, user_id: &str, limit: u64) -> Result<Value> {
    let rows = repo::user_migration::queue_after(&ctx.database, user_id, 0, limit)
        .await
        .map_err(db)?;
    Ok(json!({"rows": rows}))
}

pub async fn ack(ctx: &Ctx, user_id: &str, through: i64) -> Result<()> {
    repo::user_migration::ack_queue_through(&ctx.database, user_id, through)
        .await
        .map_err(db)
}

async fn source_session(
    ctx: &Ctx,
    request: &http::Request<bytes::Bytes>,
    user_id: &str,
) -> Result<()> {
    let session = crate::internal::session(ctx, request)
        .await?
        .ok_or_else(|| ApiError::unknown_token(false))?;
    if session.user_id.as_str() != user_id {
        return Err(ApiError::unknown_token(false));
    }
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let placement = cluster
        .directory()
        .get_user(user_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::not_found("User not found"))?;
    let source = placement.region == cluster.self_region()
        || (matches!(
            placement.state,
            PlacementState::Draining | PlacementState::Settled
        ) && repo::user_migration::get(&ctx.database, user_id)
            .await
            .map_err(db)?
            .and_then(|journal| journal["source"].as_str().map(str::to_owned))
            .is_some_and(|source| source == cluster.self_region()));
    if !source
        || !matches!(
            placement.state,
            PlacementState::Moving | PlacementState::Draining | PlacementState::Settled
        )
    {
        return Err(ApiError::new(
            axum::http::StatusCode::CONFLICT,
            ErrorKind::Unknown,
            "Not the moving source for this user.",
        ));
    }
    if let Some(fence) = request
        .headers()
        .get(crate::internal::FENCE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i64>().ok())
        && fence < placement.fence
    {
        return Err(ApiError::internal_error("stale placement fence"));
    }
    Ok(())
}

pub async fn source_snapshot(
    ctx: &Ctx,
    request: &http::Request<bytes::Bytes>,
    user_id: &str,
    table: &str,
    after: &str,
    limit: u64,
) -> Result<Value> {
    source_session(ctx, request, user_id).await?;
    crate::user_migration_copy::snapshot(ctx, user_id, table, after, limit).await
}

pub async fn source_queue(
    ctx: &Ctx,
    request: &http::Request<bytes::Bytes>,
    user_id: &str,
    limit: u64,
) -> Result<Value> {
    source_session(ctx, request, user_id).await?;
    queue(ctx, user_id, limit).await
}

pub async fn source_ack(
    ctx: &Ctx,
    request: &http::Request<bytes::Bytes>,
    user_id: &str,
    through: i64,
) -> Result<()> {
    source_session(ctx, request, user_id).await?;
    ack(ctx, user_id, through).await
}

async fn target_move(
    ctx: &Ctx,
    request: &http::Request<bytes::Bytes>,
    user_id: &str,
) -> Result<(String, i64)> {
    let session = crate::internal::session(ctx, request)
        .await?
        .ok_or_else(|| ApiError::unknown_token(false))?;
    if session.user_id.as_str() != user_id {
        return Err(ApiError::unknown_token(false));
    }
    let fence = request
        .headers()
        .get(crate::internal::FENCE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i64>().ok())
        .ok_or_else(|| ApiError::invalid_param("missing fence"))?;
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let placement = cluster
        .directory()
        .get_user(user_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::not_found("User not found."))?;
    if placement.fence != fence {
        return Err(ApiError::new(
            axum::http::StatusCode::CONFLICT,
            ErrorKind::Unknown,
            "Stale move fence.",
        ));
    }
    let source = match (placement.state, placement.region == cluster.self_region()) {
        (PlacementState::Moving, false) => placement.region.clone(),
        (PlacementState::Draining | PlacementState::Settled, true) => {
            repo::user_migration::get(&ctx.database, user_id)
                .await
                .map_err(db)?
                .and_then(|journal| journal["source"].as_str().map(str::to_owned))
                .ok_or_else(|| ApiError::not_found("No user move."))?
        }
        _ => return Err(ApiError::invalid_param("Not a target for this move.")),
    };
    Ok((source, fence))
}

pub async fn target_replay(
    ctx: &Ctx,
    request: &http::Request<bytes::Bytes>,
    user_id: &str,
) -> Result<Value> {
    let (source, fence) = target_move(ctx, request, user_id).await?;
    let replayed = crate::user_migration_copy::replay(ctx, user_id, &source, fence)
        .await
        .map_err(|error| {
            tracing::warn!(%error, %user_id, "target replay");
            error
        })?;
    Ok(json!({"replayed": replayed}))
}

pub async fn target_delete(
    ctx: &Ctx,
    request: &http::Request<bytes::Bytes>,
    user_id: &str,
) -> Result<()> {
    target_move(ctx, request, user_id).await?;
    crate::user_migration_copy::delete_rows(ctx, user_id).await?;
    repo::user_migration::delete(&ctx.database, user_id)
        .await
        .map_err(db)
}

pub async fn copy_target(ctx: &Ctx, user_id: &str) -> Result<Value> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let placement = cluster
        .directory()
        .get_user(user_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::not_found("User not found."))?;
    if placement.region == cluster.self_region() {
        return Err(ApiError::invalid_param("Run copy on the target region."));
    }
    if placement.state != PlacementState::Moving {
        return Err(ApiError::new(
            axum::http::StatusCode::CONFLICT,
            ErrorKind::Unknown,
            "No active move.",
        ));
    }
    // `start` writes the journal on the source only. The target learns the
    // same move from the fenced placement and records its local progress.
    let journal = repo::user_migration::get(&ctx.database, user_id)
        .await
        .map_err(db)?;
    let journal = match journal {
        Some(journal)
            if journal["source"].as_str() == Some(placement.region.as_str())
                && journal["target"].as_str() == Some(cluster.self_region()) =>
        {
            journal
        }
        _ => {
            let _ = repo::user_migration::delete(&ctx.database, user_id).await;
            let move_id = move_id();
            repo::user_migration::begin(
                &ctx.database,
                &move_id,
                user_id,
                &placement.region,
                cluster.self_region(),
                placement.fence,
            )
            .await
            .map_err(db)?;
            status(ctx, user_id).await?
        }
    };
    let source = journal["source"]
        .as_str()
        .ok_or_else(|| ApiError::internal_error("journal source"))?
        .to_owned();
    if journal["state"] == "copying" {
        crate::user_migration_copy::delete_rows(ctx, user_id).await?;
    }
    repo::user_migration::set_state(&ctx.database, user_id, "copying", placement.fence, None)
        .await
        .map_err(db)?;
    match crate::user_migration_copy::copy(ctx, user_id, &source).await {
        Ok(value) => Ok(value),
        Err(error) => {
            let _ = repo::user_migration::set_state(
                &ctx.database,
                user_id,
                "copying",
                placement.fence,
                Some(&error.to_string()),
            )
            .await;
            Err(error)
        }
    }
}

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

/// Local midnight string for activity aggregation.
pub fn today() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default();
    format!("{}", secs / 86400)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU16, Ordering};

    use super::*;
    use shitpost_cluster::MemoryDirectory;
    use shitpost_core::Config;
    use shitpost_core::cluster::{ClusterConfig, SignerConfig, SignerKind};
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};

    fn split(sql: &str) -> Vec<String> {
        sql.lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    async fn ctx() -> Ctx {
        ctx_with_mock().await.0
    }

    async fn ctx_with_mock() -> (Ctx, Arc<AtomicU16>) {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let database = Database::connect(options).await.unwrap();
        for file in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/2000_user_migration.sql"),
            include_str!("../../shitpost-data/src/migrations/1200_media.sql"),
        ] {
            for statement in split(file) {
                database.execute_unprepared(&statement).await.unwrap();
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let status = Arc::new(AtomicU16::new(200));
        let reply_status = status.clone();
        tokio::spawn(async move {
            let app = axum::Router::new().fallback(move || {
                let status = reply_status.clone();
                async move {
                    let code = http::StatusCode::from_u16(status.load(Ordering::SeqCst)).unwrap();
                    (code, axum::Json(serde_json::json!({"replayed": 0})))
                }
            });
            axum::serve(listener, app).await.unwrap();
        });
        let cluster = ClusterConfig {
            region: Some("a".into()),
            node_id: Some("n1".into()),
            region_urls: [
                ("a".into(), "http://a.invalid".into()),
                ("b".into(), format!("http://{addr}")),
            ]
            .into(),
            ..Default::default()
        };
        let config = Config {
            public_base_url: None,
            cluster: cluster.clone(),
            ldap: Default::default(),
            idp: Default::default(),
            threepid: Default::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: Default::default(),
            registration: shitpost_core::config::RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: true,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: std::time::Duration::from_secs(86400),
            },
            turn: Box::default(),
            ephemeral: shitpost_core::config::EphemeralConfig {
                typing_timeout: std::time::Duration::from_secs(120),
                presence_timeout: std::time::Duration::from_secs(60),
            },

            ..Default::default()
        };
        let objects =
            std::sync::Arc::new(crate::media::store::LocalStore::new(std::env::temp_dir()));
        let dir = std::sync::Arc::new(MemoryDirectory::default());
        let cluster = shitpost_cluster::Cluster::from_directory(cluster, dir);
        cluster
            .directory()
            .create_user("@alice:example.org", "a")
            .await
            .unwrap();
        ctx_seed(&database).await;
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        let key = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
        let path = std::env::temp_dir().join(format!(
            "move-key-{}-{}.pem",
            std::process::id(),
            shitpost_data::repo::auth::now_ms()
        ));
        std::fs::write(
            &path,
            key.to_pkcs8_pem(Default::default()).unwrap().as_bytes(),
        )
        .unwrap();
        let signer = shitpost_cluster::signer::build_signer(
            &SignerConfig {
                kind: Some(SignerKind::File),
                file: Some(path),
                key_id: "1".into(),
                ..Default::default()
            },
            None,
            None,
        )
        .await
        .unwrap();
        (
            Ctx {
                objects,
                config: Box::new(config),
                database,
                temp: shitpost_ephemeral::Temp::connect(None).await.unwrap(),
                notify: shitpost_ephemeral::Notify::connect(None).await.unwrap(),
                cache: shitpost_ephemeral::Cache::connect(None).await.unwrap(),
                http: reqwest::Client::new(),
                internal: reqwest::Client::new(),
                cluster: Some(cluster),
                signer: Some(signer),
            },
            status,
        )
    }

    async fn ctx_seed(db: &impl ConnectionTrait) {
        db.execute_unprepared(
            "INSERT INTO users (name, creation_ts) VALUES ('@alice:example.org', 1)",
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn start_moves_and_second_start_conflicts() {
        let ctx = ctx().await;
        let value = start(&ctx, "@alice:example.org", "b", true).await.unwrap();
        assert_eq!(value["state"], "moving");
        let placement = ctx
            .cluster
            .as_ref()
            .unwrap()
            .directory()
            .get_user("@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(placement.state, PlacementState::Moving);
        assert_eq!(placement.fence, 2);
        assert!(start(&ctx, "@alice:example.org", "b", true).await.is_err());
    }

    #[tokio::test]
    async fn rollback_bumps_the_fence_and_clears_queue() {
        let ctx = ctx().await;
        start(&ctx, "@alice:example.org", "b", true).await.unwrap();
        enqueue(
            &ctx,
            "@alice:example.org",
            "r1",
            "PUT",
            "/x",
            "",
            200,
            "Bearer t",
        )
        .await
        .unwrap();
        let value = rollback(&ctx, "@alice:example.org").await.unwrap();
        assert_eq!(value["state"], "rolled_back");
        assert_eq!(value["fence"], 3);
        let placement = ctx
            .cluster
            .as_ref()
            .unwrap()
            .directory()
            .get_user("@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(placement.region, "a");
        assert_eq!(placement.state, PlacementState::Settled);
        assert!(
            repo::user_migration::queue_after(&ctx.database, "@alice:example.org", 0, 10)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn rollback_restores_token_regions_and_media_placements() {
        let ctx = ctx().await;
        let token = "syt_a_alice";
        repo::auth::add_access_token_to_user(
            &ctx.database,
            "@alice:example.org",
            token,
            Some("D"),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        repo::auth::add_refresh_token_to_user(
            &ctx.database,
            "@alice:example.org",
            "D",
            "syr_a_refresh",
            None,
            Some(9999999999999),
        )
        .await
        .unwrap();
        ctx.database
            .execute_unprepared(
                "INSERT INTO local_media_repository (media_id, created_ts, user_id) \
                 VALUES ('m1', 1, '@alice:example.org')",
            )
            .await
            .unwrap();
        start(&ctx, "@alice:example.org", "b", true).await.unwrap();
        let cluster = ctx.cluster.as_ref().unwrap();
        // A switch that rewrote indices and fenced media but lost its CAS.
        cluster
            .directory()
            .set_token_region(&shitpost_cluster::token::hash(token), "b")
            .await
            .unwrap();
        cluster
            .directory()
            .set_token_region(&shitpost_cluster::token::hash("syr_a_refresh"), "b")
            .await
            .unwrap();
        let media = cluster.directory().create_media("m1", "a").await.unwrap();
        cluster
            .directory()
            .update_media("m1", media.fence, "b", PlacementState::Settled)
            .await
            .unwrap();

        rollback(&ctx, "@alice:example.org").await.unwrap();

        for token in [token, "syr_a_refresh"] {
            assert_eq!(
                cluster
                    .directory()
                    .get_token_region(&shitpost_cluster::token::hash(token))
                    .await
                    .unwrap()
                    .as_deref(),
                Some("a")
            );
        }
        let media = cluster.media_placement("m1").await.unwrap().unwrap();
        assert_eq!(media.region, "a");
        assert_eq!(media.state, PlacementState::Settled);
        assert_eq!(media.fence, 3);
    }

    #[tokio::test]
    async fn switch_rewrites_access_and_refresh_indices() {
        let ctx = ctx().await;
        let token = "syt_a_alice";
        repo::auth::add_access_token_to_user(
            &ctx.database,
            "@alice:example.org",
            token,
            Some("D"),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        repo::auth::add_refresh_token_to_user(
            &ctx.database,
            "@alice:example.org",
            "D",
            "syr_a_refresh",
            None,
            Some(9999999999999),
        )
        .await
        .unwrap();
        ctx.database
            .execute_unprepared(
                "INSERT INTO local_media_repository (media_id, created_ts, user_id) \
                 VALUES ('m1', 1, '@alice:example.org')",
            )
            .await
            .unwrap();
        ctx.cluster
            .as_ref()
            .unwrap()
            .directory()
            .create_media("m1", "a")
            .await
            .unwrap();
        start(&ctx, "@alice:example.org", "b", true).await.unwrap();
        let value = switch(&ctx, "@alice:example.org").await.unwrap();
        assert_eq!(value["state"], "draining");
        let cluster = ctx.cluster.as_ref().unwrap();
        let media = cluster.media_placement("m1").await.unwrap().unwrap();
        assert_eq!(media.region, "b");
        assert_eq!(media.fence, 2);
        assert_eq!(
            cluster
                .directory()
                .get_token_region(&shitpost_cluster::token::hash(token))
                .await
                .unwrap()
                .as_deref(),
            Some("b")
        );
        assert_eq!(
            cluster
                .directory()
                .get_token_region(&shitpost_cluster::token::hash("syr_a_refresh"))
                .await
                .unwrap()
                .as_deref(),
            Some("b")
        );
    }

    #[tokio::test]
    async fn switch_replay_failure_keeps_the_move_moving() {
        let (ctx, status) = ctx_with_mock().await;
        start(&ctx, "@alice:example.org", "b", true).await.unwrap();
        status.store(500, Ordering::SeqCst);
        assert!(switch(&ctx, "@alice:example.org").await.is_err());
        let placement = ctx
            .cluster
            .as_ref()
            .unwrap()
            .directory()
            .get_user("@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(placement.state, PlacementState::Moving);
        let journal = repo::user_migration::get(&ctx.database, "@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(journal["state"], "moving");
    }

    #[tokio::test]
    async fn finish_replay_failure_keeps_the_queue() {
        let (ctx, status) = ctx_with_mock().await;
        start(&ctx, "@alice:example.org", "b", true).await.unwrap();
        switch(&ctx, "@alice:example.org").await.unwrap();
        enqueue(
            &ctx,
            "@alice:example.org",
            "late",
            "PUT",
            "/x2",
            "",
            200,
            "Bearer t",
        )
        .await
        .unwrap();
        status.store(500, Ordering::SeqCst);
        assert!(finish(&ctx, "@alice:example.org").await.is_err());
        assert_eq!(
            repo::user_migration::queue_len(&ctx.database, "@alice:example.org")
                .await
                .unwrap(),
            1
        );
        let journal = repo::user_migration::get(&ctx.database, "@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(journal["state"], "draining");
    }

    #[tokio::test]
    async fn snapshot_returns_user_columns() {
        let ctx = ctx().await;
        let page =
            crate::user_migration_copy::snapshot(&ctx, "@alice:example.org", "users", "", 10)
                .await
                .unwrap();
        assert!(
            page["columns"]
                .as_array()
                .unwrap()
                .iter()
                .any(|column| column == "name")
        );
        assert_eq!(page["rows"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn snapshot_rows_insert_into_another_shard() {
        let source = ctx().await;
        let target = ctx().await;
        let page =
            crate::user_migration_copy::snapshot(&source, "@alice:example.org", "users", "", 10)
                .await
                .unwrap();
        let columns: Vec<String> = page["columns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect();
        let types: Vec<String> = page["types"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect();
        let rows = page["rows"].as_array().cloned().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(columns.len(), types.len());
        target
            .database
            .execute_unprepared("DELETE FROM users")
            .await
            .unwrap();
        crate::user_migration_copy::insert(&target, "users", &columns, &types, &rows, 0, None)
            .await
            .unwrap();
        assert!(
            repo::accounts::get_user_by_id(&target.database, "@alice:example.org")
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn auth_ids_are_offset_to_the_target() {
        let source = ctx().await;
        let target = ctx().await;
        for (ctx, token) in [(&source, "syt_a_source"), (&target, "syt_b_target")] {
            repo::auth::add_access_token_to_user(
                &ctx.database,
                "@alice:example.org",
                token,
                Some("D"),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        }
        let page = crate::user_migration_copy::snapshot(
            &source,
            "@alice:example.org",
            "access_tokens",
            "",
            10,
        )
        .await
        .unwrap();
        let columns: Vec<String> = page["columns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect();
        let types: Vec<String> = page["types"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect();
        let rows = page["rows"].as_array().cloned().unwrap();
        crate::user_migration_copy::insert(
            &target,
            "access_tokens",
            &columns,
            &types,
            &rows,
            1,
            None,
        )
        .await
        .unwrap();
        let backend = target.database.get_database_backend();
        let row = target
            .database
            .query_one_raw(repo::sql_stmt(
                backend,
                "SELECT COUNT(*) FROM access_tokens WHERE user_id = ?",
                ["@alice:example.org".into()],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get_by_index::<i64>(0).unwrap(), 2);
        let row = target
            .database
            .query_one_raw(repo::sql_stmt(
                backend,
                "SELECT id FROM access_tokens WHERE token = ?",
                ["syt_a_source".into()],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get_by_index::<i64>(0).unwrap(), 2);
    }

    #[tokio::test]
    async fn queue_is_ordered_and_deduped() {
        let ctx = ctx().await;
        start(&ctx, "@alice:example.org", "b", true).await.unwrap();
        enqueue(&ctx, "@alice:example.org", "r1", "PUT", "/a", "", 200, "B")
            .await
            .unwrap();
        enqueue(&ctx, "@alice:example.org", "r2", "PUT", "/b", "", 200, "B")
            .await
            .unwrap();
        enqueue(&ctx, "@alice:example.org", "r1", "PUT", "/a", "", 200, "B")
            .await
            .unwrap();
        let rows = repo::user_migration::queue_after(&ctx.database, "@alice:example.org", 0, 10)
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["path"], "/a");
        assert_eq!(rows[1]["path"], "/b");
    }
}
