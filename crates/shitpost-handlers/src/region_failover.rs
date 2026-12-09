//! Physical-replica standby and fenced region promotion.
//!
//! The target owns the replica. Promotion moves placements to `draining` before
//! `pg_promote`, rewrites token indices, then settles them. The directory
//! journal makes every step retryable without double-bumping target rows.

use http::{Method, StatusCode};
use serde_json::{Value, json};
use shitpost_cluster::directory::{Placement, PlacementKind, PlacementState};
use shitpost_core::types::Session;
use shitpost_core::{ApiError, Result};
use shitpost_data::sea_orm::{ConnectionTrait, DbBackend};
use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering},
};

static LAST_HEALTHY_RPO_MS: AtomicI64 = AtomicI64::new(i64::MAX);
static LAST_HEALTHY_RPO_AT: AtomicI64 = AtomicI64::new(0);
const RPO_SAMPLE_MAX_AGE_MS: i64 = 60_000;

use crate::Ctx;
use crate::internal::{ASSERTION, AssertionTarget, FENCE, HOP, REGION, assertion, session};

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

fn conflict(message: &str) -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        ruma::api::error::ErrorKind::Unknown,
        message,
    )
}

fn self_region(ctx: &Ctx) -> Result<&str> {
    ctx.cluster
        .as_ref()
        .map(|cluster| cluster.self_region())
        .ok_or_else(|| ApiError::internal_error("no cluster"))
}

fn target_base(ctx: &Ctx, region: &str) -> Result<String> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    cluster
        .region_urls()
        .get(region)
        .cloned()
        .ok_or_else(|| ApiError::invalid_param("Unknown target region."))
}

async fn call_target(
    ctx: &Ctx,
    region: &str,
    source: &str,
    action: &str,
    body: &Value,
) -> Result<Value> {
    let base = target_base(ctx, region)?;
    let encoded = percent_encoding::utf8_percent_encode(source, percent_encoding::NON_ALPHANUMERIC);
    let uri = format!("/_internal/promotion/{encoded}/{action}");
    let body =
        serde_json::to_vec(body).map_err(|error| ApiError::internal_error(error.to_string()))?;
    let user = format!("@admin:{}", ctx.config.server_name)
        .parse()
        .map_err(|_| ApiError::internal_error("admin id"))?;
    let session = Session::user(user, "".into());
    let header = assertion(
        ctx,
        &session,
        AssertionTarget::new(source, 0, region),
        &Method::POST,
        &uri,
        &body,
    )
    .await?;
    let response = ctx
        .internal
        .post(format!("{}{uri}", base.trim_end_matches('/')))
        .header(ASSERTION, header)
        .header(FENCE, "0")
        .header(REGION, self_region(ctx)?)
        .header(HOP, "1")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("region promotion: {error}")))?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(ApiError::new(
            status,
            ruma::api::error::ErrorKind::Unknown,
            format!("region promotion {action}: {text}"),
        ));
    }
    serde_json::from_str(&text).map_err(|error| ApiError::internal_error(error.to_string()))
}

fn is_standby_target(config: &shitpost_core::config::ClusterConfig, region: &str) -> bool {
    config.standby_region.as_deref() == Some(region)
}

async fn target_status(ctx: &Ctx, source: &str) -> Result<Value> {
    let target = self_region(ctx)?;
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    if !is_standby_target(cluster.config(), target) {
        return Err(ApiError::invalid_param("Region is not the standby target."));
    }
    let row = ctx
        .database
        .query_one_raw(shitpost_data::repo::sql_stmt(
            DbBackend::Postgres,
            "SELECT pg_is_in_recovery(), \
             COALESCE(pg_last_wal_replay_lsn()::text, ''), \
             pg_last_wal_receive_lsn() = pg_last_wal_replay_lsn(), \
             pg_last_wal_receive_lsn() IS NOT NULL, \
             (SELECT EXISTS (SELECT 1 FROM pg_stat_wal_receiver)), \
             CASE WHEN pg_last_wal_receive_lsn() = pg_last_wal_replay_lsn() THEN 0 \
                  ELSE (SELECT EXTRACT(EPOCH FROM (now() - latest_end_time)) * 1000 \
                        FROM pg_stat_wal_receiver)::float8 END",
            Vec::new(),
        ))
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::internal_error("replica status returned no row"))?;
    let in_recovery: bool = row.try_get_by_index(0).map_err(db)?;
    let replay_lsn: String = row.try_get_by_index(1).map_err(db)?;
    let caught_up: Option<bool> = row.try_get_by_index(2).map_err(db)?;
    let streamed: bool = row.try_get_by_index(3).map_err(db)?;
    let receiver_present: bool = row.try_get_by_index(4).map_err(db)?;
    let rpo_ms: Option<f64> = row.try_get_by_index(5).map_err(db)?;
    let max_rpo_ms = ctx
        .cluster
        .as_ref()
        .map(|cluster| cluster.config().failover_max_rpo_ms)
        .unwrap_or(1000);
    Ok(json!({
        "source": source,
        "target": target,
        "in_recovery": in_recovery,
        "caught_up": caught_up.unwrap_or(false),
        "streamed": streamed,
        "receiver_present": receiver_present,
        "replay_lsn": replay_lsn,
        "rpo_ms": rpo_ms.map_or(i64::MAX, |value| value as i64),
        "max_rpo_ms": max_rpo_ms,
    }))
}

fn rpo_sample_is_fresh(sampled_at: i64, now: i64) -> bool {
    sampled_at > 0 && now.saturating_sub(sampled_at) <= RPO_SAMPLE_MAX_AGE_MS
}

fn rpo_within_budget(rpo_ms: i64, max_rpo_ms: i64) -> bool {
    rpo_ms <= max_rpo_ms
}

fn sampled_rpo_ms(status: &Value) -> Option<i64> {
    if status["in_recovery"].as_bool().unwrap_or(false)
        && status["streamed"].as_bool().unwrap_or(false)
        && status["receiver_present"].as_bool().unwrap_or(false)
    {
        Some(status["rpo_ms"].as_i64().unwrap_or(i64::MAX))
    } else {
        None
    }
}

pub async fn target_prepare(ctx: &Ctx, source: &str) -> Result<Value> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    if cluster.config().standby_for.as_deref() != Some(source) {
        return Err(ApiError::invalid_param(
            "Region is not this standby's source.",
        ));
    }
    let mut status = target_status(ctx, source).await?;
    let journal = cluster
        .directory()
        .get_promotion(source)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let active = journal
        .as_ref()
        .is_some_and(|journal| matches!(journal["state"].as_str(), Some("promoting" | "done")));
    let source_healthy = cluster
        .healthy_regions()
        .await
        .iter()
        .any(|region| region == source);
    if !source_healthy && !active {
        let sampled_at = LAST_HEALTHY_RPO_AT.load(Ordering::Relaxed);
        if !rpo_sample_is_fresh(sampled_at, shitpost_data::repo::auth::now_ms()) {
            return Err(conflict("No fresh replica RPO sample."));
        }
        status["rpo_ms"] = json!(LAST_HEALTHY_RPO_MS.load(Ordering::Relaxed));
    } else if active
        && let Some(journal) = &journal
        && journal["rpo_ms"].is_number()
    {
        status["rpo_ms"] = journal["rpo_ms"].clone();
    }
    if !status["in_recovery"].as_bool().unwrap_or(false) && !active {
        return Err(conflict("Target is not a physical replica."));
    }
    if status["in_recovery"].as_bool().unwrap_or(false)
        && (!status["streamed"].as_bool().unwrap_or(false)
            || !status["caught_up"].as_bool().unwrap_or(false))
    {
        return Err(conflict("Replica has not replayed all received WAL."));
    }
    let rpo = status["rpo_ms"].as_i64().unwrap_or(i64::MAX);
    if !rpo_within_budget(rpo, status["max_rpo_ms"].as_i64().unwrap_or(1000)) {
        return Err(conflict("Replica RPO exceeds the promotion budget."));
    }
    Ok(status)
}

#[tracing::instrument(skip(ctx), level = "debug")]
pub async fn target_promote(ctx: &Ctx, source: &str) -> Result<Value> {
    let status = target_prepare(ctx, source).await?;
    if status["in_recovery"].as_bool().unwrap_or(false) {
        ctx.database
            .execute_unprepared("SELECT pg_promote()")
            .await
            .map_err(db)?;
    }
    let mut status = target_status(ctx, source).await?;
    if status["in_recovery"].as_bool().unwrap_or(true) {
        return Err(ApiError::internal_error(
            "pg_promote left the target in recovery",
        ));
    }
    status["promoted"] = json!(true);
    Ok(status)
}

async fn move_one(
    ctx: &Ctx,
    kind: PlacementKind,
    id: &str,
    placement: &Placement,
    target: &str,
    state: PlacementState,
    media: bool,
) -> Result<()> {
    if placement.region == target && placement.state == state {
        return Ok(());
    }
    let cluster = ctx.cluster.as_ref().unwrap();
    let updated = if media {
        cluster
            .directory()
            .update_media(id, placement.fence, target, state)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?
    } else {
        cluster
            .directory()
            .update_placement(kind, id, placement.fence, target, state)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?
    };
    if updated.region != target || updated.state != state || updated.fence < placement.fence {
        return Err(conflict("Placement changed during promotion."));
    }
    Ok(())
}

async fn move_placements(
    ctx: &Ctx,
    source: &str,
    target: &str,
    state: PlacementState,
) -> Result<(usize, usize, usize)> {
    let cluster = ctx.cluster.as_ref().unwrap();
    let users = cluster
        .directory()
        .list_user_placements()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let rooms = cluster
        .directory()
        .list_room_placements()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let media = cluster
        .directory()
        .list_media_placements()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    for (_, placement) in users.iter().chain(rooms.iter()).chain(media.iter()) {
        if placement.region == source
            && !matches!(
                placement.state,
                PlacementState::Settled | PlacementState::Draining
            )
        {
            return Err(conflict("A user or room move is already running."));
        }
    }
    let mut counts = (0, 0, 0);
    for (id, placement) in &users {
        if placement.region == source {
            move_one(
                ctx,
                PlacementKind::User,
                id,
                placement,
                target,
                state,
                false,
            )
            .await?;
            counts.0 += 1;
        }
    }
    for (id, placement) in &rooms {
        if placement.region == source {
            move_one(
                ctx,
                PlacementKind::Room,
                id,
                placement,
                target,
                state,
                false,
            )
            .await?;
            counts.1 += 1;
        }
    }
    for (id, placement) in &media {
        if placement.region == source {
            move_one(ctx, PlacementKind::Room, id, placement, target, state, true).await?;
            counts.2 += 1;
        }
    }
    Ok(counts)
}

pub async fn status(ctx: &Ctx, source: &str) -> Result<Value> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let journal = cluster
        .directory()
        .get_promotion(source)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    Ok(journal.unwrap_or_else(|| {
        json!({
            "source": source,
            "target": cluster.config().standby_for,
            "state": "idle",
        })
    }))
}

#[tracing::instrument(skip(ctx), level = "debug")]
pub async fn promote(ctx: &Ctx, source: &str, target: &str, force: bool) -> Result<Value> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    if source == target {
        return Err(ApiError::invalid_param(
            "Promotion target is the source region.",
        ));
    }
    let _ = target_base(ctx, target)?;
    if let Some(journal) = cluster
        .directory()
        .get_promotion(source)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
    {
        if journal["target"].as_str() != Some(target) {
            return Err(conflict(
                "A promotion is already running for another target.",
            ));
        }
        if journal["state"].as_str() == Some("done") {
            let mut value = journal;
            value["idempotent"] = json!(true);
            return Ok(value);
        }
        if journal["state"].as_str() != Some("promoting") {
            return Err(conflict("Promotion is not active."));
        }
    }
    if !force
        && cluster
            .healthy_regions()
            .await
            .iter()
            .any(|region| region == source)
    {
        return Err(conflict("Source region is still healthy."));
    }
    let prepared = call_target(ctx, target, source, "prepare", &json!({})).await?;
    let rpo_ms = prepared["rpo_ms"].as_i64().unwrap_or(i64::MAX);
    cluster
        .directory()
        .put_promotion(
            source,
            json!({
                "source": source,
                "target": target,
                "state": "promoting",
                "rpo_ms": rpo_ms,
                "updated_at": shitpost_data::repo::auth::now_ms(),
            }),
        )
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;

    let result: Result<Value> = async {
        let (users, rooms, media) =
            move_placements(ctx, source, target, PlacementState::Draining).await?;
        let promoted = call_target(ctx, target, source, "promote", &json!({})).await?;
        let mut tokens = 0;
        for (hash, region) in cluster
            .directory()
            .list_token_regions()
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?
        {
            if region == source {
                cluster
                    .directory()
                    .set_token_region(&hash, target)
                    .await
                    .map_err(|error| ApiError::internal_error(error.to_string()))?;
                tokens += 1;
            }
        }
        move_placements(ctx, target, target, PlacementState::Settled).await?;
        let value = json!({
            "source": source,
            "target": target,
            "state": "done",
            "rpo_ms": rpo_ms,
            "users": users,
            "rooms": rooms,
            "media": media,
            "tokens": tokens,
            "replay_lsn": promoted["replay_lsn"],
            "updated_at": shitpost_data::repo::auth::now_ms(),
        });
        cluster
            .directory()
            .put_promotion(source, value.clone())
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        Ok(value)
    }
    .await;
    if let Err(error) = &result {
        let _ = cluster
            .directory()
            .put_promotion(
                source,
                json!({
                    "source": source,
                    "target": target,
                    "state": "promoting",
                    "rpo_ms": rpo_ms,
                    "error": error.to_string(),
                    "updated_at": shitpost_data::repo::auth::now_ms(),
                }),
            )
            .await;
    }
    result
}

pub async fn internal(
    ctx: &Ctx,
    request: http::Request<bytes::Bytes>,
    _source: &str,
) -> Result<Value> {
    let Some(_session) = session(ctx, &request).await? else {
        return Err(ApiError::unknown_token(false));
    };
    if request.body().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(request.body()).map_err(|error| ApiError::bad_json(error.to_string()))
}

pub async fn run(ctx: Arc<Ctx>) {
    let Some(source) = ctx
        .cluster
        .as_ref()
        .and_then(|cluster| cluster.config().standby_for.clone())
    else {
        return;
    };
    let Some(cluster) = ctx.cluster.as_ref() else {
        return;
    };
    let target = self_region(&ctx).unwrap_or_default().to_owned();
    if !is_standby_target(cluster.config(), &target) {
        return;
    }
    let mut failures = 0u32;
    let mut source_seen_healthy = false;
    let mut source_down_since: Option<tokio::time::Instant> = None;
    let started = tokio::time::Instant::now();
    loop {
        // Use the directory result, not the config fallback: a fallback full
        // list would mark a not-yet-started source healthy, then its later
        // disappearance could promote the standby while the primary is still
        // coming up.
        let source_healthy = match cluster.directory().healthy_regions().await {
            Ok(regions) => Some(regions.iter().any(|region| region == &source)),
            Err(error) => {
                tracing::debug!(%error, %source, "region health read");
                None
            }
        };
        match source_healthy {
            Some(true) => {
                source_seen_healthy = true;
                source_down_since = None;
                if let Ok(status) = target_status(&ctx, &source).await
                    && let Some(rpo_ms) = sampled_rpo_ms(&status)
                {
                    LAST_HEALTHY_RPO_MS.store(rpo_ms, Ordering::Relaxed);
                    LAST_HEALTHY_RPO_AT
                        .store(shitpost_data::repo::auth::now_ms(), Ordering::Relaxed);
                }
            }
            Some(false)
                if source_seen_healthy
                    && started.elapsed() >= std::time::Duration::from_secs(30) =>
            {
                let down_since = *source_down_since.get_or_insert_with(tokio::time::Instant::now);
                if down_since.elapsed() >= std::time::Duration::from_secs(10) {
                    match promote(&ctx, &source, &target, false).await {
                        Ok(_) => failures = 0,
                        Err(error) => {
                            failures = failures.saturating_add(1);
                            if failures == 1 || failures.is_multiple_of(30) {
                                tracing::warn!(%error, %source, %target, "region promotion retry");
                            }
                        }
                    }
                } else {
                    failures = 0;
                }
            }
            Some(false) => {
                source_down_since = None;
                failures = 0;
            }
            None => failures = 0,
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpo_sample_requires_recent_known_timestamp() {
        let now = 1_000_000;
        assert!(!rpo_sample_is_fresh(0, now));
        assert!(!rpo_sample_is_fresh(now - RPO_SAMPLE_MAX_AGE_MS - 1, now));
        assert!(rpo_sample_is_fresh(now - RPO_SAMPLE_MAX_AGE_MS, now));
        assert!(rpo_sample_is_fresh(now, now));
        assert!(!rpo_within_budget(1_001, 1_000));
        assert!(rpo_within_budget(1_000, 1_000));
    }

    #[test]
    fn sampler_rejects_missing_receiver_and_null_rpo() {
        let valid = json!({
            "in_recovery": true,
            "streamed": true,
            "receiver_present": true,
            "rpo_ms": 0
        });
        assert_eq!(sampled_rpo_ms(&valid), Some(0));
        let mut missing_receiver = valid.clone();
        missing_receiver["receiver_present"] = json!(false);
        assert_eq!(sampled_rpo_ms(&missing_receiver), None);
        let mut null_rpo = valid.clone();
        null_rpo["rpo_ms"] = Value::Null;
        assert_eq!(sampled_rpo_ms(&null_rpo), Some(i64::MAX));
        let mut primary = valid;
        primary["in_recovery"] = json!(false);
        assert_eq!(sampled_rpo_ms(&primary), None);
    }

    #[test]
    fn only_standby_region_is_a_monitor_target() {
        let mut config = shitpost_core::config::ClusterConfig {
            standby_region: Some("c".into()),
            ..Default::default()
        };
        assert!(is_standby_target(&config, "c"));
        assert!(!is_standby_target(&config, "local"));
        config.standby_region = None;
        assert!(!is_standby_target(&config, "c"));
    }
}
