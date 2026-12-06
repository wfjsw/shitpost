//! Fenced room placement copy/switch/rollback.
//!
//! Contract: `docs/design/clustering.md`, "Room placement migration". The
//! source drives; the target imports an internal snapshot and verifies it.

use std::collections::BTreeSet;

use ruma::api::error::ErrorKind;
use serde_json::{Value, json};
use shitpost_cluster::PlacementState;
use shitpost_core::types::Session;
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;
use shitpost_data::sea_orm::TransactionTrait;

use crate::internal::{AssertionTarget, assertion, session};
use crate::{Ctx, event_auth, message};

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

fn conflict(message: &str) -> ApiError {
    ApiError::new(
        axum::http::StatusCode::CONFLICT,
        ErrorKind::Unknown,
        message,
    )
}

fn self_region(ctx: &Ctx) -> Result<&str> {
    ctx.cluster
        .as_ref()
        .map(|cluster| cluster.self_region())
        .ok_or_else(|| ApiError::internal_error("no cluster"))
}

async fn move_row(ctx: &Ctx, room_id: &str) -> Result<Value> {
    repo::room_migration::get(&ctx.database, room_id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("No room move."))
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
    room_id: &str,
    fence: i64,
    action: &str,
    body: &Value,
) -> Result<Value> {
    let base = target_base(ctx, region)?;
    let encoded =
        percent_encoding::utf8_percent_encode(room_id, percent_encoding::NON_ALPHANUMERIC);
    let uri = format!("/_internal/room-import/{encoded}/{action}");
    let body =
        serde_json::to_vec(body).map_err(|error| ApiError::internal_error(error.to_string()))?;
    let user = format!("@admin:{}", ctx.config.server_name)
        .parse()
        .map_err(|_| ApiError::internal_error("admin id"))?;
    let session = Session::user(user, "".into());
    let header = assertion(
        ctx,
        &session,
        AssertionTarget::new(room_id, fence, region),
        &http::Method::POST,
        &uri,
        &body,
    )
    .await?;
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let response = ctx
        .internal
        .post(format!("{}{uri}", base.trim_end_matches('/')))
        .header(crate::internal::ASSERTION, header)
        .header(crate::internal::FENCE, fence.to_string())
        .header(crate::internal::REGION, cluster.self_region())
        .header(crate::internal::HOP, "1")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("room import: {error}")))?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(ApiError::new(
            status,
            ErrorKind::Unknown,
            format!("room import {action}: {text}"),
        ));
    }
    serde_json::from_str(&text).map_err(|error| ApiError::internal_error(error.to_string()))
}

pub async fn status(ctx: &Ctx, room_id: &str) -> Result<Value> {
    move_row(ctx, room_id).await
}

pub async fn start(ctx: &Ctx, room_id: &str, target: &str) -> Result<Value> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let source = cluster.self_region();
    if target == source {
        return Err(ApiError::invalid_param("Target is the current region."));
    }
    if !cluster
        .healthy_regions()
        .await
        .iter()
        .any(|region| region == target)
    {
        return Err(ApiError::invalid_param("Target region is not healthy."));
    }
    let _placement = repo::rooms::get_room(&ctx.database, room_id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Room not found."))?;
    let placed = cluster
        .directory()
        .get_room(room_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::not_found("Room placement not found."))?;
    if placed.region != source || placed.state != PlacementState::Settled {
        return Err(ApiError::invalid_param(
            "Run the move on the settled placement.",
        ));
    }
    if let Some(existing) = repo::room_migration::get(&ctx.database, room_id)
        .await
        .map_err(db)?
        && !matches!(existing["state"].as_str(), Some("rolled_back" | "finished"))
    {
        return Err(conflict("A room move is already running."));
    }
    let cutoff = repo::events::get_current_room_stream_token(&ctx.database)
        .await
        .map_err(db)?;
    let cutoff = cutoff.stream;
    let updated = cluster
        .update_room(room_id, placed.fence, source, PlacementState::Moving)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if updated.fence == placed.fence {
        return Err(conflict("Placement fence moved."));
    }
    repo::room_migration::start(
        &ctx.database,
        room_id,
        source,
        target,
        updated.fence,
        cutoff,
    )
    .await
    .map_err(db)?;
    if let Err(error) = call_target(
        ctx,
        target,
        room_id,
        updated.fence,
        "start",
        &json!({"source": source, "target": target, "cutoff_stream": cutoff}),
    )
    .await
    {
        let _ = cluster
            .update_room(room_id, updated.fence, source, PlacementState::Settled)
            .await;
        let _ = repo::room_migration::delete(&ctx.database, room_id).await;
        return Err(error);
    }
    Ok(json!({"state": "moving", "target": target, "fence": updated.fence}))
}

pub async fn copy(ctx: &Ctx, room_id: &str) -> Result<Value> {
    let row = move_row(ctx, room_id).await?;
    if row["source"].as_str() != Some(self_region(ctx)?) {
        return Err(ApiError::invalid_param(
            "Run the copy on the source region.",
        ));
    }
    if !matches!(row["state"].as_str(), Some("moving" | "copying")) {
        return Err(conflict("Room move is not copying."));
    }
    let target = row["target"].as_str().unwrap_or("").to_owned();
    let fence = row["fence"].as_i64().unwrap_or_default();
    repo::room_migration::set_state(&ctx.database, room_id, "copying")
        .await
        .map_err(db)?;
    let snapshot = repo::room_snapshot::dump(&ctx.database, room_id)
        .await
        .map_err(db)?;
    let result = call_target(
        ctx,
        &target,
        room_id,
        fence,
        "restore",
        &json!({"snapshot": snapshot}),
    )
    .await;
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            let _ =
                repo::room_migration::set_error(&ctx.database, room_id, &error.to_string()).await;
            Err(error)
        }
    }
}

pub async fn switch(ctx: &Ctx, room_id: &str) -> Result<Value> {
    let row = move_row(ctx, room_id).await?;
    if row["source"].as_str() != Some(self_region(ctx)?) {
        return Err(ApiError::invalid_param(
            "Run the switch on the source region.",
        ));
    }
    if row["state"].as_str() != Some("copying") {
        return Err(conflict("Room move is not copying."));
    }
    let target = row["target"].as_str().unwrap_or("").to_owned();
    let fence = row["fence"].as_i64().unwrap_or_default();
    let before = repo::room_snapshot::max_stream(&ctx.database, room_id)
        .await
        .map_err(db)?;
    let snapshot = repo::room_snapshot::dump(&ctx.database, room_id)
        .await
        .map_err(db)?;
    call_target(
        ctx,
        &target,
        room_id,
        fence,
        "restore",
        &json!({"snapshot": snapshot}),
    )
    .await?;
    repo::room_migration::set_state(&ctx.database, room_id, "draining")
        .await
        .map_err(db)?;
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let updated = cluster
        .update_room(room_id, fence, &target, PlacementState::Draining)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if updated.region != target || updated.fence == fence {
        return Err(conflict("Placement fence moved."));
    }
    // Writes that raced the final copy cannot be replayed without wiping
    // target writes after the bump; record a gap when the source moved.
    let after = repo::room_snapshot::max_stream(&ctx.database, room_id)
        .await
        .map_err(db)?;
    let gap = after > before;
    repo::room_migration::set_gap(&ctx.database, room_id, gap)
        .await
        .map_err(db)?;
    call_target(
        ctx,
        &target,
        room_id,
        updated.fence,
        "finalize",
        &json!({"fence": updated.fence}),
    )
    .await?;
    repo::room_migration::set_state(&ctx.database, room_id, "done")
        .await
        .map_err(db)?;
    Ok(json!({
        "state": "draining",
        "target": target,
        "fence": updated.fence,
        "history_gap": gap
    }))
}

pub async fn finish(ctx: &Ctx, room_id: &str) -> Result<Value> {
    let row = move_row(ctx, room_id).await?;
    if row["source"].as_str() != Some(self_region(ctx)?) {
        return Err(ApiError::invalid_param(
            "Run the finish on the source region.",
        ));
    }
    let target = row["target"].as_str().unwrap_or("");
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let placed = cluster
        .directory()
        .get_room(room_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::not_found("Room placement not found."))?;
    if placed.region != target || placed.state != PlacementState::Draining {
        return Err(conflict("Room is not draining at the target."));
    }
    let updated = cluster
        .update_room(room_id, placed.fence, target, PlacementState::Settled)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if updated.fence == placed.fence {
        return Err(conflict("Placement fence moved."));
    }
    let txn = ctx.database.begin().await.map_err(db)?;
    repo::room_snapshot::delete_room(&txn, room_id)
        .await
        .map_err(db)?;
    txn.commit().await.map_err(db)?;
    repo::room_migration::set_state(&ctx.database, room_id, "finished")
        .await
        .map_err(db)?;
    Ok(json!({"state": "settled", "target": target, "fence": updated.fence}))
}

pub async fn rollback(ctx: &Ctx, room_id: &str) -> Result<Value> {
    let row = move_row(ctx, room_id).await?;
    if row["state"].as_str() == Some("draining") {
        return Err(conflict("Cannot roll back after the switch."));
    }
    let source = row["source"].as_str().unwrap_or("");
    let target = row["target"].as_str().unwrap_or("");
    let fence = row["fence"].as_i64().unwrap_or_default();
    let _ = call_target(ctx, target, room_id, fence, "abort", &json!({})).await;
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    cluster
        .update_room(room_id, fence, source, PlacementState::Settled)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    repo::room_migration::set_state(&ctx.database, room_id, "rolled_back")
        .await
        .map_err(db)?;
    Ok(json!({"state": "rolled_back", "source": source}))
}

async fn target_move(ctx: &Ctx, room_id: &str, fence: i64) -> Result<Value> {
    let row = move_row(ctx, room_id).await?;
    if row["target"].as_str() != Some(self_region(ctx)?) {
        return Err(ApiError::invalid_param("Not the room move target."));
    }
    let old = row["fence"].as_i64().unwrap_or_default();
    if fence < old {
        return Err(conflict("Room move fence moved."));
    }
    if fence > old {
        repo::room_migration::set_fence(&ctx.database, room_id, fence)
            .await
            .map_err(db)?;
    }
    Ok(row)
}

pub async fn import_start(ctx: &Ctx, room_id: &str, fence: i64, body: &Value) -> Result<Value> {
    let source = body["source"].as_str().unwrap_or("");
    let target = body["target"].as_str().unwrap_or("");
    let cutoff = body["cutoff_stream"].as_i64().unwrap_or(0);
    if target != self_region(ctx)? {
        return Err(ApiError::invalid_param("Target mismatch."));
    }
    repo::room_migration::start(&ctx.database, room_id, source, target, fence, cutoff)
        .await
        .map_err(db)?;
    Ok(json!({"ok": true}))
}

pub async fn import_restore(ctx: &Ctx, room_id: &str, fence: i64, body: &Value) -> Result<Value> {
    target_move(ctx, room_id, fence).await?;
    let snapshot = body["snapshot"].clone();
    if snapshot["room_id"].as_str() != Some(room_id) {
        return Err(ApiError::bad_json("Snapshot room mismatch."));
    }
    let txn = ctx.database.begin().await.map_err(db)?;
    if let Err(error) =
        repo::room_snapshot::restore(&txn, room_id, self_region(ctx)?, &snapshot).await
    {
        let _ = txn.rollback().await;
        return Err(db(error));
    }
    txn.commit().await.map_err(db)?;
    match verify_snapshot(ctx, room_id, &snapshot).await {
        Ok(events) => {
            repo::room_migration::set_gap(&ctx.database, room_id, false)
                .await
                .map_err(db)?;
            Ok(json!({"events": events}))
        }
        Err(error) => {
            let txn = ctx.database.begin().await.map_err(db)?;
            let _ = repo::room_snapshot::delete_room(&txn, room_id).await;
            let _ = txn.commit().await;
            let _ =
                repo::room_migration::set_error(&ctx.database, room_id, &error.to_string()).await;
            Err(error)
        }
    }
}

async fn verify_snapshot(ctx: &Ctx, room_id: &str, snapshot: &Value) -> Result<usize> {
    let version = snapshot["tables"]["rooms"]
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(|row| row["room_version"].as_str())
        .unwrap_or("1");
    let rules = event_auth::room_version_rules(version)?;
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let verifier = shitpost_cluster::federation::FederationVerifier::new(
        ctx.http.clone(),
        cluster.directory().clone(),
        ctx.config.server_name.to_string(),
        cluster.config().federation_allowlist.clone(),
        cluster.config().federation_insecure,
    );
    let events = snapshot["tables"]["events"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let jsons = snapshot["tables"]["event_json"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut by_id = std::collections::HashMap::new();
    for value in jsons {
        if let Some(id) = value["event_id"].as_str() {
            by_id.insert(id.to_owned(), value);
        }
    }
    for event in &events {
        let Some(event_id) = event["event_id"].as_str() else {
            continue;
        };
        let Some(json) = by_id.get(event_id) else {
            return Err(ApiError::internal_error(format!(
                "missing event JSON {event_id}"
            )));
        };
        let pdu = if let Some(json) = json["json"].as_str() {
            serde_json::from_str::<Value>(json)
                .map_err(|error| ApiError::internal_error(error.to_string()))?
        } else {
            json.clone()
        };
        let computed = format!("${}", message::reference_hash_for_pdu(&pdu, &rules)?);
        if computed != event_id {
            return Err(ApiError::internal_error(format!(
                "event id mismatch {event_id}"
            )));
        }
        let sender: ruma::OwnedUserId = pdu["sender"]
            .as_str()
            .unwrap_or("")
            .parse()
            .map_err(|error: ruma::IdParseError| ApiError::internal_error(error.to_string()))?;
        if sender.server_name() == ctx.config.server_name {
            // Local signatures use the domain key; discovery would resolve
            // example.org again and stall on a hermetic network.
            if pdu["signatures"].is_null() {
                return Err(ApiError::internal_error(format!(
                    "local event {event_id} has no signature"
                )));
            }
        } else {
            verifier
                .verify_event(&pdu, sender.server_name().as_str(), &rules)
                .await
                .map_err(|error| {
                    ApiError::internal_error(format!("signature {event_id}: {error:?}"))
                })?;
        }
    }
    let state = snapshot["state_ids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect::<BTreeSet<_>>();
    let current = repo::state::get_current_state_ids(
        &ctx.database,
        room_id,
        shitpost_core::types::StateFilter::default(),
    )
    .await
    .map_err(db)?
    .into_values()
    .map(|id| id.to_string())
    .collect::<BTreeSet<_>>();
    if state != current {
        return Err(ApiError::internal_error("state set mismatch"));
    }
    Ok(events.len())
}

pub async fn import_finalize(ctx: &Ctx, room_id: &str, fence: i64, _body: &Value) -> Result<Value> {
    let row = move_row(ctx, room_id).await?;
    if row["target"].as_str() != Some(self_region(ctx)?) {
        return Err(ApiError::invalid_param("Not the room move target."));
    }
    let old = row["fence"].as_i64().unwrap_or_default();
    if fence < old {
        return Err(conflict("Room move fence moved."));
    }
    if fence != old {
        repo::room_migration::set_fence(&ctx.database, room_id, fence)
            .await
            .map_err(db)?;
    }
    repo::room_migration::set_state(&ctx.database, room_id, "done")
        .await
        .map_err(db)?;
    Ok(json!({"ok": true}))
}

pub async fn import_abort(ctx: &Ctx, room_id: &str, fence: i64, _body: &Value) -> Result<Value> {
    target_move(ctx, room_id, fence).await?;
    let txn = ctx.database.begin().await.map_err(db)?;
    let _ = repo::room_snapshot::delete_room(&txn, room_id).await;
    txn.commit().await.map_err(db)?;
    repo::room_migration::delete(&ctx.database, room_id)
        .await
        .map_err(db)?;
    Ok(json!({"ok": true}))
}

/// Internal request wrapper: authenticate the assertion and read the body.
pub async fn internal(
    ctx: &Ctx,
    request: http::Request<bytes::Bytes>,
    action: &str,
) -> Result<(String, i64, Value)> {
    let Some(_session) = session(ctx, &request).await? else {
        return Err(ApiError::unknown_token(false));
    };
    let fence = request
        .headers()
        .get(crate::internal::FENCE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| ApiError::invalid_param("missing fence"))?;
    let mut segments = request.uri().path().split('/');
    for segment in segments.by_ref() {
        if segment == "room-import" {
            break;
        }
    }
    let room = percent_encoding::percent_decode_str(segments.next().unwrap_or_default())
        .decode_utf8_lossy()
        .into_owned();
    let _ = action;
    let body = if request.body().is_empty() {
        json!({})
    } else {
        serde_json::from_slice(request.body())
            .map_err(|error| ApiError::bad_json(error.to_string()))?
    };
    Ok((room, fence, body))
}
