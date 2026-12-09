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
    {
        // A finished move leaves this journal on the new placement as `done`.
        // A `done` journal targeting the current source is therefore reusable;
        // `finished` is the old source's terminal copy.
        let reusable = matches!(existing["state"].as_str(), Some("rolled_back" | "finished"))
            || (existing["state"].as_str() == Some("done")
                && existing["target"].as_str() == Some(source));
        if !reusable {
            return Err(conflict("A room move is already running."));
        }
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
    // `start` upserts, replacing a finished/rolled_back journal in one
    // statement so a settled room can move again.
    if let Err(error) = repo::room_migration::start(
        &ctx.database,
        room_id,
        source,
        target,
        updated.fence,
        cutoff,
    )
    .await
    {
        let _ = cluster
            .update_room(room_id, updated.fence, source, PlacementState::Settled)
            .await;
        return Err(db(error));
    }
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
    if !matches!(row["state"].as_str(), Some("copying" | "draining")) {
        return Err(conflict("Room move is not copying."));
    }
    let target = row["target"].as_str().unwrap_or("").to_owned();
    let fence = row["fence"].as_i64().unwrap_or_default();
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
    // The placement CAS is the switch point. A retry after a partial journal
    // write must finish the existing switch, not restore over target writes.
    if placed.region == target && placed.state == PlacementState::Draining {
        return complete_switch(ctx, room_id, &row, &target, &placed, None).await;
    }
    if placed.region != self_region(ctx)? || placed.state != PlacementState::Moving {
        return Err(conflict("Placement fence moved."));
    }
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
    // Claim the target before the journal says draining: a CAS failure leaves
    // the placement (and journal) still on the source/copying path.
    let updated = cluster
        .update_room(room_id, fence, &target, PlacementState::Draining)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if updated.region != target || updated.fence == fence {
        return Err(conflict("Placement fence moved."));
    }
    // Writes that raced the final copy cannot be replayed without wiping
    // target writes after the bump; record a gap when the source moved. Set
    // the gap before the fence, so a failure in a later write is retried
    // conservatively.
    let after = repo::room_snapshot::max_stream(&ctx.database, room_id)
        .await
        .map_err(db)?;
    let gap = after > before;
    repo::room_migration::set_gap(&ctx.database, room_id, gap)
        .await
        .map_err(db)?;
    repo::room_migration::set_fence(&ctx.database, room_id, updated.fence)
        .await
        .map_err(db)?;
    repo::room_migration::set_state(&ctx.database, room_id, "draining")
        .await
        .map_err(db)?;
    complete_switch(ctx, room_id, &row, &target, &updated, Some(gap)).await
}

async fn complete_switch(
    ctx: &Ctx,
    room_id: &str,
    row: &Value,
    target: &str,
    placed: &shitpost_cluster::directory::Placement,
    gap: Option<bool>,
) -> Result<Value> {
    let fence = placed.fence;
    let history_gap = match gap {
        Some(gap) => gap,
        None => {
            // Missing journal fence means the CAS won but the journal write
            // did not; the source may have advanced.
            if row["fence"].as_i64().unwrap_or_default() != fence {
                true
            } else {
                row["history_gap"].as_bool().unwrap_or(false)
            }
        }
    };
    if gap.is_none() {
        if row["history_gap"].as_bool().unwrap_or(false) != history_gap {
            repo::room_migration::set_gap(&ctx.database, room_id, history_gap)
                .await
                .map_err(db)?;
        }
        if row["fence"].as_i64().unwrap_or_default() != fence {
            repo::room_migration::set_fence(&ctx.database, room_id, fence)
                .await
                .map_err(db)?;
        }
        if row["state"].as_str() != Some("draining") {
            repo::room_migration::set_state(&ctx.database, room_id, "draining")
                .await
                .map_err(db)?;
        }
    }
    call_target(
        ctx,
        target,
        room_id,
        fence,
        "finalize",
        &json!({"fence": fence}),
    )
    .await?;
    repo::room_migration::set_state(&ctx.database, room_id, "done")
        .await
        .map_err(db)?;
    Ok(json!({
        "state": "draining",
        "target": target,
        "fence": fence,
        "history_gap": history_gap
    }))
}

pub async fn finish(ctx: &Ctx, room_id: &str) -> Result<Value> {
    let row = move_row(ctx, room_id).await?;
    if row["source"].as_str() != Some(self_region(ctx)?) {
        return Err(ApiError::invalid_param(
            "Run the finish on the source region.",
        ));
    }
    let target = row["target"].as_str().unwrap_or("").to_owned();
    let fence = row["fence"].as_i64().unwrap_or_default();
    if row["state"].as_str() == Some("finished") {
        return Ok(json!({
            "state": "settled",
            "target": target,
            "fence": fence,
            "idempotent": true
        }));
    }
    if row["state"].as_str() != Some("done") {
        return Err(conflict("Room move is not switched."));
    }
    // Source rows are deleted below; fill a recorded gap while they exist.
    if row["history_gap"].as_bool().unwrap_or(false) {
        let repaired = repair(ctx, room_id).await?;
        if !repaired["repaired"].as_bool().unwrap_or(false) {
            return Err(conflict("Room history gap could not be repaired."));
        }
    }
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
    if placed.region != target {
        return Err(conflict("Room is not placed at the target."));
    }
    // A previous finish may have settled the placement and then failed to
    // delete (partial delete); settle only when still draining, and accept an
    // already-settled target so the retry completes the delete.
    let settled_fence = match placed.state {
        PlacementState::Draining => {
            let updated = cluster
                .update_room(room_id, placed.fence, &target, PlacementState::Settled)
                .await
                .map_err(|error| ApiError::internal_error(error.to_string()))?;
            if updated.fence != placed.fence {
                updated.fence
            } else {
                let current = cluster
                    .directory()
                    .get_room(room_id)
                    .await
                    .map_err(|error| ApiError::internal_error(error.to_string()))?
                    .ok_or_else(|| ApiError::not_found("Room placement not found."))?;
                if current.region == target && current.state == PlacementState::Settled {
                    current.fence
                } else {
                    return Err(conflict("Placement fence moved."));
                }
            }
        }
        PlacementState::Settled => placed.fence,
        _ => return Err(conflict("Room is not draining at the target.")),
    };
    let txn = ctx.database.begin().await.map_err(db)?;
    if let Err(error) = repo::room_snapshot::delete_room(&txn, room_id).await {
        let _ = txn.rollback().await;
        return Err(db(error));
    }
    txn.commit().await.map_err(db)?;
    repo::room_migration::set_state(&ctx.database, room_id, "finished")
        .await
        .map_err(db)?;
    Ok(json!({"state": "settled", "target": target, "fence": settled_fence}))
}

pub async fn rollback(ctx: &Ctx, room_id: &str) -> Result<Value> {
    let row = move_row(ctx, room_id).await?;
    if row["source"].as_str() != Some(self_region(ctx)?) {
        return Err(ApiError::invalid_param(
            "Run the rollback on the source region.",
        ));
    }
    if matches!(
        row["state"].as_str(),
        Some("draining" | "done" | "finished")
    ) {
        return Err(conflict("Cannot roll back after the switch."));
    }
    let source = row["source"].as_str().unwrap_or("");
    let target = row["target"].as_str().unwrap_or("");
    let fence = row["fence"].as_i64().unwrap_or_default();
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
    // A stale journal fence would let the CAS below return a row that merely
    // looks moved; require the placement to still match the journal first.
    if placed.region != source {
        return Err(conflict("Placement fence moved."));
    }
    // If the rollback CAS won but the journal write did not, the placement is
    // already back at the source with the incremented fence. Accept that
    // layout so a retry can finish instead of wedging on the stale fence.
    if placed.state == PlacementState::Settled && placed.fence >= fence {
        // Already rolled back; only the journal must catch up.
    } else if placed.state == PlacementState::Moving && placed.fence == fence {
        let _ = call_target(ctx, target, room_id, fence, "abort", &json!({})).await;
        let updated = cluster
            .update_room(room_id, placed.fence, source, PlacementState::Settled)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        if updated.region != source || updated.fence == placed.fence {
            return Err(conflict("Placement fence moved."));
        }
    } else {
        return Err(conflict("Placement fence moved."));
    };
    if placed.state != PlacementState::Settled {
        let _ = call_target(ctx, target, room_id, fence, "abort", &json!({})).await;
    }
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
    match verify_snapshot(ctx, room_id, &snapshot, false).await {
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

async fn verify_snapshot(
    ctx: &Ctx,
    room_id: &str,
    snapshot: &Value,
    state_subset: bool,
) -> Result<usize> {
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
    let signer = ctx
        .signer
        .as_deref()
        .ok_or_else(|| ApiError::internal_error("no federation signer"))?;
    let local_doc = shitpost_cluster::key_document(
        signer,
        ctx.config.server_name.as_str(),
        repo::auth::now_ms() + 300_000,
    )
    .await
    .map_err(|error| ApiError::internal_error(error.to_string()))?;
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
        verifier
            .verify_event_with_local_doc(
                &pdu,
                sender.server_name().as_str(),
                &rules,
                ctx.config.server_name.as_str(),
                &local_doc,
            )
            .await
            .map_err(|error| {
                ApiError::internal_error(format!("signature {event_id}: {error:?}"))
            })?;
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
    .map_err(db)?;
    let mismatch = if state_subset {
        // A repair merges over target writes: compare state keys, not the
        // source's superseded event IDs.
        let snapshot_keys = snapshot["tables"]["current_state_events"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| {
                Some((
                    row["type"].as_str()?.to_owned(),
                    row["state_key"].as_str()?.to_owned(),
                ))
            })
            .collect::<BTreeSet<_>>();
        !snapshot_keys.is_subset(&current.keys().cloned().collect())
    } else {
        let current = current
            .into_values()
            .map(|id| id.to_string())
            .collect::<BTreeSet<_>>();
        state != current
    };
    if mismatch {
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

/// Fill a recorded history gap from the source while its rows still exist.
///
/// Best-effort: a fresh source snapshot is merged into the target without
/// deleting target writes that landed after the switch. When the source rows
/// are gone the gap is left explicit (`history_gap: true`).
pub async fn repair(ctx: &Ctx, room_id: &str) -> Result<Value> {
    let row = move_row(ctx, room_id).await?;
    let source = row["source"].as_str().unwrap_or("").to_owned();
    let target = row["target"].as_str().unwrap_or("").to_owned();
    let fence = row["fence"].as_i64().unwrap_or_default();
    let here = self_region(ctx)?;
    if source != here && target != here {
        return Err(ApiError::invalid_param("Run the repair on a move region."));
    }
    if !matches!(row["state"].as_str(), Some("done" | "finished")) {
        return Err(conflict("Room move has not switched."));
    }
    if !row["history_gap"].as_bool().unwrap_or(false) {
        return Ok(json!({"history_gap": false, "repaired": false}));
    }
    let source_finished = row["state"].as_str() == Some("finished");
    let snapshot = if source_finished {
        None
    } else if source == here {
        match repo::rooms::get_room(&ctx.database, room_id)
            .await
            .map_err(db)?
        {
            Some(_) => Some(
                repo::room_snapshot::dump(&ctx.database, room_id)
                    .await
                    .map_err(db)?,
            ),
            None => None,
        }
    } else {
        let value =
            call_target(ctx, &source, room_id, fence, "repair-snapshot", &json!({})).await?;
        Some(value["snapshot"].clone())
    };
    let body = match snapshot {
        Some(snapshot) => json!({"source_available": true, "snapshot": snapshot}),
        None => json!({"source_available": false}),
    };
    let result = call_target(ctx, &target, room_id, fence, "repair", &body).await?;
    if result["repaired"].as_bool().unwrap_or(false) {
        repo::room_migration::set_gap(&ctx.database, room_id, false)
            .await
            .map_err(db)?;
    }
    Ok(result)
}

/// Source side of [`repair`]: hand the current source rows to the target.
pub async fn import_repair_snapshot(
    ctx: &Ctx,
    room_id: &str,
    fence: i64,
    _body: &Value,
) -> Result<Value> {
    let row = move_row(ctx, room_id).await?;
    if row["source"].as_str() != Some(self_region(ctx)?) {
        return Err(ApiError::invalid_param("Not the room move source."));
    }
    if row["state"].as_str() != Some("done") {
        return Err(conflict("Room move has not switched."));
    }
    if fence != row["fence"].as_i64().unwrap_or_default() {
        return Err(conflict("Room move fence moved."));
    }
    if repo::rooms::get_room(&ctx.database, room_id)
        .await
        .map_err(db)?
        .is_none()
    {
        return Err(ApiError::not_found("Source room rows are gone."));
    }
    let snapshot = repo::room_snapshot::dump(&ctx.database, room_id)
        .await
        .map_err(db)?;
    Ok(json!({"snapshot": snapshot}))
}

/// Target side of [`repair`]: merge a source snapshot over the local rows.
pub async fn import_repair(ctx: &Ctx, room_id: &str, fence: i64, body: &Value) -> Result<Value> {
    let row = target_move(ctx, room_id, fence).await?;
    if row["state"].as_str() != Some("done") {
        return Err(conflict("Room move has not switched."));
    }
    if !body["source_available"].as_bool().unwrap_or(false) {
        repo::room_migration::set_error(&ctx.database, room_id, "history gap: source lost")
            .await
            .map_err(db)?;
        return Ok(json!({"history_gap": true, "repaired": false}));
    }
    let snapshot = body["snapshot"].clone();
    if snapshot["room_id"].as_str() != Some(room_id) {
        return Err(ApiError::bad_json("Snapshot room mismatch."));
    }
    let txn = ctx.database.begin().await.map_err(db)?;
    if let Err(error) =
        repo::room_snapshot::merge(&txn, room_id, self_region(ctx)?, &snapshot).await
    {
        let _ = txn.rollback().await;
        return Err(db(error));
    }
    txn.commit().await.map_err(db)?;
    match verify_snapshot(ctx, room_id, &snapshot, true).await {
        Ok(events) => {
            repo::room_migration::set_gap(&ctx.database, room_id, false)
                .await
                .map_err(db)?;
            Ok(json!({"history_gap": false, "repaired": true, "events": events}))
        }
        Err(error) => {
            let _ =
                repo::room_migration::set_error(&ctx.database, room_id, &error.to_string()).await;
            Ok(json!({
                "history_gap": true,
                "repaired": false,
                "error": error.to_string()
            }))
        }
    }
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use shitpost_cluster::directory::Directory as _;
    use shitpost_cluster::{Cluster, MemoryDirectory, PlacementKind};
    use shitpost_core::Config;
    use shitpost_core::cluster::{ClusterConfig, SignerConfig, SignerKind};
    use shitpost_data::repo::room_snapshot::TABLES;
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};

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

    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.unwrap();
        for statement in split(include_str!(
            "../../shitpost-data/src/migrations/2300_room_migration.sql"
        )) {
            db.execute_unprepared(&statement).await.unwrap();
        }
        db.execute_unprepared(
            "CREATE TABLE rooms (
                room_id TEXT NOT NULL PRIMARY KEY,
                is_public BOOLEAN,
                creator TEXT,
                room_version TEXT,
                has_auth_chain_index BOOLEAN
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TABLE events (
                event_id TEXT NOT NULL PRIMARY KEY,
                room_id TEXT NOT NULL DEFAULT '',
                stream_ordering BIGINT NOT NULL DEFAULT 0
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TABLE stream_sequences (stream_name TEXT PRIMARY KEY, last_id BIGINT NOT NULL)",
        )
        .await
        .unwrap();
        for (table, _) in TABLES {
            if matches!(*table, "rooms" | "events") {
                continue;
            }
            db.execute_unprepared(&format!(
                "CREATE TABLE {table} (
                    room_id TEXT,
                    event_id TEXT,
                    state_group BIGINT,
                    id BIGINT,
                    chain_id BIGINT,
                    origin_chain_id BIGINT,
                    target_chain_id BIGINT
                )"
            ))
            .await
            .unwrap();
        }
        db
    }

    async fn test_ctx() -> (Ctx, Arc<MemoryDirectory>) {
        let database = test_db().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let app = axum::Router::new().fallback(|| async { axum::Json(json!({"ok": true})) });
            axum::serve(listener, app).await.unwrap();
        });
        let cluster_config = ClusterConfig {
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
            cluster: cluster_config.clone(),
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
        let dir = Arc::new(MemoryDirectory::default());
        dir.put_health("b", "n1", true).await.unwrap();
        let cluster = Cluster::from_directory(cluster_config, dir.clone());
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        let key = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
        let path = std::env::temp_dir().join(format!(
            "room-move-key-{}-{}.pem",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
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
                objects: Arc::new(crate::media::store::LocalStore::new(std::env::temp_dir())),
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
            dir,
        )
    }

    async fn seed_room(ctx: &Ctx, room_id: &str) {
        ctx.database
            .execute_unprepared(&format!("INSERT INTO rooms (room_id) VALUES ('{room_id}')"))
            .await
            .unwrap();
        ctx.cluster
            .as_ref()
            .unwrap()
            .directory()
            .create_room(room_id, "a")
            .await
            .unwrap();
    }

    async fn draining(dir: &MemoryDirectory, room_id: &str) -> i64 {
        let placed = dir.get_room(room_id).await.unwrap().unwrap();
        dir.update_placement(
            PlacementKind::Room,
            room_id,
            placed.fence,
            "b",
            PlacementState::Draining,
        )
        .await
        .unwrap()
        .fence
    }

    #[tokio::test]
    async fn finished_move_can_start_again() {
        let (ctx, dir) = test_ctx().await;
        let id = "!r:example.org";
        seed_room(&ctx, id).await;
        start(&ctx, id, "b").await.unwrap();
        let placed = dir.get_room(id).await.unwrap().unwrap();
        dir.update_placement(
            PlacementKind::Room,
            id,
            placed.fence,
            "a",
            PlacementState::Settled,
        )
        .await
        .unwrap();
        repo::room_migration::set_state(&ctx.database, id, "finished")
            .await
            .unwrap();
        let value = start(&ctx, id, "b").await.unwrap();
        assert_eq!(value["state"], "moving");
        let row = repo::room_migration::get(&ctx.database, id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row["state"], "moving");
        assert_eq!(row["target"], "b");
        assert_eq!(row["history_gap"], false);
    }

    #[tokio::test]
    async fn rollback_settles_the_source_and_marks_rolled_back() {
        let (ctx, _dir) = test_ctx().await;
        let id = "!r:example.org";
        seed_room(&ctx, id).await;
        start(&ctx, id, "b").await.unwrap();
        let value = rollback(&ctx, id).await.unwrap();
        assert_eq!(value["state"], "rolled_back");
        let row = repo::room_migration::get(&ctx.database, id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row["state"], "rolled_back");
        let placed = ctx
            .cluster
            .as_ref()
            .unwrap()
            .directory()
            .get_room(id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(placed.region, "a");
        assert_eq!(placed.state, PlacementState::Settled);
        assert!(placed.fence > row["fence"].as_i64().unwrap());
    }

    #[tokio::test]
    async fn rollback_cas_failure_keeps_the_move() {
        let (ctx, dir) = test_ctx().await;
        let id = "!r:example.org";
        seed_room(&ctx, id).await;
        start(&ctx, id, "b").await.unwrap();
        let placed = dir.get_room(id).await.unwrap().unwrap();
        dir.update_placement(
            PlacementKind::Room,
            id,
            placed.fence,
            "a",
            PlacementState::Moving,
        )
        .await
        .unwrap();
        assert!(rollback(&ctx, id).await.is_err());
        let row = repo::room_migration::get(&ctx.database, id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row["state"], "moving");
    }

    #[tokio::test]
    async fn rollback_refuses_after_done() {
        let (ctx, dir) = test_ctx().await;
        let id = "!r:example.org";
        seed_room(&ctx, id).await;
        let fence = draining(&dir, id).await;
        repo::room_migration::start(&ctx.database, id, "a", "b", fence, 0)
            .await
            .unwrap();
        repo::room_migration::set_state(&ctx.database, id, "done")
            .await
            .unwrap();
        assert!(rollback(&ctx, id).await.is_err());
        let row = repo::room_migration::get(&ctx.database, id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row["state"], "done");
    }

    #[tokio::test]
    async fn finish_is_idempotent_after_settlement() {
        let (ctx, dir) = test_ctx().await;
        let id = "!r:example.org";
        seed_room(&ctx, id).await;
        let fence = draining(&dir, id).await;
        repo::room_migration::start(&ctx.database, id, "a", "b", fence, 0)
            .await
            .unwrap();
        repo::room_migration::set_state(&ctx.database, id, "done")
            .await
            .unwrap();
        let value = finish(&ctx, id).await.unwrap();
        assert_eq!(value["state"], "settled");
        assert!(
            repo::rooms::get_room(&ctx.database, id)
                .await
                .unwrap()
                .is_none()
        );
        let again = finish(&ctx, id).await.unwrap();
        assert_eq!(again["idempotent"], true);
        let row = repo::room_migration::get(&ctx.database, id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row["state"], "finished");
    }

    #[tokio::test]
    async fn finish_retries_after_a_partial_delete() {
        let (ctx, dir) = test_ctx().await;
        let id = "!r:example.org";
        seed_room(&ctx, id).await;
        let fence = draining(&dir, id).await;
        repo::room_migration::start(&ctx.database, id, "a", "b", fence, 0)
            .await
            .unwrap();
        repo::room_migration::set_state(&ctx.database, id, "done")
            .await
            .unwrap();
        ctx.database
            .execute_unprepared("DROP TABLE federation_outbox")
            .await
            .unwrap();
        assert!(finish(&ctx, id).await.is_err());
        let row = repo::room_migration::get(&ctx.database, id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row["state"], "done");
        ctx.database
            .execute_unprepared("CREATE TABLE federation_outbox (room_id TEXT)")
            .await
            .unwrap();
        let value = finish(&ctx, id).await.unwrap();
        assert_eq!(value["state"], "settled");
    }
}
