//! Inbound server-server handlers. The edge verifies `X-Matrix`; these run on
//! the owning shard and re-verify PDUs cheaply.
//!
//! Spec: server-server API v1.19. Every room-scoped endpoint runs the
//! `m.room.server_acl` gate first ([`federation_acl`]), then the membership
//! gate. PDUs are verified over the room version's redaction, content-hashed,
//! auth-checked, and only then persisted.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use ruma::api::Direction;
use ruma::api::error::ErrorKind;
use ruma::{OwnedDeviceId, OwnedEventId, OwnedRoomId, OwnedUserId};
use serde_json::{Map, Value, json};
use shitpost_cluster::federation::{FederationVerifier, VerifyError};
use shitpost_core::types::{
    EventBase, JsonDict, StateFilter, StateMap, StoredEvent, UnpersistedEventContext,
};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;
use shitpost_data::sea_orm::{ConnectionTrait, DatabaseTransaction, TransactionTrait};

use crate::{Ctx, event_auth, federation_acl, message};

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

/// How long a duplicate `/send` waits for the request that won the
/// transaction claim. Long enough for a whole transaction to process.
const TRANSACTION_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

fn verify(error: VerifyError) -> ApiError {
    match error {
        VerifyError::Malformed(value) | VerifyError::Unauthorized(value) => ApiError::new(
            axum::http::StatusCode::UNAUTHORIZED,
            ErrorKind::Unknown,
            value,
        ),
        VerifyError::NotAllowed(value) => ApiError::forbidden(format!("origin {value}")),
        VerifyError::Upstream(value) => ApiError::internal_error(value),
    }
}

fn invalid_param(message: impl Into<String>) -> ApiError {
    event_auth::custom_code_error(
        axum::http::StatusCode::BAD_REQUEST,
        "M_INVALID_PARAM",
        message,
    )
}

fn missing_param(message: impl Into<String>) -> ApiError {
    event_auth::custom_code_error(
        axum::http::StatusCode::BAD_REQUEST,
        "M_MISSING_PARAM",
        message,
    )
}

fn incompatible_room_version(version: &str) -> ApiError {
    let body = json!({
        "errcode": "M_INCOMPATIBLE_ROOM_VERSION",
        "error": "Your homeserver does not support the features required for this room",
        "room_version": version,
    });
    ApiError(ruma::api::error::Error::new(
        axum::http::StatusCode::BAD_REQUEST,
        ruma::api::error::ErrorBody::Json(body),
    ))
}

pub async fn authenticate(ctx: &Ctx, request: &http::Request<bytes::Bytes>) -> Result<String> {
    let header = request
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            ApiError::new(
                axum::http::StatusCode::UNAUTHORIZED,
                ErrorKind::Unknown,
                "Missing X-Matrix",
            )
        })?;
    let uri = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or_else(|| request.uri().path());
    verifier(ctx)?
        .verify(request.method().as_str(), uri, request.body(), header)
        .await
        .map_err(verify)
}

pub(crate) fn verifier(ctx: &Ctx) -> Result<FederationVerifier> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    Ok(FederationVerifier::new(
        ctx.http.clone(),
        cluster.directory().clone(),
        ctx.config.server_name.to_string(),
        cluster.config().federation_allowlist.clone(),
        cluster.config().federation_insecure,
    ))
}

pub(crate) async fn sign_pdu(
    ctx: &Ctx,
    pdu: &mut Value,
    rules: &ruma::room_version_rules::RoomVersionRules,
) -> Result<()> {
    let signer = ctx
        .signer
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no federation signer"))?;
    let mut unsigned = pdu.clone();
    if let Some(object) = unsigned.as_object_mut() {
        object.remove("signatures");
        object.remove("unsigned");
    }
    let canonical: ruma::canonical_json::CanonicalJsonObject =
        serde_json::from_value(unsigned).map_err(|error| ApiError::bad_json(error.to_string()))?;
    let payload = ruma::canonical_json::RedactingSerializer::new()
        .rules(&rules.redaction)
        .serialize(&canonical)
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    let signature = signer
        .sign(payload.as_bytes())
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if !pdu["signatures"].is_object() {
        pdu["signatures"] = json!({});
    }
    let signatures = pdu["signatures"].as_object_mut().unwrap();
    let entity = signatures
        .entry(ctx.config.server_name.to_string())
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| ApiError::bad_json("signature entity"))?;
    entity.insert(signature.key_id, Value::String(signature.signature));
    Ok(())
}

fn sender_server(pdu: &Value) -> Option<String> {
    pdu["sender"]
        .as_str()
        .and_then(|sender| sender.parse::<OwnedUserId>().ok())
        .map(|user| user.server_name().to_string())
}

async fn room_version(ctx: &Ctx, room_id: &str) -> Result<String> {
    repo::rooms::get_room_version(&ctx.database, room_id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Unknown room"))
}

/// The sender/state_key/membership/room/event-id validation the membership
/// endpoints MUST apply (`M_INVALID_PARAM`, `M_MISSING_PARAM`).
fn check_stored_id(room_version: &str, stored: &str, event_id: &str) -> Result<()> {
    if shitpost_core::room_version::numeric_version(room_version)
        .is_some_and(|version| version >= 4)
        || stored == event_id
    {
        Ok(())
    } else {
        Err(invalid_param("event_id does not match the event"))
    }
}

fn validate_membership(
    pdu: &Value,
    room_id: &str,
    event_id: &str,
    origin: &str,
    membership: &str,
    state_key_is_sender: bool,
) -> Result<()> {
    if event_id.is_empty() {
        return Err(missing_param("event_id"));
    }
    if pdu["event_id"].as_str().is_some_and(|id| id != event_id) {
        return Err(invalid_param("event_id differs from the URL"));
    }
    match pdu["room_id"].as_str() {
        Some(room) if room == room_id => {}
        _ => return Err(invalid_param("room_id differs from the URL")),
    }
    if pdu["type"].as_str() != Some("m.room.member") {
        return Err(invalid_param("not a membership event"));
    }
    if pdu["content"]["membership"].as_str() != Some(membership) {
        return Err(invalid_param(format!("not a {membership} event")));
    }
    let Some(sender) = pdu["sender"]
        .as_str()
        .and_then(|sender| sender.parse::<OwnedUserId>().ok())
    else {
        return Err(invalid_param("missing sender"));
    };
    if sender.server_name() != origin {
        return Err(invalid_param("sender is not on the origin server"));
    }
    if state_key_is_sender {
        if pdu["state_key"].as_str() != Some(sender.as_str()) {
            return Err(invalid_param("state_key differs from sender"));
        }
    } else if pdu["state_key"].as_str().is_none_or(|key| key.is_empty()) {
        return Err(invalid_param("missing state_key"));
    }
    Ok(())
}

async fn process_pdu(
    ctx: &Ctx,
    mut pdu: Value,
    forced_version: Option<&str>,
    skip_auth: bool,
    depth: usize,
) -> Result<String> {
    if depth > 128 {
        return Err(ApiError::internal_error(
            "state DAG fetch recursed too deeply",
        ));
    }
    let sender = pdu["sender"]
        .as_str()
        .ok_or_else(|| ApiError::bad_json("missing sender"))?
        .to_owned();
    let sender_id: ruma::OwnedUserId = sender
        .parse()
        .map_err(|error: ruma::IdParseError| ApiError::bad_json(error.to_string()))?;
    let sender_server = sender_id.server_name().to_string();

    let event_type = pdu["type"]
        .as_str()
        .ok_or_else(|| ApiError::bad_json("missing type"))?
        .to_owned();
    let state_key = pdu["state_key"].as_str().map(str::to_owned);
    let origin_server_ts = pdu["origin_server_ts"]
        .as_i64()
        .ok_or_else(|| ApiError::bad_json("missing ts"))?;
    let create = event_type == "m.room.create" && state_key.as_deref() == Some("");

    let room_version = if create {
        pdu["content"]["room_version"]
            .as_str()
            .unwrap_or("1")
            .to_owned()
    } else if let Some(version) = forced_version {
        version.to_owned()
    } else {
        let room = pdu["room_id"]
            .as_str()
            .ok_or_else(|| ApiError::bad_json("missing room_id"))?;
        room_version(ctx, room).await?
    };
    let rules = event_auth::room_version_rules(&room_version)?;
    if !create {
        federation_acl::enforce_pdu(ctx, &pdu).await?;
    }
    verifier(ctx)?
        .verify_event(&pdu, &sender_server, &rules)
        .await
        .map_err(verify)?;

    // Content hash mismatch means the event must be stored redacted.
    let canonical: ruma::canonical_json::CanonicalJsonObject = serde_json::from_value(pdu.clone())
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    let calculated = ruma::signatures::content_hash(&canonical)
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    let digest = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(pdu["hashes"]["sha256"].as_str().unwrap_or(""))
        .unwrap_or_default();
    if digest != calculated.as_bytes() {
        // MSC4242 fields are not in ruma's redaction keep-list; keep them so
        // the state DAG survives a redacted event.
        let keep_state = pdu.get("prev_state_events").cloned();
        let redacted = ruma::canonical_json::redact(canonical, &rules.redaction, None)
            .map_err(|error| ApiError::bad_json(error.to_string()))?;
        let mut value = serde_json::to_value(redacted)
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        if let Some(keep) = keep_state {
            value["prev_state_events"] = keep;
        }
        pdu = value;
    }

    let computed_id = format!("${}", message::reference_hash_for_pdu(&pdu, &rules)?);
    let hashed_ids = shitpost_core::room_version::numeric_version(&room_version)
        .is_some_and(|version| version >= 4);
    let event_id = match pdu["event_id"].as_str() {
        // Hashed ID: the URL/body value is advisory, the content wins.
        Some(_) if hashed_ids => computed_id,
        Some(id) => id.to_owned(),
        None => computed_id,
    };
    let v12_create = create
        && shitpost_core::room_version::numeric_version(&room_version)
            .is_some_and(|version| version >= 12);
    let room_id = match pdu["room_id"].as_str() {
        Some(room) if v12_create => {
            let expected = format!("!{}", event_id.trim_start_matches('$'));
            if room != expected {
                return Err(ApiError::bad_json(
                    "v12 create room_id does not match the event id",
                ));
            }
            expected
        }
        Some(room) => room.to_owned(),
        None if v12_create => format!("!{}", event_id.trim_start_matches('$')),
        None if create => format!("!{}", event_id.trim_start_matches('$')),
        None => return Err(ApiError::bad_json("missing room_id")),
    };
    let existing_outlier = repo::state::event_outlier(&ctx.database, &event_id)
        .await
        .map_err(db)?;
    if existing_outlier == Some(false) {
        if shitpost_core::room_version::is_state_dag(&room_version)
            && repo::state::is_partial_state_room(&ctx.database, &room_id)
                .await
                .map_err(db)?
        {
            let txn = ctx.database.begin().await.map_err(db)?;
            advance_partial_state_for_dag(&txn, &room_id, &event_id).await?;
            txn.commit().await.map_err(db)?;
        }
        return Ok(event_id);
    }
    let was_outlier = existing_outlier == Some(true);

    // The room row must exist before auth: `check_auth_rules_for_event` reads
    // the room version from it, and the create's own bootstrap needs the row.
    let bootstrap = create || forced_version.is_some();
    if bootstrap
        && repo::rooms::get_room(&ctx.database, &room_id)
            .await
            .map_err(db)?
            .is_none()
    {
        repo::rooms::store_room(&ctx.database, &room_id, &sender, false, &room_version)
            .await
            .map_err(db)?;
    }

    if let Some(cluster) = &ctx.cluster {
        let _ = cluster.ensure_room(&room_id).await;
    }
    let prev_events = pdu["prev_events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    // MSC4242: state events before this event. The list is authoritative and
    // every referenced event must be locally known before the event can join
    // the timeline. Otherwise it is staged as an outlier and retried when the
    // missing DAG nodes arrive.
    let state_dag = shitpost_core::room_version::is_state_dag(&room_version);
    let mut prev_state_events: Option<Vec<String>> = None;
    if state_dag {
        let mut listed: Vec<String> = pdu["prev_state_events"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        if create {
            if !listed.is_empty() {
                return Err(ApiError::bad_json(
                    "m.room.create must have no prev_state_events",
                ));
            }
        } else {
            if listed.len() > 20 {
                return Err(ApiError::bad_json(
                    "prev_state_events has more than 20 entries",
                ));
            }
            if listed.is_empty() {
                listed =
                    repo::rooms::get_state_forward_extremities_for_room(&ctx.database, &room_id)
                        .await
                        .map_err(db)?;
            }
            if listed.is_empty() {
                return Err(ApiError::bad_json(
                    "non-create event has no prev_state_events",
                ));
            }
            fetch_missing_state_events(ctx, &room_id, &sender_server, &listed, depth).await?;
        }
        prev_state_events = Some(listed);
    }
    let supplied_auth_events: Vec<String> = if state_dag {
        Vec::new()
    } else {
        pdu["auth_events"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    };
    let referenced: Vec<&String> = match &prev_state_events {
        Some(ids) => ids.iter().collect(),
        None => prev_events.iter().chain(&supplied_auth_events).collect(),
    };
    let referenced_ids: Vec<String> = referenced.iter().map(|id| (*id).clone()).collect();
    let known = repo::events::have_events_in_timeline(&ctx.database, &referenced_ids)
        .await
        .map_err(db)?;
    let outlier = !create && referenced.iter().any(|id| !known.contains(*id));
    if state_dag && !outlier {
        validate_prev_state_events(
            &ctx.database,
            &room_id,
            prev_state_events.as_deref().unwrap_or_default(),
        )
        .await?;
    }
    let (state_before, state_group) = if outlier {
        (StateMap::new(), None)
    } else {
        match &prev_state_events {
            Some(state_tips) if !state_tips.is_empty() => {
                message::state_before_at_tips(ctx, &rules, state_tips).await?
            }
            Some(_) => (StateMap::new(), None),
            None if prev_events.is_empty() => {
                // A PDU may arrive without prev_events (e.g. a test client or a
                // synthetic message). It still becomes a forward extremity, so it
                // must carry a state group; use the current tips as its state
                // basis instead of leaving the event unmapped.
                let tips = repo::rooms::get_forward_extremities_for_room(&ctx.database, &room_id)
                    .await
                    .map_err(db)?;
                if tips.is_empty() {
                    (StateMap::new(), None)
                } else {
                    message::state_before_at_tips(ctx, &rules, &tips).await?
                }
            }
            None => message::state_before_at_tips(ctx, &rules, &prev_events).await?,
        }
    };
    let content = pdu["content"].clone();
    let event = EventBase {
        event_id: event_id.clone(),
        room_id: room_id.clone(),
        sender,
        event_type,
        state_key,
        content,
        origin_server_ts,
    };
    let redacts = pdu["redacts"].as_str().map(str::to_owned);
    let sticky_duration_ms = pdu
        .get("msc4354_sticky")
        .and_then(|sticky| sticky.get("duration_ms"))
        .and_then(serde_json::Value::as_u64)
        .and_then(|duration| u32::try_from(duration).ok())
        .map(|duration| duration.min(3_600_000))
        .filter(|duration| *duration > 0);
    // The calculated auth set. On the state-DAG path it comes from the
    // resolved state before the event, never from the PDU.
    let auth_events: Vec<String> = if state_dag {
        event_auth::filter_auth_state(&rules, &event, &state_before)?
            .values()
            .cloned()
            .collect()
    } else {
        supplied_auth_events
    };
    if !skip_auth && !outlier {
        let auth_state = event_auth::filter_auth_state(&rules, &event, &state_before)?;
        if let Err(error) = event_auth::check_auth_rules_for_event(
            ctx,
            &event,
            &auth_state,
            &prev_events,
            redacts.as_deref(),
        )
        .await
        {
            // Store the refused PDU as a rejected outlier with the reason
            // (Synapse `_auth_and_persist_outliers`), then keep the original
            // auth failure as the caller's answer.
            let item = shitpost_data::repo::persist::EventToPersist {
                event: event.clone(),
                context: UnpersistedEventContext {
                    state_group,
                    state_before: state_before.clone(),
                    app_service_requests: Vec::new(),
                },
                prev_events: prev_events.clone(),
                auth_events: auth_events.clone(),
                prev_state_events: prev_state_events.clone(),
                depth: pdu["depth"].as_i64().unwrap_or(0),
                redacts,
                pdu_json: pdu.clone(),
                soft_failed: false,
                sticky_duration_ms,
            };
            if let Ok(txn) = ctx.database.begin().await {
                if was_outlier {
                    let _ =
                        repo::state::prepare_outlier_for_repersist_txn(&txn, &event.event_id).await;
                }
                let _ = shitpost_data::repo::persist::persist_rejected_event_txn(
                    &txn,
                    &item,
                    &error.to_string(),
                )
                .await;
                let _ = txn.commit().await;
            }
            return Err(error);
        }
    }
    // MSC4242: only message events soft-fail; a state event stays a state tip.
    let soft_failed = !state_dag_only_state_event(state_dag, event.state_key.as_deref())
        && !event_auth::policy_accepts(ctx, &pdu, &rules).await?;
    if soft_failed {
        tracing::debug!(%event_id, "PDU soft-failed: no valid policy-server signature");
    }
    let txn = ctx.database.begin().await.map_err(db)?;
    if bootstrap
        && repo::rooms::get_room(&txn, &room_id)
            .await
            .map_err(db)?
            .is_none()
    {
        repo::rooms::store_room(&txn, &room_id, &event.sender, false, &room_version)
            .await
            .map_err(db)?;
    }
    let item = shitpost_data::repo::persist::EventToPersist {
        event,
        context: UnpersistedEventContext {
            state_group,
            state_before,
            app_service_requests: Vec::new(),
        },
        prev_events,
        auth_events,
        prev_state_events,
        depth: pdu["depth"].as_i64().unwrap_or(0),
        redacts,
        pdu_json: pdu,
        soft_failed,
        sticky_duration_ms,
    };
    let region = ctx.cluster.as_ref().map(|cluster| cluster.self_region());
    if outlier {
        repo::state::persist_outlier_txn(&txn, &item)
            .await
            .map_err(db)?;
    } else {
        if was_outlier {
            repo::state::prepare_outlier_for_repersist_txn(&txn, &event_id)
                .await
                .map_err(db)?;
        }
        repo::persist::persist_events_txn_region(&txn, &[item], region)
            .await
            .map_err(db)?;
        if repo::state::is_partial_state_room(&txn, &room_id)
            .await
            .map_err(db)?
        {
            repo::state::stage_partial_state_events_txn(
                &txn,
                &room_id,
                std::slice::from_ref(&event_id),
            )
            .await
            .map_err(db)?;
        }
        if state_dag {
            advance_partial_state_for_dag(&txn, &room_id, &event_id).await?;
        }
    }
    txn.commit().await.map_err(db)?;
    Ok(event_id)
}

/// MSC4242: a state event never soft-fails; its place in the state DAG is
/// what current state is built from.
fn state_dag_only_state_event(state_dag: bool, state_key: Option<&str>) -> bool {
    state_dag && state_key.is_some()
}

/// A newly de-outliered event can complete the state DAG promised by a faster
/// join. Walk through the arrived nodes and resolve only the durable partial
/// snapshots they cover; the repository clears the room when none remain.
async fn advance_partial_state_for_dag(
    txn: &DatabaseTransaction,
    room_id: &str,
    root: &str,
) -> Result<()> {
    if !repo::state::is_partial_state_room(txn, room_id)
        .await
        .map_err(db)?
    {
        return Ok(());
    }
    let partial: BTreeSet<String> = repo::state::get_partial_state_event_ids(txn, room_id)
        .await
        .map_err(db)?
        .into_iter()
        .collect();
    let mut stack = vec![root.to_owned()];
    let mut seen = BTreeSet::new();
    let mut resolved = Vec::new();
    let mut reached_create = false;
    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        let Some(row) = txn
            .query_one_raw(repo::sql_stmt(
                txn.get_database_backend(),
                "SELECT type, outlier, rejection_reason FROM events \
                 WHERE event_id = ? AND room_id = ?",
                vec![id.as_str().into(), room_id.into()],
            ))
            .await
            .map_err(db)?
        else {
            return Ok(());
        };
        let event_type: String = row.try_get("", "type").map_err(db)?;
        let outlier: bool = row.try_get("", "outlier").map_err(db)?;
        let rejected: Option<String> = row.try_get("", "rejection_reason").map_err(db)?;
        if outlier || rejected.is_some() {
            return Ok(());
        }
        if partial.contains(&id) {
            resolved.push(id.clone());
        }
        if event_type == "m.room.create" {
            reached_create = true;
        }
        stack.extend(
            repo::rooms::get_prev_state_events_for_event(txn, &id)
                .await
                .map_err(db)?,
        );
    }
    if reached_create {
        repo::state::advance_partial_state_room_txn(txn, room_id, &resolved)
            .await
            .map_err(db)?;
    }
    Ok(())
}

/// Walk `/get_missing_events` (`state_dag: true`) until every id in `wanted`
/// is in the timeline. A sender which cannot provide the whole subgraph leaves
/// the referring event as an outlier rather than inventing an incomplete state
/// snapshot; a later delivery retries it.
async fn fetch_missing_state_events(
    ctx: &Ctx,
    room_id: &str,
    origin: &str,
    wanted: &[String],
    depth: usize,
) -> Result<()> {
    let known = repo::events::have_events_in_timeline(&ctx.database, wanted)
        .await
        .map_err(db)?;
    let missing: Vec<String> = wanted
        .iter()
        .filter(|id| !known.contains(*id))
        .cloned()
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let Some(signer) = ctx.signer.as_ref() else {
        return Ok(());
    };
    let Some(cluster) = ctx.cluster.as_ref() else {
        return Ok(());
    };
    let uri = format!(
        "/_matrix/federation/v1/get_missing_events/{}?state_dag=true",
        urlencode(room_id)
    );
    let body = json!({
        "earliest_events": [],
        "latest_events": missing,
        "limit": 100,
        "state_dag": true,
    });
    let (status, bytes) = verifier(ctx)?
        .signed_post(signer.as_ref(), origin, &uri, &body)
        .await
        .map_err(verify)?;
    if status != 200 {
        return Err(ApiError::internal_error(format!(
            "get_missing_events from {origin}: HTTP {status}"
        )));
    }
    let response: Value = serde_json::from_slice(&bytes)
        .map_err(|error| ApiError::internal_error(format!("get_missing_events: {error}")))?;
    let events = response["events"].as_array().cloned().unwrap_or_default();
    let version = room_version(ctx, room_id).await?;
    // Response order is nearest-first; process ancestors first.
    for event in events.into_iter().rev() {
        let Some(id) = event["event_id"].as_str().map(str::to_owned) else {
            continue;
        };
        if repo::state::event_outlier(&ctx.database, &id)
            .await
            .map_err(db)?
            == Some(false)
        {
            continue;
        }
        Box::pin(process_pdu(ctx, event, Some(&version), true, depth + 1)).await?;
    }
    let _ = cluster;
    Ok(())
}

/// Percent-encode a federation path segment (`!`/`:` are legal but keep the
/// path unambiguous).
fn urlencode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Every `prev_state_event` must be a stored, non-rejected state event in
/// this room.
async fn validate_prev_state_events(
    conn: &impl ConnectionTrait,
    room_id: &str,
    ids: &[String],
) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    for id in ids {
        let body = repo::events::get_event_json(conn, id)
            .await
            .map_err(db)?
            .ok_or_else(|| ApiError::not_found(format!("unknown prev_state_event {id}")))?;
        let value: Value = serde_json::from_str(&body)
            .map_err(|error| ApiError::internal_error(format!("event_json {id}: {error}")))?;
        let event_room = value["room_id"].as_str().map(str::to_owned).or_else(|| {
            (value["type"].as_str() == Some("m.room.create")
                && value["state_key"].as_str() == Some(""))
            .then(|| format!("!{}", id.trim_start_matches('$')))
        });
        if event_room.as_deref() != Some(room_id) {
            return Err(ApiError::bad_json(format!(
                "prev_state_event {id} is in another room"
            )));
        }
        let state_key = conn
            .query_one_raw(repo::sql_stmt(
                conn.get_database_backend(),
                "SELECT state_key FROM events WHERE event_id = ?",
                vec![shitpost_data::sea_orm::Value::from(id.as_str())],
            ))
            .await
            .map_err(db)?
            .and_then(|row| row.try_get::<Option<String>>("", "state_key").ok())
            .flatten();
        if state_key.is_none() {
            return Err(ApiError::bad_json(format!(
                "prev_state_event {id} is not a state event"
            )));
        }
        let rejected = conn
            .query_one_raw(repo::sql_stmt(
                conn.get_database_backend(),
                "SELECT rejection_reason FROM events WHERE event_id = ?",
                vec![shitpost_data::sea_orm::Value::from(id.as_str())],
            ))
            .await
            .map_err(db)?
            .and_then(|row| row.try_get::<Option<String>>("", "rejection_reason").ok())
            .flatten();
        if rejected.is_some() {
            return Err(ApiError::bad_json(format!(
                "prev_state_event {id} was rejected"
            )));
        }
    }
    Ok(())
}

async fn pdu_response_key(ctx: &Ctx, pdu: &Value, index: usize) -> String {
    if let Some(id) = pdu["event_id"].as_str() {
        return id.to_owned();
    }
    let Some(room) = pdu["room_id"].as_str() else {
        return index.to_string();
    };
    let Ok(Some(version)) = repo::rooms::get_room_version(&ctx.database, room).await else {
        return index.to_string();
    };
    let Ok(rules) = event_auth::room_version_rules(&version) else {
        return index.to_string();
    };
    message::reference_hash_for_pdu(pdu, &rules)
        .map(|hash| format!("${hash}"))
        .unwrap_or_else(|_| index.to_string())
}

/// Outbound `m.receipt` EDU for one user's receipt to every remote server in
/// the room except the receipt's origin server (Synapse
/// `ReceiptsHandler._push_remote_receipts`). Only the two federated receipt
/// types go out; `stream_id` keeps the outbox row id stable across retries of
/// the same receipt.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_receipt_edu(
    ctx: &Ctx,
    room_id: &str,
    receipt_type: &str,
    user_id: &str,
    event_id: &str,
    thread_id: Option<&str>,
    ts: i64,
    stream_id: i64,
) {
    // `m.read.private` is private to the receiving user's server: it never
    // leaves this homeserver, so only plain `m.read` is federated.
    if receipt_type != "m.read" {
        return;
    }
    let Ok(user) = user_id.parse::<OwnedUserId>() else {
        return;
    };
    let origin = user.server_name().as_str();
    let destinations = match shitpost_data::repo::federation_outbox::remote_destinations_in_room(
        &ctx.database,
        room_id,
        ctx.config.server_name.as_str(),
    )
    .await
    {
        Ok(destinations) => destinations,
        Err(error) => {
            tracing::debug!(%error, "receipt EDU destinations");
            return;
        }
    };

    let mut data = Map::new();
    data.insert("ts".to_owned(), json!(ts));
    if let Some(thread_id) = thread_id {
        data.insert("thread_id".to_owned(), json!(thread_id));
    }
    let mut user_receipt = Map::new();
    user_receipt.insert("data".to_owned(), Value::Object(data));
    user_receipt.insert("event_ids".to_owned(), json!([event_id]));
    let mut users = Map::new();
    users.insert(user_id.to_owned(), Value::Object(user_receipt));
    let mut types = Map::new();
    types.insert(receipt_type.to_owned(), Value::Object(users));
    let mut content = Map::new();
    content.insert(room_id.to_owned(), Value::Object(types));
    let content = Value::Object(content);

    let id = format!("edu-receipt-{room_id}-{receipt_type}-{stream_id}");
    let region = ctx
        .cluster
        .as_ref()
        .map(|cluster| cluster.self_region().to_owned())
        .unwrap_or_default();
    for destination in destinations {
        if destination == origin {
            continue;
        }
        let result = shitpost_data::repo::federation_outbox::enqueue_edu(
            &ctx.database,
            &region,
            &destination,
            &id,
            "m.receipt",
            &content,
        )
        .await;
        if let Err(error) = result {
            tracing::debug!(%error, %destination, "receipt EDU enqueue");
        }
    }
}

pub async fn send(ctx: &Ctx, origin: &str, txn_id: &str, body: &Value) -> Result<(u16, Value)> {
    let replay = |status: i32, response: &str| {
        (
            status as u16,
            serde_json::from_str(response).unwrap_or_else(|_| json!({})),
        )
    };
    match repo::federation::claim(&ctx.database, origin, txn_id)
        .await
        .map_err(db)?
    {
        repo::federation::Claim::Existing(status, response) if status != 0 => {
            return Ok(replay(status, &response));
        }
        repo::federation::Claim::Existing(_, _) => {
            // Another request won the claim and is still processing. Poll for
            // its committed response rather than processing the transaction a
            // second time (which would duplicate its PDUs/EDUs). The backoff
            // caps at 250ms and the deadline is long enough for a whole
            // transaction; only a claim whose worker died falls through to a
            // fresh attempt.
            let deadline = std::time::Instant::now() + TRANSACTION_WAIT;
            let mut wait = std::time::Duration::from_millis(25);
            loop {
                tokio::time::sleep(wait).await;
                if let Some((status, response)) =
                    repo::federation::get_transaction(&ctx.database, origin, txn_id)
                        .await
                        .map_err(db)?
                    && status != 0
                {
                    return Ok(replay(status, &response));
                }
                if std::time::Instant::now() >= deadline {
                    break;
                }
                wait = (wait * 2).min(std::time::Duration::from_millis(250));
            }
        }
        repo::federation::Claim::New => {}
    }

    let error = |code: &str, message: &str| json!({"errcode": code, "error": message});
    async fn finish(
        ctx: &Ctx,
        origin: &str,
        txn_id: &str,
        status: u16,
        response: Value,
    ) -> (u16, Value) {
        if let Ok(text) = serde_json::to_string(&response) {
            let _ = repo::federation::complete_transaction(
                &ctx.database,
                origin,
                txn_id,
                i32::from(status),
                &text,
            )
            .await;
        }
        (status, response)
    }
    let Some(transaction_origin) = body["origin"].as_str() else {
        return Ok(finish(ctx, origin, txn_id, 400, error("M_MISSING_PARAM", "origin")).await);
    };
    if transaction_origin != origin {
        return Ok(finish(
            ctx,
            origin,
            txn_id,
            400,
            error("M_INVALID_PARAM", "origin differs from X-Matrix"),
        )
        .await);
    }
    if body["origin_server_ts"].as_i64().is_none() {
        return Ok(finish(
            ctx,
            origin,
            txn_id,
            400,
            error("M_MISSING_PARAM", "origin_server_ts"),
        )
        .await);
    }
    let Some(pdus) = body["pdus"].as_array() else {
        return Ok(finish(ctx, origin, txn_id, 400, error("M_NOT_JSON", "pdus")).await);
    };
    if pdus.len() > 50 {
        return Ok(finish(
            ctx,
            origin,
            txn_id,
            400,
            error("M_TOO_LARGE", "more than 50 PDUs"),
        )
        .await);
    }
    let edus = match body.get("edus") {
        Some(Value::Array(edus)) => edus.as_slice(),
        Some(_) => {
            return Ok(finish(ctx, origin, txn_id, 400, error("M_NOT_JSON", "edus")).await);
        }
        None => &[],
    };
    if edus.len() > 100 {
        return Ok(finish(
            ctx,
            origin,
            txn_id,
            400,
            error("M_TOO_LARGE", "more than 100 EDUs"),
        )
        .await);
    }

    let mut results = Map::new();
    for (index, pdu) in pdus.iter().enumerate() {
        match process_pdu(ctx, pdu.clone(), None, false, 0).await {
            Ok(event_id) => {
                results.insert(event_id, json!({}));
            }
            Err(error) => {
                let key = pdu_response_key(ctx, pdu, index).await;
                results.insert(key, json!({"error": error.to_string()}));
            }
        }
    }
    for edu in edus {
        if let Err(error) = handle_edu(ctx, origin, edu).await {
            tracing::debug!(%error, "federation EDU");
        }
    }
    Ok(finish(ctx, origin, txn_id, 200, json!({"pdus": results})).await)
}

pub async fn require_server_in_room(ctx: &Ctx, origin: &str, room_id: &str) -> Result<()> {
    let state = repo::state::get_current_state_ids(&ctx.database, room_id, StateFilter::default())
        .await
        .map_err(db)?;
    for (key, id) in &state {
        if key.0 != "m.room.member" {
            continue;
        }
        let Some(body) = repo::events::get_event_json(&ctx.database, id.as_str())
            .await
            .map_err(db)?
        else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&body) else {
            continue;
        };
        if value["content"]["membership"].as_str() != Some("join") {
            continue;
        }
        if sender_server(&value).as_deref() == Some(origin) {
            return Ok(());
        }
    }
    if let Some(id) = state.get(&("m.room.history_visibility".to_owned(), String::new()))
        && let Some(body) = repo::events::get_event_json(&ctx.database, id.as_str())
            .await
            .map_err(db)?
        && serde_json::from_str::<Value>(&body).is_ok_and(|value| {
            value["content"]["history_visibility"].as_str() == Some("world_readable")
        })
    {
        return Ok(());
    }
    Err(ApiError::forbidden("Server is not in the room"))
}

/// Run the two room gates shared by every room-scoped read: ACL then origin
/// membership.
async fn room_read_gate(ctx: &Ctx, origin: &str, room_id: &str) -> Result<()> {
    federation_acl::enforce(ctx, origin, room_id).await?;
    require_server_in_room(ctx, origin, room_id).await
}

async fn handle_edu(ctx: &Ctx, origin: &str, edu: &Value) -> Result<()> {
    let Some(kind) = edu["edu_type"].as_str() else {
        return Err(ApiError::bad_json("EDU without edu_type"));
    };
    let content = &edu["content"];
    match kind {
        "m.device_list_update" => {
            let user: OwnedUserId = content["user_id"]
                .as_str()
                .unwrap_or("")
                .parse()
                .map_err(|error: ruma::IdParseError| ApiError::bad_json(error.to_string()))?;
            if user.server_name() != origin {
                return Err(ApiError::forbidden("Device-list user is not the origin"));
            }
            let device = content["device_id"]
                .as_str()
                .filter(|device| !device.is_empty())
                .map(OwnedDeviceId::from)
                .ok_or_else(|| ApiError::bad_json("EDU missing device_id"))?;
            let stream = content["stream_id"]
                .as_i64()
                .or_else(|| content["stream_id"].as_str().and_then(|v| v.parse().ok()))
                .ok_or_else(|| ApiError::bad_json("EDU missing stream_id"))?;
            let content: JsonDict = content
                .as_object()
                .cloned()
                .ok_or_else(|| ApiError::bad_json("EDU content"))?;
            let txn = ctx.database.begin().await.map_err(db)?;
            if let Some(previous) =
                repo::devices::get_device_list_last_stream_id_for_remote(&txn, &user)
                    .await
                    .map_err(db)?
                    .and_then(|value| value.parse::<i64>().ok())
                && previous >= stream
            {
                txn.commit().await.map_err(db)?;
                return Ok(());
            }
            repo::devices::update_remote_device_list_cache_entry(
                &txn,
                &user,
                &device,
                &content,
                &stream.to_string(),
            )
            .await
            .map_err(db)?;
            repo::devices::record_device_list_federation_update(
                &txn,
                origin,
                &user,
                &device,
                stream,
                &content,
                ctx.config.server_name.as_str(),
            )
            .await
            .map_err(db)?;
            txn.commit().await.map_err(db)?;
            Ok(())
        }
        "m.direct_to_device" => {
            let sender: OwnedUserId = content["sender"]
                .as_str()
                .unwrap_or("")
                .parse()
                .map_err(|error: ruma::IdParseError| ApiError::bad_json(error.to_string()))?;
            if sender.server_name() != origin {
                return Err(ApiError::forbidden("To-device sender is not the origin"));
            }
            let event_type = content["type"]
                .as_str()
                .ok_or_else(|| ApiError::bad_json("EDU missing type"))?;
            let message_id = content["message_id"]
                .as_str()
                .filter(|message_id| !message_id.is_empty())
                .ok_or_else(|| ApiError::bad_json("EDU missing message_id"))?;
            let Some(messages) = content["messages"].as_object() else {
                return Ok(());
            };
            let mut by_user: BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceId, JsonDict>> =
                BTreeMap::new();
            for (user, devices) in messages {
                let Ok(user) = user.parse::<OwnedUserId>() else {
                    continue;
                };
                if user.server_name().as_str() != ctx.config.server_name.as_str() {
                    continue;
                }
                let Some(devices) = devices.as_object() else {
                    continue;
                };
                for (device, body) in devices {
                    let message = json!({
                        "type": event_type,
                        "sender": sender.as_str(),
                        "content": body,
                    });
                    let Some(message) = message.as_object().cloned() else {
                        continue;
                    };
                    by_user
                        .entry(user.clone())
                        .or_default()
                        .insert(OwnedDeviceId::from(device.as_str()), message);
                }
            }
            let txn = ctx.database.begin().await.map_err(db)?;
            let delivered = repo::devices::add_messages_from_remote_to_device_inbox(
                &txn,
                origin,
                message_id,
                &by_user,
                ctx.config.server_name.as_str(),
                repo::auth::now_ms(),
            )
            .await
            .map_err(db)?;
            txn.commit().await.map_err(db)?;
            if delivered.is_some() {
                ctx.notify.publish("to_device");
            }
            Ok(())
        }
        "m.receipt" => {
            let Some(rooms) = content.as_object() else {
                return Ok(());
            };
            for (room_id, types) in rooms {
                let Ok(room) = room_id.parse::<OwnedRoomId>() else {
                    continue;
                };
                // Unknown rooms and origins that are not currently resident
                // in the room are ignored (Synapse
                // `get_current_hosts_in_room_or_partial_state_approximation`).
                if shitpost_data::repo::rooms::get_room(&ctx.database, room_id)
                    .await
                    .map_err(db)?
                    .is_none()
                {
                    continue;
                }
                let origin_is_resident =
                    shitpost_data::repo::rooms::get_users_in_room(&ctx.database, room_id)
                        .await
                        .map_err(db)?
                        .iter()
                        .filter_map(|user| user.parse::<OwnedUserId>().ok())
                        .any(|user| user.server_name() == origin);
                if !origin_is_resident {
                    continue;
                }
                // A denied room ignores all its receipts.
                if federation_acl::enforce(ctx, origin, room_id).await.is_err() {
                    continue;
                }
                let Some(types) = types.as_object() else {
                    continue;
                };
                for (receipt_type, receipt_users) in types {
                    // Only `m.read` is federated; `m.read.private` belongs
                    // to the origin server's copy and is ignored here.
                    if receipt_type != "m.read" {
                        continue;
                    }
                    let Some(receipt_users) = receipt_users.as_object() else {
                        continue;
                    };

                    // Spec v1.19 shape: `user -> {data, event_ids}`. Older
                    // senders used `event_id -> user -> data`; accept both.
                    let new_shape = receipt_users.keys().any(|key| {
                        key.parse::<OwnedUserId>().is_ok()
                            && receipt_users[key]
                                .get("event_ids")
                                .is_some_and(|ids| ids.is_array())
                    });
                    if new_shape {
                        for (user, user_receipt) in receipt_users {
                            let Ok(user) = user.parse::<OwnedUserId>() else {
                                continue;
                            };
                            if user.server_name() != origin {
                                continue;
                            }
                            let Some(user_receipt) = user_receipt.as_object() else {
                                continue;
                            };
                            let Some(event_ids) =
                                user_receipt.get("event_ids").and_then(Value::as_array)
                            else {
                                continue;
                            };
                            let Some(data) = user_receipt.get("data").and_then(Value::as_object)
                            else {
                                continue;
                            };
                            let Some(ts) = data.get("ts").and_then(Value::as_i64) else {
                                continue;
                            };
                            let ids: Vec<OwnedEventId> = event_ids
                                .iter()
                                .filter_map(Value::as_str)
                                .filter_map(|id| id.parse().ok())
                                .collect();
                            if ids.is_empty() {
                                continue;
                            }
                            let thread = data.get("thread_id").and_then(Value::as_str);
                            let mut kept = Map::new();
                            kept.insert("ts".to_owned(), json!(ts));
                            if let Some(thread) = thread {
                                kept.insert("thread_id".to_owned(), json!(thread));
                            }
                            let txn = ctx.database.begin().await.map_err(db)?;
                            let position = repo::ephemeral::insert_receipt_txn(
                                &txn,
                                &room,
                                receipt_type,
                                &user,
                                &ids,
                                thread,
                                Value::Object(kept),
                            )
                            .await
                            .map_err(db)?;
                            txn.commit().await.map_err(db)?;
                            if let Some(position) = position {
                                crate::appservice::ephemeral::notify_receipt(
                                    ctx,
                                    position.stream_id,
                                )
                                .await;
                            }
                        }
                        continue;
                    }

                    // Legacy shape: `event_id -> user -> data`.
                    for (event_id, users) in receipt_users {
                        let Ok(event) = event_id.parse::<OwnedEventId>() else {
                            continue;
                        };
                        let Some(users) = users.as_object() else {
                            continue;
                        };
                        for (user, data) in users {
                            let Ok(user) = user.parse::<OwnedUserId>() else {
                                continue;
                            };
                            if user.server_name() != origin {
                                continue;
                            }
                            let Some(data) = data.as_object() else {
                                continue;
                            };
                            let Some(ts) = data.get("ts").and_then(Value::as_i64) else {
                                continue;
                            };
                            let mut kept = Map::new();
                            kept.insert("ts".to_owned(), json!(ts));
                            if let Some(thread) = data.get("thread_id").and_then(Value::as_str) {
                                kept.insert("thread_id".to_owned(), json!(thread));
                            }
                            let txn = ctx.database.begin().await.map_err(db)?;
                            let position = repo::ephemeral::insert_receipt_txn(
                                &txn,
                                &room,
                                receipt_type,
                                &user,
                                std::slice::from_ref(&event),
                                data.get("thread_id").and_then(Value::as_str),
                                Value::Object(kept),
                            )
                            .await
                            .map_err(db)?;
                            txn.commit().await.map_err(db)?;
                            if let Some(position) = position {
                                crate::appservice::ephemeral::notify_receipt(
                                    ctx,
                                    position.stream_id,
                                )
                                .await;
                            }
                        }
                    }
                }
            }
            ctx.notify.publish("receipts");
            Ok(())
        }
        "m.typing" => {
            let Some(room_id) = content["room_id"].as_str() else {
                return Ok(());
            };
            if federation_acl::enforce(ctx, origin, room_id).await.is_err() {
                return Ok(());
            }
            let typing = content["typing"].as_bool().unwrap_or(false);
            let Some(users) = content["user_ids"].as_array() else {
                return Ok(());
            };
            for user in users.iter().filter_map(Value::as_str) {
                let Ok(user) = user.parse::<OwnedUserId>() else {
                    continue;
                };
                if user.server_name() != origin {
                    continue;
                }
                let result = if typing {
                    ctx.temp
                        .set_typing(room_id, user.as_str(), std::time::Duration::from_secs(30))
                        .await
                } else {
                    ctx.temp.clear_typing(room_id, user.as_str()).await
                };
                if let Err(error) = result {
                    tracing::debug!(%error, "typing EDU");
                }
            }
            ctx.notify.publish("typing");
            crate::appservice::ephemeral::notify_typing(ctx, room_id).await;
            Ok(())
        }
        "m.presence" => {
            if !ctx.config.presence.enabled {
                return Ok(());
            }
            let Some(push) = content["push"].as_array() else {
                return Ok(());
            };
            let now = repo::auth::now_ms();
            let mut states = Vec::new();
            for entry in push {
                let Ok(user) = entry["user_id"]
                    .as_str()
                    .unwrap_or("")
                    .parse::<OwnedUserId>()
                else {
                    continue;
                };
                if user.server_name() != origin {
                    continue;
                }
                let Some(presence) = entry["presence"].as_str() else {
                    continue;
                };
                let last_active_ago = entry["last_active_ago"].as_i64().unwrap_or(0);
                states.push(shitpost_core::types::UserPresenceState {
                    user_id: user.to_string(),
                    state: presence.to_owned(),
                    last_active_ts: now.saturating_sub(last_active_ago),
                    last_user_sync_ts: 0,
                    status_msg: entry["status_msg"].as_str().map(str::to_owned),
                    currently_active: entry["currently_active"].as_bool().unwrap_or(false),
                });
            }
            if states.is_empty() {
                return Ok(());
            }
            let (_, token) = repo::ephemeral::update_presence(&ctx.database, &states)
                .await
                .map_err(db)?;
            let users: Vec<String> = states.iter().map(|state| state.user_id.clone()).collect();
            crate::appservice::ephemeral::notify_presence(ctx, &users, token).await;
            ctx.notify.publish("presence");
            Ok(())
        }
        "m.signing_key_update" => {
            let Ok(user) = content["user_id"]
                .as_str()
                .unwrap_or("")
                .parse::<OwnedUserId>()
            else {
                return Ok(());
            };
            if user.server_name() != origin {
                return Ok(());
            }
            let txn = ctx.database.begin().await.map_err(db)?;
            let mut changed = false;
            for (field, key_type) in [
                ("master_key", "master"),
                ("self_signing_key", "self_signing"),
            ] {
                let Some(key) = content[field].as_object() else {
                    continue;
                };
                let stream_id = repo::streams::stream_id_alloc::allocate_stream_ids(
                    &txn,
                    repo::devices::DEVICE_LISTS_STREAM,
                    1,
                )
                .await
                .map_err(db)?[0];
                repo::keys::set_e2e_cross_signing_key_with_instance(
                    &txn,
                    user.as_str(),
                    key_type,
                    key,
                    stream_id,
                    None,
                )
                .await
                .map_err(db)?;
                changed = true;
            }
            txn.commit().await.map_err(db)?;
            if changed {
                ctx.notify.publish("device_lists");
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

async fn state_ids_for(ctx: &Ctx, room_id: &str, event_id: Option<&str>) -> Result<Vec<String>> {
    let ids = match event_id {
        Some(event_id) => {
            repo::state::get_state_ids_for_event(&ctx.database, event_id, StateFilter::default())
                .await
                .map_err(db)?
        }
        None => repo::state::get_current_state_ids(&ctx.database, room_id, StateFilter::default())
            .await
            .map_err(db)?,
    };
    let mut ids = ids
        .into_values()
        .map(|id| id.to_string())
        .collect::<Vec<_>>();
    ids.sort();
    Ok(ids)
}

/// The state at `event_id` (or current) and its transitive auth chain.
async fn state_snapshot(
    ctx: &Ctx,
    room_id: &str,
    event_id: Option<&str>,
) -> Result<(Vec<String>, Vec<String>)> {
    let pdu_ids = state_ids_for(ctx, room_id, event_id).await?;
    let auth_chain_ids = event_auth::auth_chain(ctx, &pdu_ids, false).await?;
    Ok((auth_chain_ids, pdu_ids))
}

/// An `event_id` query parameter must name a known event in this room
/// (`404 M_NOT_FOUND` otherwise; spec `/state`/`/state_ids`).
async fn require_event_in_room(ctx: &Ctx, room_id: &str, event_id: &str) -> Result<()> {
    if event_id.is_empty() {
        return Err(missing_param("event_id"));
    }
    let Some(body) = repo::events::get_event_json(&ctx.database, event_id)
        .await
        .map_err(db)?
    else {
        return Err(ApiError::not_found("Unknown event"));
    };
    let value: Value =
        serde_json::from_str(&body).map_err(|error| ApiError::internal_error(error.to_string()))?;
    let actual = event_room_id(&value, event_id);
    if actual.as_deref() != Some(room_id) {
        return Err(ApiError::not_found("Event is not in the room"));
    }
    Ok(())
}

/// The room an event belongs to. A v12 create PDU omits `room_id`; its id is
/// the room id with the other sigil.
fn event_room_id(value: &Value, event_id: &str) -> Option<String> {
    if let Some(room_id) = value["room_id"].as_str() {
        return Some(room_id.to_owned());
    }
    if value["type"].as_str() == Some("m.room.create")
        && value["state_key"].as_str() == Some("")
        && let Some(hash) = event_id.strip_prefix('$')
    {
        return Some(format!("!{hash}"));
    }
    None
}

pub async fn state_ids(
    ctx: &Ctx,
    room_id: &str,
    event_id: Option<&str>,
    origin: &str,
) -> Result<Value> {
    room_read_gate(ctx, origin, room_id).await?;
    let event_id = event_id.ok_or_else(|| missing_param("event_id"))?;
    require_event_in_room(ctx, room_id, event_id).await?;
    let (auth_chain_ids, pdu_ids) = state_snapshot(ctx, room_id, Some(event_id)).await?;
    Ok(json!({"auth_chain_ids": auth_chain_ids, "pdu_ids": pdu_ids}))
}

pub async fn state(
    ctx: &Ctx,
    room_id: &str,
    event_id: Option<&str>,
    origin: &str,
) -> Result<Value> {
    room_read_gate(ctx, origin, room_id).await?;
    let event_id = event_id.ok_or_else(|| missing_param("event_id"))?;
    require_event_in_room(ctx, room_id, event_id).await?;
    let (auth_chain_ids, pdu_ids) = state_snapshot(ctx, room_id, Some(event_id)).await?;
    Ok(json!({
        "auth_chain": pdu_list(ctx, auth_chain_ids).await?,
        "pdus": pdu_list(ctx, pdu_ids).await?,
    }))
}

pub async fn event(ctx: &Ctx, event_id: &str, origin: &str) -> Result<Value> {
    if event_id.is_empty() {
        return Err(missing_param("event_id"));
    }
    let Some(body) = repo::events::get_event_json(&ctx.database, event_id)
        .await
        .map_err(db)?
    else {
        return Err(ApiError::not_found("Event not found"));
    };
    let value: Value =
        serde_json::from_str(&body).map_err(|error| ApiError::internal_error(error.to_string()))?;
    if let Some(room) = event_room_id(&value, event_id) {
        room_read_gate(ctx, origin, &room).await?;
    }
    Ok(json!({
        "origin": ctx.config.server_name.as_str(),
        "origin_server_ts": repo::auth::now_ms(),
        "pdus": [value],
    }))
}

pub async fn event_auth(ctx: &Ctx, room_id: &str, event_id: &str, origin: &str) -> Result<Value> {
    room_read_gate(ctx, origin, room_id).await?;
    require_event_in_room(ctx, room_id, event_id).await?;
    let version = room_version(ctx, room_id).await?;
    // MSC4242: the event carries no `auth_events`, so return the set
    // calculated from the state at its `prev_state_events` (plus the chain).
    if shitpost_core::room_version::is_state_dag(&version) {
        let rules = event_auth::room_version_rules(&version)?;
        let body = repo::events::get_event_json(&ctx.database, event_id)
            .await
            .map_err(db)?
            .ok_or_else(|| ApiError::not_found("Event not found"))?;
        let value: Value = serde_json::from_str(&body)
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        let tips: Vec<String> = value["prev_state_events"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        let state = if tips.is_empty() {
            StateMap::new()
        } else {
            message::state_before_at_tips(ctx, &rules, &tips).await?.0
        };
        let event = EventBase {
            event_id: event_id.to_owned(),
            room_id: room_id.to_owned(),
            sender: value["sender"].as_str().unwrap_or_default().to_owned(),
            event_type: value["type"].as_str().unwrap_or_default().to_owned(),
            state_key: value["state_key"].as_str().map(str::to_owned),
            content: value["content"].clone(),
            origin_server_ts: value["origin_server_ts"].as_i64().unwrap_or(0),
        };
        let direct: Vec<String> = event_auth::filter_auth_state(&rules, &event, &state)?
            .values()
            .cloned()
            .collect();
        let mut ids: Vec<String> = event_auth::auth_chain(ctx, &direct, true)
            .await?
            .into_iter()
            .collect();
        ids.sort();
        return Ok(json!({"auth_chain": pdu_list(ctx, ids).await?}));
    }
    let ids = event_auth::auth_chain(ctx, &[event_id.to_owned()], false).await?;
    Ok(json!({"auth_chain": pdu_list(ctx, ids).await?}))
}

pub async fn backfill(
    ctx: &Ctx,
    room_id: &str,
    v: &[String],
    limit: u32,
    origin: &str,
) -> Result<Value> {
    room_read_gate(ctx, origin, room_id).await?;
    let limit = limit.min(100) as usize;
    let mut out: Vec<Value> = Vec::with_capacity(limit);
    let mut seen = BTreeSet::new();
    let mut queue: Vec<String> = v.to_vec();
    queue.reverse();
    while let Some(id) = queue.pop() {
        if out.len() >= limit || !seen.insert(id.clone()) {
            continue;
        }
        let Some(body) = repo::events::get_event_json(&ctx.database, &id)
            .await
            .map_err(db)?
        else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&body) else {
            continue;
        };
        if value["room_id"].as_str() != Some(room_id) {
            continue;
        }
        let mut prev = value["prev_events"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect::<Vec<_>>();
        prev.reverse();
        queue.extend(prev);
        out.push(value);
    }
    Ok(json!({
        "origin": ctx.config.server_name.as_str(),
        "origin_server_ts": repo::auth::now_ms(),
        "pdus": out,
    }))
}

#[allow(clippy::too_many_arguments)]
pub async fn get_missing_events(
    ctx: &Ctx,
    room_id: &str,
    earliest: &[String],
    latest: &[String],
    limit: u32,
    min_depth: u32,
    state_dag: bool,
    origin: &str,
) -> Result<Value> {
    room_read_gate(ctx, origin, room_id).await?;
    if state_dag && (earliest.len() > 100 || latest.len() > 100) {
        return Err(invalid_param("too many earliest_events or latest_events"));
    }
    let earliest: BTreeSet<&str> = earliest.iter().map(String::as_str).collect();
    let latest_set: BTreeSet<&str> = latest.iter().map(String::as_str).collect();
    let mut queue: std::collections::VecDeque<(String, usize)> =
        latest.iter().cloned().map(|id| (id, 0)).collect();
    let mut seen = BTreeSet::new();
    // `(hops from latest, event_id, body)`; sorted before truncation so the
    // response is deterministic (MSC4242).
    let mut found: Vec<(usize, String, Value)> = Vec::new();
    while let Some((id, hops)) = queue.pop_front() {
        if earliest.contains(id.as_str()) || !seen.insert(id.clone()) {
            continue;
        }
        let Some(body) = repo::events::get_event_json(&ctx.database, &id)
            .await
            .map_err(db)?
        else {
            continue;
        };
        let value: Value = serde_json::from_str(&body)
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        if value["room_id"].as_str() != Some(room_id) {
            continue;
        }
        let links = if state_dag {
            "prev_state_events"
        } else {
            "prev_events"
        };
        for link in value[links]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
        {
            queue.push_back((link.to_owned(), hops + 1));
        }
        let depth = value["depth"].as_i64().unwrap_or(0);
        // A message event in `latest_events` always comes back, so the
        // caller can fill the state DAG in one round trip.
        let is_latest = latest_set.contains(id.as_str());
        if depth >= i64::from(min_depth) || (state_dag && is_latest) {
            found.push((hops, id, value));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let events: Vec<Value> = found
        .into_iter()
        .take(limit.min(100) as usize)
        .map(|(_, _, value)| value)
        .collect();
    Ok(json!({"events": events}))
}

pub async fn timestamp_to_event(
    ctx: &Ctx,
    room_id: &str,
    ts: i64,
    dir: &str,
    origin: &str,
) -> Result<Value> {
    room_read_gate(ctx, origin, room_id).await?;
    let direction = if dir == "f" {
        Direction::Forward
    } else {
        Direction::Backward
    };
    let id = repo::events::get_event_id_for_timestamp(&ctx.database, room_id, ts, direction)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("No event"))?;
    let body = repo::events::get_event_json(&ctx.database, &id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("No event"))?;
    let value: Value =
        serde_json::from_str(&body).map_err(|error| ApiError::internal_error(error.to_string()))?;
    Ok(json!({"event_id": id, "origin_server_ts": value["origin_server_ts"]}))
}

pub async fn query_directory(ctx: &Ctx, alias: &str) -> Result<Value> {
    let room = repo::rooms::get_association_from_room_alias(&ctx.database, alias)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Alias not found"))?;
    let mut servers = BTreeSet::new();
    for user in repo::rooms::get_users_in_room(&ctx.database, &room.room_id)
        .await
        .map_err(db)?
    {
        if let Ok(user) = user.parse::<OwnedUserId>() {
            servers.insert(user.server_name().to_string());
        }
    }
    if servers.is_empty() {
        servers.insert(ctx.config.server_name.to_string());
    }
    Ok(json!({"room_id": room.room_id, "servers": servers}))
}

pub async fn query_profile(ctx: &Ctx, user_id: &str, field: Option<&str>) -> Result<Value> {
    // The query string arrives still escaped here; only a percent-encoded
    // custom key (`org.example.color%2Efoo`-style) would otherwise miss the
    // stored key. `%` is outside the key grammar, so decoding a plain key is
    // a no-op.
    let field = field.map(crate::sync::percent_decode);
    let field = field.as_deref();
    let user: OwnedUserId = user_id
        .parse()
        .map_err(|error: ruma::IdParseError| ApiError::bad_json(error.to_string()))?;
    if user.server_name().as_str() != ctx.config.server_name.as_str()
        || repo::accounts::get_user_by_id(&ctx.database, user_id)
            .await?
            .is_none()
    {
        return Err(ApiError::not_found("User not found"));
    }
    // Synapse `on_profile_query`: with no `field` the whole public profile
    // (displayname, avatar_url and every custom field, `m.tz` included) is
    // answered; a single field 404s when it is unset.
    let mut response = Map::new();
    match field {
        None => {
            let profile = repo::accounts::get_profileinfo(&ctx.database, user_id).await?;
            if let Some(display_name) = profile.display_name {
                response.insert("displayname".to_owned(), Value::String(display_name));
            }
            if let Some(avatar_url) = profile.avatar_url {
                response.insert("avatar_url".to_owned(), Value::String(avatar_url));
            }
            response.extend(repo::accounts::get_profile_fields(&ctx.database, user_id).await?);
        }
        Some("displayname") => {
            let profile = repo::accounts::get_profileinfo(&ctx.database, user_id).await?;
            if let Some(display_name) = profile.display_name {
                response.insert("displayname".to_owned(), Value::String(display_name));
            }
        }
        Some("avatar_url") => {
            let profile = repo::accounts::get_profileinfo(&ctx.database, user_id).await?;
            if let Some(avatar_url) = profile.avatar_url {
                response.insert("avatar_url".to_owned(), Value::String(avatar_url));
            }
        }
        Some(field) => {
            let value = repo::accounts::get_profile_fields(&ctx.database, user_id)
                .await?
                .get(field)
                .cloned()
                .ok_or_else(|| ApiError::not_found("Profile field not found"))?;
            response.insert(field.to_owned(), value);
        }
    }
    Ok(Value::Object(response))
}

fn nest_device_keys(
    rows: std::collections::HashMap<(String, String), Map<String, Value>>,
) -> Value {
    let mut out = Map::new();
    for ((user, device), key) in rows {
        let user = out.entry(user).or_insert_with(|| Value::Object(Map::new()));
        if let Some(user) = user.as_object_mut() {
            user.insert(device, Value::Object(key));
        }
    }
    Value::Object(out)
}

pub async fn query_keys(ctx: &Ctx, body: &Value) -> Result<Value> {
    let mut query: Vec<(String, Option<String>)> = Vec::new();
    if let Some(users) = body["device_keys"].as_object() {
        for (user, devices) in users {
            let devices = devices.as_array();
            if devices.is_none_or(|devices| devices.is_empty()) {
                query.push((user.clone(), None));
            } else {
                for device in devices.into_iter().flatten().filter_map(Value::as_str) {
                    query.push((user.clone(), Some(device.to_owned())));
                }
            }
        }
    }
    let rows = repo::keys::get_e2e_device_keys_for_cs_api(&ctx.database, query.clone())
        .await
        .map_err(db)?;
    let users = query
        .iter()
        .map(|(user, _)| user.clone())
        .collect::<Vec<_>>();
    let cross = repo::keys::get_e2e_cross_signing_keys_bulk(
        &ctx.database,
        users.iter().map(String::as_str),
    )
    .await
    .map_err(db)?;
    let mut master = Map::new();
    let mut self_signing = Map::new();
    for (user, keys) in cross {
        for (kind, key) in keys {
            if kind == "master" {
                master.insert(user.clone(), Value::Object(key));
            } else if kind == "self_signing" {
                self_signing.insert(user.clone(), Value::Object(key));
            }
        }
    }
    Ok(json!({
        "device_keys": nest_device_keys(rows.into_iter().collect()),
        "master_keys": master,
        "self_signing_keys": self_signing,
        "failures": {},
    }))
}

pub async fn user_keys(ctx: &Ctx, user: &str) -> Result<Value> {
    let mut value = query_keys(ctx, &json!({"device_keys": {user: []}})).await?;
    if let Some(device_keys) = value["device_keys"].as_object_mut()
        && let Some(user_keys) = device_keys.get_mut(user)
    {
        let keys = user_keys.as_object().cloned().unwrap_or_default();
        *device_keys = keys;
    }
    Ok(value)
}

pub async fn media(ctx: &Ctx, media_id: &str, thumbnail: bool) -> Result<(String, bytes::Bytes)> {
    if thumbnail {
        let thumbnails = repo::media::get_local_media_thumbnails(&ctx.database, media_id)
            .await
            .map_err(db)?;
        if let Some(thumbnail) = thumbnails.first() {
            let key = crate::media::store::thumbnail_key(
                media_id,
                thumbnail.width as u32,
                thumbnail.height as u32,
                &thumbnail.method,
            );
            if let Some(bytes) = ctx.objects.get(&key).await? {
                return Ok((thumbnail.thumbnail_type.clone(), bytes));
            }
        }
        return Err(ApiError::not_found("Thumbnail not found"));
    }
    let row = repo::media::get_local_media_row(&ctx.database, media_id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Media not found"))?;
    let sha = row
        .sha256
        .as_deref()
        .ok_or_else(|| ApiError::not_found("Media not uploaded"))?;
    let bytes = ctx
        .objects
        .get(&crate::media::store::content_key(sha))
        .await?
        .ok_or_else(|| ApiError::not_found("Media bytes missing"))?;
    Ok((
        row.media_type
            .unwrap_or_else(|| "application/octet-stream".into()),
        bytes,
    ))
}

pub async fn claim_keys(ctx: &Ctx, value: &Value) -> Result<Value> {
    let mut query = Vec::new();
    if let Some(users) = value["one_time_keys"].as_object() {
        for (user, devices) in users {
            let Some(devices) = devices.as_object() else {
                continue;
            };
            for (device, algorithm) in devices {
                if let Some(algorithm) = algorithm.as_str() {
                    query.push((user.clone(), device.clone(), algorithm.to_owned(), 1));
                }
            }
        }
    }
    let (claimed, missing) = repo::keys::claim_e2e_one_time_keys_with_missing(&ctx.database, query)
        .await
        .map_err(db)?;
    let fallback_query = missing
        .into_iter()
        .map(|((user, device, algorithm), _)| (user, device, algorithm, true))
        .collect::<Vec<_>>();
    let fallback = repo::keys::claim_e2e_fallback_keys(&ctx.database, fallback_query)
        .await
        .map_err(db)?;
    let mut out = Map::new();
    for result in [claimed, fallback] {
        for (user, devices) in result {
            let user_value = out.entry(user).or_insert_with(|| json!({}));
            let Some(user_value) = user_value.as_object_mut() else {
                continue;
            };
            for (device, keys) in devices {
                let device_value = user_value.entry(device).or_insert_with(|| json!({}));
                let Some(device_value) = device_value.as_object_mut() else {
                    continue;
                };
                for (key_id, key) in keys {
                    device_value.insert(key_id, json!(key));
                }
            }
        }
    }
    Ok(json!({"one_time_keys": out, "failures": {}}))
}

pub async fn user_devices(ctx: &Ctx, user: &str) -> Result<Value> {
    let user_id: OwnedUserId = user
        .parse()
        .map_err(|error: ruma::IdParseError| ApiError::internal_error(error.to_string()))?;
    let devices = repo::devices::get_devices_by_user(&ctx.database, &user_id)
        .await
        .map_err(db)?;
    let rows = repo::keys::get_e2e_device_keys_for_cs_api(
        &ctx.database,
        devices
            .iter()
            .map(|device| (user.to_owned(), Some(device.device_id.clone()))),
    )
    .await
    .map_err(db)?;
    let mut out = Vec::new();
    for device in devices {
        let key = rows
            .get(&(user.to_owned(), device.device_id.clone()))
            .cloned()
            .unwrap_or_default();
        out.push(json!({
            "device_id": device.device_id,
            "keys": key,
            "device_display_name": device.display_name,
        }));
    }
    let stream_id = repo::streams::stream_positions::get_current_token(
        &ctx.database,
        repo::devices::DEVICE_LISTS_STREAM,
    )
    .await
    .map_err(db)?
    .max(0) as u64;
    let cross = repo::keys::get_e2e_cross_signing_keys_bulk(&ctx.database, [user])
        .await
        .map_err(db)?;
    let mut master = None;
    let mut self_signing = None;
    for (_, keys) in cross {
        for (kind, key) in keys {
            if kind == "master" {
                master = Some(Value::Object(key));
            } else if kind == "self_signing" {
                self_signing = Some(Value::Object(key));
            }
        }
    }
    let mut response = json!({
        "user_id": user,
        "stream_id": stream_id,
        "devices": out,
    });
    if let Some(master) = master {
        response["master_key"] = master;
    }
    if let Some(self_signing) = self_signing {
        response["self_signing_key"] = self_signing;
    }
    Ok(response)
}

/// Current membership string for `user` in `room` (remote members included).
async fn current_membership(ctx: &Ctx, room_id: &str, user: &str) -> Result<Option<String>> {
    let Some(event_id) =
        repo::state::get_current_state_event_id(&ctx.database, room_id, "m.room.member", user)
            .await
            .map_err(db)?
    else {
        return Ok(None);
    };
    let Some(body) = repo::events::get_event_json(&ctx.database, event_id.as_str())
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    Ok(serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|value| value["content"]["membership"].as_str().map(str::to_owned)))
}

/// Build an unsigned membership template: state-before auth events, current
/// forward extremities, and the next depth.
async fn membership_template(
    ctx: &Ctx,
    room_id: &str,
    user: &str,
    membership: &str,
    content: Value,
    authoriser: Option<&str>,
) -> Result<Value> {
    let room_version = room_version(ctx, room_id).await?;
    let rules = event_auth::room_version_rules(&room_version)
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let sender: OwnedUserId = user
        .parse()
        .map_err(|error: ruma::IdParseError| ApiError::internal_error(error.to_string()))?;
    let raw = ruma::serde::Raw::new(&content)
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let state_dag = shitpost_core::room_version::is_state_dag(&room_version);
    let mut prev_state_events = if state_dag {
        Some(
            repo::rooms::get_state_forward_extremities_for_room(&ctx.database, room_id)
                .await
                .map_err(db)?,
        )
    } else {
        None
    };
    let state_before: StateMap<String> = if let Some(tips) = &prev_state_events {
        if tips.is_empty() {
            StateMap::new()
        } else {
            message::state_before_at_tips(ctx, &rules, tips).await?.0
        }
    } else {
        repo::state::get_current_state_ids(&ctx.database, room_id, StateFilter::default())
            .await
            .map_err(db)?
            .into_iter()
            .map(|(key, id)| (key, id.to_string()))
            .collect()
    };
    let auth_events = event_auth::compute_auth_events(
        &rules,
        &ruma::events::TimelineEventType::RoomMember,
        &sender,
        Some(sender.as_str()),
        raw.json(),
        &state_before,
    )?;
    // MSC4242 out-of-band leave: name the membership being superseded when
    // the origin server has no other joined user in the room.
    if let Some(prev_state) = &mut prev_state_events
        && membership == "leave"
    {
        let server_in_room = state_before
            .iter()
            .filter(|((ty, _), _)| ty == "m.room.member")
            .any(|((_, key), _)| {
                key.parse::<OwnedUserId>()
                    .is_ok_and(|member| member.server_name() == sender.server_name())
            });
        if !server_in_room
            && let Some(membership_id) = repo::state::get_current_state_event_id(
                &ctx.database,
                room_id,
                "m.room.member",
                sender.as_str(),
            )
            .await
            .map_err(db)?
            && !prev_state.contains(&membership_id.to_string())
        {
            prev_state.push(membership_id.to_string());
        }
    }
    let prev_events = repo::rooms::get_forward_extremities_for_room(&ctx.database, room_id)
        .await
        .map_err(db)?;
    let row = ctx
        .database
        .query_one_raw(repo::sql_stmt(
            ctx.database.get_database_backend(),
            "SELECT COALESCE(MAX(depth), 0) + 1 FROM events WHERE room_id = ?",
            vec![room_id.into()],
        ))
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::internal_error("depth"))?;
    let depth: i64 = row.try_get_by_index(0).map_err(db)?;
    let mut event = json!({
        "type": "m.room.member",
        "room_id": room_id,
        "sender": sender.as_str(),
        "state_key": sender.as_str(),
        "content": content,
        "origin": ctx.config.server_name.as_str(),
        "origin_server_ts": repo::auth::now_ms(),
        "depth": depth,
        "prev_events": prev_events,
    });
    if let Some(prev_state_events) = prev_state_events {
        event["prev_state_events"] = json!(prev_state_events);
    } else {
        event["auth_events"] = json!(auth_events);
    }
    if let Some(authoriser) = authoriser {
        event["content"]["join_authorised_via_users_server"] = json!(authoriser);
    }
    let _ = membership;
    Ok(json!({"room_version": room_version, "event": event}))
}

fn negotiate(version: &str, ver: &[String]) -> Result<()> {
    if ver.is_empty() {
        // Spec default is `[1]`; only a v1 room can be assumed supported.
        return if version == "1" {
            Ok(())
        } else {
            Err(incompatible_room_version(version))
        };
    }
    if ver.iter().any(|candidate| candidate == version) {
        Ok(())
    } else {
        Err(incompatible_room_version(version))
    }
}

fn hash_event(rules: &ruma::room_version_rules::RoomVersionRules, pdu: &Value) -> Result<String> {
    message::reference_hash_for_pdu(pdu, rules).map(|hash| format!("${hash}"))
}

/// Check that `user` may send a `membership` event in the room under `rules`.
async fn auth_preview(
    ctx: &Ctx,
    room_id: &str,
    user: &str,
    membership: &str,
    content: &Value,
) -> Result<()> {
    let version = room_version(ctx, room_id).await?;
    let rules = event_auth::room_version_rules(&version)?;
    let state_before =
        repo::state::get_current_state_ids(&ctx.database, room_id, StateFilter::default())
            .await
            .map_err(db)?
            .into_iter()
            .map(|(key, id)| (key, id.to_string()))
            .collect::<StateMap<String>>();
    let event = EventBase {
        event_id: String::new(),
        room_id: room_id.to_owned(),
        sender: user.to_owned(),
        event_type: "m.room.member".to_owned(),
        state_key: Some(user.to_owned()),
        content: content.clone(),
        origin_server_ts: repo::auth::now_ms(),
    };
    let auth_state = event_auth::filter_auth_state(&rules, &event, &state_before)?;
    let prev = repo::rooms::get_forward_extremities_for_room(&ctx.database, room_id)
        .await
        .map_err(db)?;
    let mut event = event;
    event.event_id = hash_event(&rules, content).unwrap_or_else(|_| "$preview".to_owned());
    let _ = membership;
    event_auth::check_auth_rules_for_event(ctx, &event, &auth_state, &prev, None).await
}

async fn make_membership(
    ctx: &Ctx,
    room_id: &str,
    user: &str,
    membership: &str,
    ver: &[String],
    origin: &str,
) -> Result<Value> {
    let version = room_version(ctx, room_id).await?;
    negotiate(&version, ver)?;
    let user_id: OwnedUserId = user
        .parse()
        .map_err(|error: ruma::IdParseError| invalid_param(format!("user_id: {error}")))?;
    if user_id.server_name() != origin {
        return Err(ApiError::forbidden("user is not on the origin server"));
    }
    let rules = event_auth::room_version_rules(&version)?;

    let previous = current_membership(ctx, room_id, user).await?;
    if membership == "knock" {
        let join_rule = repo::state::get_current_state_event_id(
            &ctx.database,
            room_id,
            "m.room.join_rules",
            "",
        )
        .await
        .map_err(db)?;
        let mut rule = None;
        if let Some(id) = join_rule
            && let Some(body) = repo::events::get_event_json(&ctx.database, id.as_str())
                .await
                .map_err(db)?
        {
            rule = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|value| value["content"]["join_rule"].as_str().map(str::to_owned));
        }
        if !matches!(rule.as_deref(), Some("knock") | Some("knock_restricted")) {
            return Err(ApiError::forbidden("Room does not allow knocking"));
        }
    }

    let mut content = json!({"membership": membership});
    let state_ids =
        repo::state::get_current_state_ids(&ctx.database, room_id, StateFilter::default())
            .await
            .map_err(db)?
            .into_iter()
            .map(|(key, id)| (key, id.to_string()))
            .collect::<StateMap<String>>();

    // Restricted join: the user must satisfy an `allow` room and the event
    // needs a resident authoriser. A knock only needs the knock join rule; it
    // gets the template and is authorised later when it joins.
    if membership == "join" {
        event_auth::check_restricted_join_rules(ctx, &state_ids, &rules, user, previous.as_deref())
            .await?;
        let restricted = event_auth::has_restricted_join_rules(ctx, &state_ids, &rules).await?;
        let needs_authoriser =
            restricted && !matches!(previous.as_deref(), Some("join") | Some("invite"));
        if needs_authoriser {
            let authoriser =
                event_auth::get_user_which_could_invite(ctx, room_id, &state_ids).await?;
            content["join_authorised_via_users_server"] = json!(authoriser);
        }
    }

    auth_preview(ctx, room_id, user, membership, &content).await?;
    membership_template(ctx, room_id, user, membership, content, None).await
}

pub async fn make_join(
    ctx: &Ctx,
    room_id: &str,
    user: &str,
    ver: &[String],
    origin: &str,
) -> Result<Value> {
    federation_acl::enforce(ctx, origin, room_id).await?;
    make_membership(ctx, room_id, user, "join", ver, origin).await
}

pub async fn make_knock(
    ctx: &Ctx,
    room_id: &str,
    user: &str,
    ver: &[String],
    origin: &str,
) -> Result<Value> {
    federation_acl::enforce(ctx, origin, room_id).await?;
    make_membership(ctx, room_id, user, "knock", ver, origin).await
}

pub async fn make_leave(ctx: &Ctx, room_id: &str, user: &str, origin: &str) -> Result<Value> {
    federation_acl::enforce(ctx, origin, room_id).await?;
    room_version(ctx, room_id).await?;
    let user_id: OwnedUserId = user
        .parse()
        .map_err(|error: ruma::IdParseError| invalid_param(format!("user_id: {error}")))?;
    if user_id.server_name() != origin {
        return Err(ApiError::forbidden("user is not on the origin server"));
    }
    match current_membership(ctx, room_id, user).await? {
        Some(membership) if matches!(membership.as_str(), "join" | "invite" | "knock") => {}
        _ => return Err(ApiError::forbidden("User is not in the room")),
    }
    membership_template(
        ctx,
        room_id,
        user,
        "leave",
        json!({"membership": "leave"}),
        None,
    )
    .await
}

async fn pdu_list(ctx: &Ctx, ids: Vec<String>) -> Result<Vec<Value>> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(body) = repo::events::get_event_json(&ctx.database, &id)
            .await
            .map_err(db)?
            && let Ok(value) = serde_json::from_str(&body)
        {
            out.push(value);
        }
    }
    Ok(out)
}

fn check_room(room_id: &str, pdu: &Value) -> Result<()> {
    match pdu["room_id"].as_str() {
        Some(room) if room == room_id => Ok(()),
        Some(_) => Err(invalid_param("PDU room_id differs from the URL")),
        None => Err(invalid_param("PDU has no room_id")),
    }
}

/// State before `event_id` and the transitive auth chain of that state plus
/// the event. Membership events returned in `state` are dropped from distinct
/// ids when the caller accepted `omit_members`.
/// Resolved state *prior to* the join: the state at the join's own
/// `prev_events` (the state group of the event itself already includes the
/// join's membership update).
async fn send_join_bodies(
    ctx: &Ctx,
    room_id: &str,
    event_id: &str,
    prev_events: &[String],
    omit_members: bool,
) -> Result<(Vec<Value>, Vec<Value>, bool, Option<Vec<String>>)> {
    let rules = event_auth::room_version_rules(&room_version(ctx, room_id).await?)?;
    let state_map: StateMap<String> = if prev_events.is_empty() {
        repo::state::get_current_state_ids(&ctx.database, room_id, StateFilter::default())
            .await
            .map_err(db)?
            .into_iter()
            .map(|(key, id)| (key, id.to_string()))
            .collect()
    } else {
        message::state_before_at_tips(ctx, &rules, prev_events)
            .await?
            .0
    };
    let mut state_ids: Vec<String> = state_map.values().map(ToString::to_string).collect();
    state_ids.sort();
    let member_ids: Vec<String> = state_map
        .iter()
        .filter(|((event_type, _), _)| event_type == "m.room.member")
        .map(|(_, id)| id.to_string())
        .collect();
    let mut servers_in_room = BTreeSet::new();
    for (event_type, state_key) in state_map.keys() {
        if event_type != "m.room.member" {
            continue;
        }
        if let Ok(user) = state_key.parse::<OwnedUserId>() {
            servers_in_room.insert(user.server_name().to_string());
        }
    }
    let servers_in_room: Vec<String> = servers_in_room.into_iter().collect();
    let named = repo::state::get_current_state_event_id(&ctx.database, room_id, "m.room.name", "")
        .await
        .map_err(db)?
        .is_some()
        || repo::state::get_current_state_event_id(
            &ctx.database,
            room_id,
            "m.room.canonical_alias",
            "",
        )
        .await
        .map_err(db)?
        .is_some();
    let members_omitted = omit_members && named;

    let mut chain_ids = event_auth::auth_chain(
        ctx,
        &{
            let mut ids = state_ids.clone();
            ids.push(event_id.to_owned());
            ids
        },
        false,
    )
    .await?;
    if members_omitted {
        let keys: BTreeSet<String> = member_ids.into_iter().collect();
        state_ids.retain(|id| !keys.contains(id));
        let state_set: BTreeSet<String> = state_ids.iter().cloned().collect();
        chain_ids.retain(|id| !state_set.contains(id));
    }
    Ok((
        pdu_list(ctx, chain_ids).await?,
        pdu_list(ctx, state_ids).await?,
        members_omitted,
        members_omitted.then_some(servers_in_room),
    ))
}

pub async fn send_join(
    ctx: &Ctx,
    room_id: &str,
    event_id: &str,
    mut pdu: Value,
    omit_members: bool,
    timeline_limit: Option<u32>,
) -> Result<Value> {
    check_room(room_id, &pdu)?;
    validate_membership(
        &pdu,
        room_id,
        event_id,
        &sender_server(&pdu).unwrap_or_default(),
        "join",
        true,
    )?;
    let origin = sender_server(&pdu).unwrap_or_default();
    federation_acl::enforce(ctx, &origin, room_id).await?;
    let version = room_version(ctx, room_id).await?;
    let rules = event_auth::room_version_rules(&version)?;
    let state_dag = shitpost_core::room_version::is_state_dag(&version);
    let prev_events = pdu["prev_events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    let prev_state_events = pdu["prev_state_events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    let stored = process_pdu(ctx, pdu.clone(), None, false, 0).await?;
    check_stored_id(&version, &stored, event_id)?;
    pdu["event_id"] = json!(stored);
    sign_pdu(ctx, &mut pdu, &rules).await?;

    if state_dag {
        return send_join_state_dag(
            ctx,
            room_id,
            &stored,
            &prev_state_events,
            pdu,
            omit_members,
            timeline_limit,
        )
        .await;
    }

    let (auth_chain, state, members_omitted, servers_in_room) =
        send_join_bodies(ctx, room_id, &stored, &prev_events, omit_members).await?;
    let mut response = json!({
        "auth_chain": auth_chain,
        "state": state,
        "event": pdu,
        "members_omitted": members_omitted,
    });
    if let Some(servers) = servers_in_room {
        response["servers_in_room"] = json!(servers);
    }
    Ok(response)
}

/// Persist a client-side MSC4242 `/send_join` response in causal order and
/// stage its partial snapshots durably. The response may arrive in any order;
/// unknown external references become outliers instead of fabricated state.
pub async fn persist_send_join_response(
    ctx: &Ctx,
    origin: &str,
    room_id: &str,
    version: &str,
    join_event: Value,
    response: &Value,
) -> Result<(String, i64)> {
    let rules = event_auth::room_version_rules(version)?;
    check_room(room_id, &join_event)?;
    let events = response["state_dag"]
        .as_array()
        .ok_or_else(|| ApiError::bad_json("send_join response has no state_dag"))?;
    let mut pending = BTreeMap::<String, Value>::new();
    for pdu in events {
        let id = match pdu["event_id"].as_str() {
            Some(id) => id.to_owned(),
            None => format!("${}", message::reference_hash_for_pdu(pdu, &rules)?),
        };
        if event_room_id(pdu, &id).as_deref() != Some(room_id) {
            return Err(ApiError::bad_json(format!(
                "state_dag event {id} belongs to another room"
            )));
        }
        pending.insert(id, pdu.clone());
    }
    let response_ids: BTreeSet<String> = pending.keys().cloned().collect();
    while !pending.is_empty() {
        let ready: Vec<String> = pending
            .iter()
            .filter(|(_, pdu)| {
                pdu["prev_state_events"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .all(|prev| !pending.contains_key(prev))
            })
            .map(|(id, _)| id.clone())
            .collect();
        if ready.is_empty() {
            return Err(ApiError::bad_json("state_dag contains a cycle"));
        }
        for id in ready {
            let pdu = pending.remove(&id).expect("ready id came from pending");
            let stored = process_pdu(ctx, pdu, Some(version), false, 0).await?;
            if stored != id {
                return Err(ApiError::bad_json(format!(
                    "state_dag event id {id} hashes to {stored}"
                )));
            }
            if repo::state::event_outlier(&ctx.database, &id)
                .await
                .map_err(db)?
                != Some(false)
            {
                return Err(ApiError::bad_json(format!(
                    "state_dag is not connected at {id}"
                )));
            }
        }
    }

    let stored = process_pdu(ctx, join_event, Some(version), false, 0).await?;
    let partial = response["members_omitted"].as_bool().unwrap_or(false);
    if partial {
        let mut partial_ids: Vec<String> = response["partial_state_event_ids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        if let Some(unknown) = partial_ids
            .iter()
            .find(|id| **id != stored && !response_ids.contains(*id))
        {
            return Err(ApiError::bad_json(format!(
                "partial_state_event_ids names unknown event {unknown}"
            )));
        }
        partial_ids.push(stored.clone());
        partial_ids.sort();
        partial_ids.dedup();
        let servers: Vec<String> = response["servers_in_room"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        let device_lists_stream_id =
            repo::streams::stream_id_alloc::get_max_allocated(&ctx.database, "device_lists_stream")
                .await
                .map_err(db)?;
        let txn = ctx.database.begin().await.map_err(db)?;
        repo::state::stage_partial_state_room_txn(
            &txn,
            room_id,
            origin,
            &stored,
            device_lists_stream_id,
            &servers,
        )
        .await
        .map_err(db)?;
        repo::state::stage_partial_state_events_txn(&txn, room_id, &partial_ids)
            .await
            .map_err(db)?;
        txn.commit().await.map_err(db)?;
    }
    let event = repo::events::get_event(&ctx.database, &stored)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::internal_error("persisted join event is missing"))?;
    Ok((stored, event.stream_ordering))
}

/// MSC4242 `/send_join` body: the whole state DAG replaces
/// `state`/`auth_chain`/`servers_in_room`. The join must sit on the complete
/// DAG (checked before this runs); `omit_members` adds the partial-join
/// fields and a bounded timeline.
async fn send_join_state_dag(
    ctx: &Ctx,
    room_id: &str,
    stored: &str,
    prev_state_events: &[String],
    event: Value,
    omit_members: bool,
    timeline_limit: Option<u32>,
) -> Result<Value> {
    // The state DAG is what is reachable backwards from the join's state
    // tips: its `prev_state_events` and the live extremities. A superseded
    // branch is not in it, and an outlier never was. The join's
    // `prev_state_events` must all be known and the walk must reach the
    // create event. A gap means the join helper is faulty.
    let mut stack: Vec<String> = prev_state_events.to_vec();
    stack.extend(
        repo::rooms::get_state_forward_extremities_for_room(&ctx.database, room_id)
            .await
            .map_err(db)?,
    );
    let mut seen = BTreeSet::new();
    let mut reached_create = false;
    let mut dag: BTreeMap<(i64, String), Value> = BTreeMap::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        let Some(body) = repo::events::get_event_json(&ctx.database, &id)
            .await
            .map_err(db)?
        else {
            return Err(ApiError::internal_error(format!("state DAG gap at {id}")));
        };
        let value: Value = serde_json::from_str(&body)
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        if value["type"].as_str() == Some("m.room.create") {
            reached_create = true;
        }
        let depth = value["depth"].as_i64().unwrap_or(0);
        dag.insert((depth, id.clone()), value.clone());
        // Soft-failed state is not served, but its ancestors still are: walk
        // through it rather than stopping.
        for prev in value["prev_state_events"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
        {
            stack.push(prev.to_owned());
        }
    }
    if !reached_create {
        return Err(ApiError::internal_error(
            "state DAG does not reach the create event",
        ));
    }

    // One flag query over the reachable set: outliers, rejected and
    // soft-failed events are not served as state. Whitening is deterministic
    // because `dag` is ordered by (depth, event id).
    let ids: Vec<String> = dag.keys().map(|(_, id)| id.clone()).collect();
    let placeholders = vec!["?"; ids.len()].join(",");
    let rows = ctx
        .database
        .query_all_raw(repo::sql_stmt(
            ctx.database.get_database_backend(),
            format!(
                "SELECT event_id, outlier, rejection_reason, soft_failed FROM events \
                 WHERE event_id IN ({placeholders})"
            ),
            ids.iter()
                .map(|id| shitpost_data::sea_orm::Value::from(id.as_str()))
                .collect::<Vec<_>>(),
        ))
        .await
        .map_err(db)?;
    let mut servable: BTreeSet<String> = BTreeSet::new();
    for row in rows {
        let id: String = row.try_get("", "event_id").map_err(db)?;
        let outlier: bool = row.try_get("", "outlier").map_err(db)?;
        let rejected: Option<String> = row.try_get("", "rejection_reason").map_err(db)?;
        let soft_failed: bool = row.try_get("", "soft_failed").map_err(db)?;
        if !outlier && !soft_failed && rejected.is_none() {
            servable.insert(id);
        }
    }

    // The join's auth events live in the state at its tips; the receiver
    // cannot derive the join if the served DAG filters one out.
    let version = room_version(ctx, room_id).await?;
    let rules = event_auth::room_version_rules(&version)?;
    if let (Some(event_type), Some(sender)) = (
        event.get("type").and_then(Value::as_str),
        event.get("sender").and_then(Value::as_str),
    ) {
        let content = event.get("content").cloned().unwrap_or_else(|| json!({}));
        let raw = serde_json::value::to_raw_value(&content)
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        let (state, _) = message::state_before_at_tips(ctx, &rules, prev_state_events).await?;
        let auth = event_auth::compute_auth_events(
            &rules,
            &ruma::events::TimelineEventType::from(event_type.to_owned()),
            &sender
                .parse::<OwnedUserId>()
                .map_err(|error| ApiError::internal_error(format!("sender {sender}: {error}")))?,
            event.get("state_key").and_then(Value::as_str),
            &raw,
            &state,
        )?;
        for id in auth {
            if !servable.contains(&id) {
                return Err(ApiError::internal_error(format!(
                    "state DAG is missing auth event {id}"
                )));
            }
        }
    }

    let state_dag: Vec<Value> = dag
        .into_iter()
        .filter(|((_, id), _)| servable.contains(id))
        .map(|(_, value)| value)
        .collect();

    let mut response = json!({
        "state_dag": state_dag,
        "event": event,
        "members_omitted": omit_members,
    });
    if !omit_members {
        return Ok(response);
    }

    // Partial join (MSC3902 shape): claimed current state minus members,
    // except timeline senders and the create sender.
    let timeline_limit = timeline_limit.unwrap_or(10).clamp(1, 64) as usize;
    // Newest-first window over the timeline (outliers, rejected and
    // soft-failed already dropped), filtered for what the joining user may
    // see: they are not a member at these events, so pre-join visibility
    // applies. Served oldest first.
    let recent = repo::events::admin_room_events(&ctx.database, room_id, 0, timeline_limit as u64)
        .await
        .map_err(db)?;
    let mut timeline: Vec<Value> = Vec::new();
    if !recent.is_empty() {
        let stored: Vec<StoredEvent> = repo::events::get_events_as_list(&ctx.database, &recent)
            .await
            .map_err(db)?
            .into_iter()
            .flatten()
            .collect();
        let joining_user = event["sender"].as_str().unwrap_or_default();
        let visible = if joining_user.is_empty() {
            stored
        } else {
            let always_include = std::collections::HashSet::new();
            crate::visibility::filter_events_for_client(
                ctx,
                joining_user,
                stored,
                true,
                &always_include,
            )
            .await?
        };
        for stored in &visible {
            timeline.push(message::wire_stored(stored, &Default::default())?);
        }
        timeline.reverse();
    }
    let mut keep_senders = BTreeSet::new();
    for event in &timeline {
        if let Some(sender) = event["sender"].as_str() {
            keep_senders.insert(sender.to_owned());
        }
    }
    let current =
        repo::state::get_current_state_ids(&ctx.database, room_id, StateFilter::default())
            .await
            .map_err(db)?;
    let mut partial: Vec<String> = Vec::new();
    for ((event_type, state_key), id) in &current {
        if event_type == "m.room.member" && !keep_senders.contains(state_key) {
            continue;
        }
        partial.push(id.to_string());
    }
    if let Some(create) = current.get(&("m.room.create".to_owned(), String::new()))
        && let Some(body) = repo::events::get_event_json(&ctx.database, create.as_str())
            .await
            .map_err(db)?
        && let Ok(value) = serde_json::from_str::<Value>(&body)
        && let Some(sender) = value["sender"].as_str()
    {
        for ((event_type, state_key), id) in &current {
            if event_type == "m.room.member" && state_key == sender {
                partial.push(id.to_string());
            }
        }
    }
    partial.sort();
    partial.dedup();

    let mut auth_chain = BTreeMap::new();
    for id in std::iter::once(stored.to_owned()).chain(partial.iter().cloned()) {
        let auth = repo::events::get_auth_events_for_event(&ctx.database, &id)
            .await
            .map_err(db)?;
        auth_chain.insert(id, auth);
    }
    response["partial_state_event_ids"] = json!(partial);
    response["partial_auth_chain_ids"] = json!(auth_chain);
    response["timeline"] = json!(timeline);
    Ok(response)
}

/// Legacy v1 `send_join`: the response is the `[state, auth_chain]` array.
pub async fn send_join_v1(ctx: &Ctx, room_id: &str, event_id: &str, pdu: Value) -> Result<Value> {
    let response = send_join(ctx, room_id, event_id, pdu, false, None).await?;
    if let Some(state_dag) = response.get("state_dag") {
        let mut auth_chain = Vec::new();
        if let Some(state) = state_dag.as_array() {
            for event in state {
                if let Some(id) = event["event_id"].as_str()
                    && let Ok(auth) =
                        repo::events::get_auth_events_for_event(&ctx.database, id).await
                {
                    for auth_id in auth {
                        if let Ok(Some(body)) =
                            repo::events::get_event_json(&ctx.database, &auth_id).await
                            && let Ok(value) = serde_json::from_str::<Value>(&body)
                            && !auth_chain.contains(&value)
                        {
                            auth_chain.push(value);
                        }
                    }
                }
            }
        }
        return Ok(json!([state_dag, auth_chain]));
    }
    Ok(json!([response["state"], response["auth_chain"]]))
}

pub async fn send_knock(ctx: &Ctx, room_id: &str, event_id: &str, pdu: Value) -> Result<Value> {
    check_room(room_id, &pdu)?;
    validate_membership(
        &pdu,
        room_id,
        event_id,
        &sender_server(&pdu).unwrap_or_default(),
        "knock",
        true,
    )?;
    let origin = sender_server(&pdu).unwrap_or_default();
    federation_acl::enforce(ctx, &origin, room_id).await?;
    let stored = process_pdu(ctx, pdu, None, false, 0).await?;
    check_stored_id(&room_version(ctx, room_id).await?, &stored, event_id)?;
    Ok(json!({"knock_room_state": knock_room_state(ctx, room_id).await?}))
}

/// Public room metadata for a knock, formatted per the room version. The
/// create event is always present and first.
async fn knock_room_state(ctx: &Ctx, room_id: &str) -> Result<Vec<Value>> {
    const TYPES: &[&str] = &[
        "m.room.create",
        "m.room.name",
        "m.room.avatar",
        "m.room.topic",
        "m.room.join_rules",
        "m.room.canonical_alias",
        "m.room.encryption",
        "m.room.server_acl",
        "m.room.policy",
    ];
    let state = repo::state::get_current_state_ids(&ctx.database, room_id, StateFilter::default())
        .await
        .map_err(db)?;
    let mut out = Vec::new();
    for event_type in TYPES {
        for ((kind, _), id) in &state {
            if kind != event_type {
                continue;
            }
            if let Some(body) = repo::events::get_event_json(&ctx.database, id.as_str())
                .await
                .map_err(db)?
                && let Ok(value) = serde_json::from_str::<Value>(&body)
            {
                out.push(value);
            }
            break;
        }
    }
    Ok(out)
}

pub async fn send_leave(ctx: &Ctx, room_id: &str, event_id: &str, pdu: Value) -> Result<Value> {
    check_room(room_id, &pdu)?;
    validate_membership(
        &pdu,
        room_id,
        event_id,
        &sender_server(&pdu).unwrap_or_default(),
        "leave",
        true,
    )?;
    if pdu["depth"].as_i64().is_none() {
        return Err(missing_param("depth"));
    }
    let origin = sender_server(&pdu).unwrap_or_default();
    federation_acl::enforce(ctx, &origin, room_id).await?;
    let stored = process_pdu(ctx, pdu, None, false, 0).await?;
    check_stored_id(&room_version(ctx, room_id).await?, &stored, event_id)?;
    Ok(json!({}))
}

/// Legacy v1 `send_leave`: the response is the `[{}]` array.
pub async fn send_leave_v1(ctx: &Ctx, room_id: &str, event_id: &str, pdu: Value) -> Result<Value> {
    send_leave(ctx, room_id, event_id, pdu).await?;
    Ok(json!([{}]))
}

/// `PUT /invite/{roomId}/{eventId}` (v1 body is the event, v2 is the
/// `{room_version, event, invite_room_state}` wrapper).
pub async fn invite(
    ctx: &Ctx,
    room_id: &str,
    event_id: &str,
    body: Value,
    origin: &str,
    v2: bool,
) -> Result<Value> {
    if event_id.is_empty() {
        return Err(missing_param("event_id"));
    }
    let wrapper = v2 || body.get("event").is_some();
    let mut pdu = if wrapper {
        body["event"].clone()
    } else {
        body.clone()
    };
    if !pdu.is_object() {
        return Err(ApiError::bad_json("event"));
    }
    check_room(room_id, &pdu)?;
    validate_membership(&pdu, room_id, event_id, origin, "invite", false)?;
    let invitee: OwnedUserId = pdu["state_key"]
        .as_str()
        .unwrap_or("")
        .parse()
        .map_err(|error: ruma::IdParseError| invalid_param(format!("state_key: {error}")))?;
    if invitee.server_name().as_str() != ctx.config.server_name.as_str() {
        return Err(ApiError::forbidden("Invitee is not local"));
    }
    federation_acl::enforce(ctx, origin, room_id).await?;

    let local_version = repo::rooms::get_room_version(&ctx.database, room_id)
        .await
        .map_err(db)?;
    let version = if let Some(local) = &local_version {
        if v2 {
            let supplied = body["room_version"]
                .as_str()
                .ok_or_else(|| missing_param("room_version"))?;
            if supplied != local {
                return Err(invalid_param("room_version does not match the room"));
            }
        }
        local.clone()
    } else if v2 {
        body["room_version"]
            .as_str()
            .ok_or_else(|| missing_param("room_version"))?
            .to_owned()
    } else {
        body["unsigned"]["invite_room_state"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|event| event["type"].as_str() == Some("m.room.create"))
            .and_then(|event| event["content"]["room_version"].as_str())
            .map(str::to_owned)
            .unwrap_or_else(|| "2".to_owned())
    };
    let rules = event_auth::room_version_rules(&version)?;

    let invite_room_state = if v2 {
        Some(
            body["invite_room_state"]
                .as_array()
                .ok_or_else(|| missing_param("invite_room_state"))?
                .clone(),
        )
    } else {
        pdu["unsigned"]["invite_room_state"].as_array().cloned()
    };
    if let Some(state) = &invite_room_state {
        validate_invite_room_state(ctx, room_id, &version, state).await?;
    }

    let unknown = local_version.is_none();
    let stored = process_pdu(
        ctx,
        pdu.clone(),
        unknown.then_some(version.as_str()),
        unknown,
        0,
    )
    .await?;
    check_stored_id(&room_version(ctx, room_id).await?, &stored, event_id)?;
    pdu["event_id"] = json!(stored);
    sign_pdu(ctx, &mut pdu, &rules).await?;
    Ok(json!({"event": pdu}))
}

pub async fn invite_v1(
    ctx: &Ctx,
    room_id: &str,
    event_id: &str,
    body: Value,
    origin: &str,
) -> Result<Value> {
    invite(ctx, room_id, event_id, body, origin, false).await
}

pub async fn invite_v2(
    ctx: &Ctx,
    room_id: &str,
    event_id: &str,
    body: Value,
    origin: &str,
) -> Result<Value> {
    invite(ctx, room_id, event_id, body, origin, true).await
}

/// `invite_room_state` validation (spec: create required, same room,
/// room-version formatting, signatures checked when present).
async fn validate_invite_room_state(
    ctx: &Ctx,
    room_id: &str,
    version: &str,
    state: &[Value],
) -> Result<()> {
    let rules = event_auth::room_version_rules(version)?;
    let mut create_seen = false;
    for event in state {
        if !event.is_object() {
            return Err(invalid_param("invite_room_state entry"));
        }
        for field in ["type", "sender", "content"] {
            if event.get(field).is_none() {
                return Err(invalid_param(format!(
                    "invite_room_state entry missing {field}"
                )));
            }
        }
        let room_ok = event["room_id"].as_str().is_none_or(|room| room == room_id);
        if !room_ok {
            return Err(invalid_param("invite_room_state entry from another room"));
        }
        if event["type"].as_str() == Some("m.room.create")
            && event["state_key"].as_str() == Some("")
        {
            create_seen = true;
            let declared = event["content"]["room_version"].as_str().unwrap_or("1");
            if declared != version {
                return Err(invalid_param("invite_room_state room_version mismatch"));
            }
        }
        if let (Some(server), Some(signatures)) =
            (sender_server(event), event["signatures"].as_object())
            && !signatures.is_empty()
        {
            verifier(ctx)?
                .verify_event(event, &server, &rules)
                .await
                .map_err(|_| invalid_param("invite_room_state signature"))?;
        }
    }
    if !create_seen {
        return Err(invalid_param("invite_room_state without m.room.create"));
    }
    Ok(())
}

pub async fn version(_ctx: &Ctx) -> Value {
    json!({
        "server": {
            "name": "shitpost",
            "version": env!("CARGO_PKG_VERSION"),
        }
    })
}

/// `GET /_matrix/federation/v1/openid/userinfo`: exchange an OpenID access
/// token for the user id.
pub async fn openid_userinfo(ctx: &Ctx, access_token: Option<&str>) -> Result<Value> {
    let token = access_token.ok_or_else(|| missing_param("access_token"))?;
    let found = repo::auth::get_user_by_access_token(&ctx.database, token)
        .await
        .map_err(db)?
        .ok_or_else(|| {
            event_auth::custom_code_error(
                axum::http::StatusCode::UNAUTHORIZED,
                "M_UNKNOWN_TOKEN",
                "Unrecognised access token",
            )
        })?;
    if found
        .valid_until_ms
        .is_some_and(|until| until < repo::auth::now_ms())
    {
        return Err(event_auth::custom_code_error(
            axum::http::StatusCode::UNAUTHORIZED,
            "M_UNKNOWN_TOKEN",
            "Access token expired",
        ));
    }
    Ok(json!({"sub": found.user_id}))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use shitpost_cluster::directory::MemoryDirectory;
    use shitpost_cluster::signer::{FederationSigner, KeyMaterial, OldKey, Signature};
    use shitpost_cluster::{Cluster, Directory};
    use shitpost_data::sea_orm::{ConnectOptions, Database, DatabaseConnection};

    use std::sync::atomic::{AtomicI64, Ordering};

    use super::*;

    static STREAM: AtomicI64 = AtomicI64::new(1);
    static GROUPS: AtomicI64 = AtomicI64::new(1);

    fn wire_errcode(error: &ApiError) -> String {
        match &error.0.body {
            ruma::api::error::ErrorBody::Json(value) => {
                value["errcode"].as_str().unwrap_or("").to_owned()
            }
            ruma::api::error::ErrorBody::Standard(body) => body.kind.errcode().as_str().to_owned(),
            ruma::api::error::ErrorBody::NotJson { .. } => String::new(),
        }
    }

    fn split_sql(sql: &str) -> Vec<String> {
        let mut stripped = String::new();
        for line in sql.lines() {
            match line.find("--") {
                Some(idx) => stripped.push_str(&line[..idx]),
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
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../shitpost-data/src/migrations/0300_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../shitpost-data/src/migrations/0500_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2500_delayed_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
            include_str!("../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_state_dag.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/0701_federation_staging.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../shitpost-data/src/migrations/0800_ephemeral.sql"),
            include_str!("../../shitpost-data/src/migrations/0900_account_data.sql"),
            include_str!("../../shitpost-data/src/migrations/1000_to_device.sql"),
            include_str!("../../shitpost-data/src/migrations/1010_device_federation.sql"),
            include_str!("../../shitpost-data/src/migrations/1100_keys.sql"),
            include_str!("../../shitpost-data/src/migrations/1400_directory.sql"),
            include_str!("../../shitpost-data/src/migrations/2100_federation.sql"),
            include_str!("../../shitpost-data/src/migrations/2200_federation_outbox.sql"),
            include_str!("../../shitpost-data/src/migrations/3000_state_dags.sql"),
        ] {
            for statement in split_sql(file) {
                db.execute_unprepared(&statement).await.expect("migration");
            }
        }
        db
    }

    fn config() -> shitpost_core::Config {
        shitpost_core::Config {
            public_base_url: None,
            ldap: shitpost_core::config::LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            idp: shitpost_core::config::IdpConfig::default(),
            threepid: shitpost_core::config::ThreepidConfig::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: shitpost_core::config::MediaConfig::default(),
            registration: shitpost_core::config::RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: false,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: std::time::Duration::from_secs(24 * 60 * 60),
            },
            turn: Box::new(shitpost_core::config::TurnConfig::default()),
            ephemeral: shitpost_core::config::EphemeralConfig {
                typing_timeout: std::time::Duration::from_secs(2 * 60),
                presence_timeout: std::time::Duration::from_secs(60),
            },
            ..Default::default()
        }
    }

    struct TestSigner(ed25519_dalek::SigningKey);

    impl TestSigner {
        fn new() -> Self {
            Self(ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]))
        }
        fn public(&self) -> Vec<u8> {
            self.0.verifying_key().to_bytes().to_vec()
        }
    }

    #[async_trait::async_trait]
    impl FederationSigner for TestSigner {
        fn key_id(&self) -> String {
            "ed25519:test".to_owned()
        }
        async fn sign(&self, bytes: &[u8]) -> anyhow::Result<Signature> {
            use ed25519_dalek::Signer as _;
            let signature = self.0.sign(bytes);
            Ok(Signature {
                key_id: self.key_id(),
                signature: base64::engine::general_purpose::STANDARD_NO_PAD
                    .encode(signature.to_bytes()),
            })
        }
        async fn public_key(&self) -> anyhow::Result<Vec<u8>> {
            Ok(self.public())
        }
        fn verify_keys(&self) -> Vec<KeyMaterial> {
            vec![KeyMaterial {
                key_id: self.key_id(),
                public_key: self.public(),
            }]
        }
        async fn rotate(&self) -> anyhow::Result<KeyMaterial> {
            Ok(self.verify_keys().remove(0))
        }
        async fn activate_rotation(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn old_keys(&self) -> Vec<OldKey> {
            Vec::new()
        }
    }

    async fn test_ctx(db: DatabaseConnection) -> (Ctx, Arc<TestSigner>) {
        let signer = Arc::new(TestSigner::new());
        let directory = Arc::new(MemoryDirectory::default());
        let doc = json!({
            "server_name": "origin.org",
            "valid_until_ts": repo::auth::now_ms() + 3_600_000,
            "verify_keys": { "ed25519:test": { "key": base64::engine::general_purpose::STANDARD_NO_PAD.encode(signer.public()) } },
        });
        directory
            .put_remote_key(
                "origin.org",
                doc.clone(),
                std::time::Duration::from_secs(3600),
            )
            .await
            .unwrap();
        let mut doc = doc;
        doc["server_name"] = json!("example.org");
        directory
            .put_remote_key("example.org", doc, std::time::Duration::from_secs(3600))
            .await
            .unwrap();
        let mut ctx = Ctx::new(config(), db).await.unwrap();
        ctx.cluster = Some(Cluster::from_directory(
            shitpost_core::config::ClusterConfig::default(),
            directory,
        ));
        ctx.signer = Some(signer.clone());
        (ctx, signer)
    }

    async fn seed_room(ctx: &Ctx, room_id: &str, version: &str) {
        repo::rooms::store_room(
            &ctx.database,
            room_id,
            "@creator:example.org",
            true,
            version,
        )
        .await
        .unwrap();
    }

    async fn seed_state(
        ctx: &Ctx,
        room_id: &str,
        event_id: &str,
        sender: &str,
        event_type: &str,
        state_key: &str,
        content: Value,
    ) {
        let ordering = STREAM.fetch_add(1, Ordering::Relaxed);
        let json = json!({
            "event_id": event_id,
            "room_id": room_id,
            "sender": sender,
            "type": event_type,
            "state_key": state_key,
            "origin_server_ts": 1_000,
            "depth": 1,
            "prev_events": [],
            "auth_events": [],
            "content": content,
        });
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, origin_server_ts, sender, stream_ordering, state_key) VALUES ({ordering}, '{event_id}', '{event_type}', '{room_id}', 0, 1, 1000, '{sender}', {ordering}, '{state_key}')"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO event_json (event_id, room_id, internal_metadata, json) VALUES ('{event_id}', '{room_id}', '{{}}', '{}')",
                json.to_string().replace('\'', "''")
            ))
            .await
            .unwrap();
        let membership = json["content"]["membership"].as_str();
        let membership = match membership {
            Some(m) => format!("'{m}'"),
            None => "NULL".to_owned(),
        };
        ctx.database
            .execute_unprepared(&format!(
                "INSERT OR REPLACE INTO current_state_events (event_id, room_id, type, state_key, membership, event_stream_ordering) VALUES ('{event_id}', '{room_id}', '{event_type}', '{state_key}', {membership}, {ordering})"
            ))
            .await
            .unwrap();
    }

    /// State snapshot on `anchor`'s own group, containing `(type, state_key,
    /// event_id)` rows.
    async fn seed_snapshot(ctx: &Ctx, anchor: &str, room_id: &str, rows: &[(&str, &str, &str)]) {
        let group = GROUPS.fetch_add(1, Ordering::Relaxed);
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO state_groups (id, room_id, event_id) VALUES ({group}, '{room_id}', '{anchor}')"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO event_to_state_groups (event_id, state_group) VALUES ('{anchor}', {group})"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT OR REPLACE INTO event_forward_extremities (event_id, room_id) VALUES ('{anchor}', '{room_id}')"
            ))
            .await
            .unwrap();
        for (event_type, state_key, event_id) in rows {
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO state_groups_state (state_group, room_id, type, state_key, event_id) VALUES ({group}, '{room_id}', '{event_type}', '{state_key}', '{event_id}')"
                ))
                .await
                .unwrap();
        }
    }

    /// A DAG event (state, or a message with `None` state key) with explicit
    /// `prev_state_events`, depth and flags.
    #[allow(clippy::too_many_arguments)]
    async fn seed_dag_event(
        ctx: &Ctx,
        room_id: &str,
        event_id: &str,
        event_type: &str,
        state_key: Option<&str>,
        content: Value,
        depth: i64,
        parents: &[&str],
        outlier: bool,
        soft_failed: bool,
    ) {
        let ordering = STREAM.fetch_add(1, Ordering::Relaxed);
        let mut json = json!({
            "event_id": event_id,
            "room_id": room_id,
            "sender": "@creator:example.org",
            "type": event_type,
            "origin_server_ts": 1_000,
            "depth": depth,
            "prev_events": [],
            "prev_state_events": parents,
            "content": content,
        });
        if let Some(state_key) = state_key {
            json["state_key"] = json!(state_key);
        }
        let state_key_sql = match state_key {
            Some(key) => format!("'{key}'"),
            None => "NULL".to_owned(),
        };
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, \
                 soft_failed, depth, origin_server_ts, sender, stream_ordering, state_key) \
                 VALUES ({ordering}, '{event_id}', '{event_type}', '{room_id}', {}, {}, {depth}, \
                 1000, '@creator:example.org', {ordering}, {state_key_sql})",
                outlier as i32, soft_failed as i32,
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO event_json (event_id, room_id, internal_metadata, json) VALUES \
                 ('{event_id}', '{room_id}', '{{}}', '{}')",
                json.to_string().replace('\'', "''")
            ))
            .await
            .unwrap();
        for parent in parents {
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO event_prev_state (event_id, room_id, state_event_id) VALUES \
                     ('{event_id}', '{room_id}', '{parent}')"
                ))
                .await
                .unwrap();
        }
    }

    async fn seed_member(ctx: &Ctx, room_id: &str, user: &str, event_id: &str) {
        seed_state(
            ctx,
            room_id,
            event_id,
            user,
            "m.room.member",
            user,
            json!({"membership": "join"}),
        )
        .await;
        let txn = ctx.database.begin().await.unwrap();
        repo::rooms::upsert_local_current_membership(
            &txn,
            room_id,
            user,
            event_id,
            "join",
            Some(1),
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
    }

    /// A full public room owned by the local server with one resident member
    /// and `m.room.server_acl` optional.
    async fn seed_public_room(ctx: &Ctx, room_id: &str, anchor: &str) {
        seed_room(ctx, room_id, "10").await;
        seed_state(
            ctx,
            room_id,
            "$create",
            "@creator:example.org",
            "m.room.create",
            "",
            json!({"room_version": "10", "creator": "@creator:example.org"}),
        )
        .await;
        seed_state(
            ctx,
            room_id,
            "$join",
            "@creator:example.org",
            "m.room.join_rules",
            "",
            json!({"join_rule": "public"}),
        )
        .await;
        seed_state(
            ctx,
            room_id,
            "$pl",
            "@creator:example.org",
            "m.room.power_levels",
            "",
            json!({"users_default": 0, "invite": 0}),
        )
        .await;
        seed_member(ctx, room_id, "@resident:origin.org", "$resident").await;
        seed_state(
            ctx,
            room_id,
            anchor,
            "@resident:origin.org",
            "m.room.topic",
            "",
            json!({"topic": "hi"}),
        )
        .await;
        seed_snapshot(
            ctx,
            anchor,
            room_id,
            &[
                ("m.room.create", "", "$create"),
                ("m.room.join_rules", "", "$join"),
                ("m.room.power_levels", "", "$pl"),
                ("m.room.member", "@resident:origin.org", "$resident"),
            ],
        )
        .await;
    }

    async fn signed_join(ctx: &Ctx, room_id: &str, user: &str) -> (String, Value) {
        let template = make_join(ctx, room_id, user, &["10".to_owned()], "example.org")
            .await
            .unwrap();
        let mut pdu = template["event"].clone();
        let rules = event_auth::room_version_rules("10").unwrap();
        let canonical: ruma::canonical_json::CanonicalJsonObject =
            serde_json::from_value(pdu.clone()).unwrap();
        let hash = ruma::signatures::content_hash(&canonical).unwrap();
        pdu["hashes"] = json!({"sha256": base64::engine::general_purpose::STANDARD_NO_PAD.encode(hash.as_bytes())});
        let event_id = format!(
            "${}",
            message::reference_hash_for_pdu(&pdu, &rules).unwrap()
        );
        sign_pdu(ctx, &mut pdu, &rules).await.unwrap();
        (event_id, pdu)
    }

    #[tokio::test]
    async fn state_shapes_and_event_auth_shapes() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_public_room(&ctx, "!r:example.org", "$anchor").await;
        let ids = state_ids(&ctx, "!r:example.org", Some("$anchor"), "origin.org")
            .await
            .unwrap();
        assert!(ids["pdu_ids"].as_array().unwrap().len() >= 4);
        assert!(ids["auth_chain_ids"].as_array().is_some());
        let full = state(&ctx, "!r:example.org", Some("$anchor"), "origin.org")
            .await
            .unwrap();
        assert!(full["pdus"].as_array().is_some());
        assert!(full["auth_chain"].as_array().is_some());
        let event = event(&ctx, "$anchor", "origin.org").await.unwrap();
        assert_eq!(event["origin"], "example.org");
        assert!(event["origin_server_ts"].as_i64().is_some());
        assert_eq!(event["pdus"].as_array().unwrap().len(), 1);
        let auth = event_auth(&ctx, "!r:example.org", "$anchor", "origin.org")
            .await
            .unwrap();
        assert!(auth["auth_chain"].as_array().is_some());
    }

    #[tokio::test]
    async fn v12_create_room_is_derived_for_state_gates() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_room(&ctx, "!abc:example.org", "12").await;
        seed_state(
            &ctx,
            "!abc:example.org",
            "$abc:example.org",
            "@creator:example.org",
            "m.room.create",
            "",
            json!({"room_version": "12"}),
        )
        .await;
        ctx.database
            .execute_unprepared(
                "UPDATE event_json SET json = \
                 '{\"event_id\":\"$abc:example.org\",\"sender\":\"@creator:example.org\",\
                 \"type\":\"m.room.create\",\"state_key\":\"\",\
                 \"origin_server_ts\":1000,\"content\":{\"room_version\":\"12\"}}' \
                 WHERE event_id = '$abc:example.org'",
            )
            .await
            .unwrap();

        require_event_in_room(&ctx, "!abc:example.org", "$abc:example.org")
            .await
            .expect("derived room matches");
        assert!(
            require_event_in_room(&ctx, "!other:example.org", "$abc:example.org")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn state_ids_requires_event_in_the_room() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_public_room(&ctx, "!r:example.org", "$anchor").await;
        seed_room(&ctx, "!other:example.org", "10").await;
        assert!(
            state_ids(&ctx, "!r:example.org", None, "origin.org")
                .await
                .is_err()
        );
        assert!(
            state_ids(&ctx, "!r:example.org", Some("$nope"), "origin.org")
                .await
                .is_err()
        );
        assert!(event(&ctx, "$nope", "origin.org").await.is_err());
        assert!(
            state_ids(&ctx, "!other:example.org", Some("$anchor"), "origin.org")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn server_acl_denies_reads() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_public_room(&ctx, "!r:example.org", "$anchor").await;
        seed_state(
            &ctx,
            "!r:example.org",
            "$acl",
            "@creator:example.org",
            "m.room.server_acl",
            "",
            json!({"allow": ["*.example.org"], "deny": ["origin.org"]}),
        )
        .await;
        let error = state_ids(&ctx, "!r:example.org", Some("$anchor"), "origin.org")
            .await
            .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
        assert!(
            state_ids(&ctx, "!r:example.org", Some("$anchor"), "other.example.org")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn send_transaction_shape_and_replay() {
        let (ctx, _) = test_ctx(test_db().await).await;
        let (status, body) = send(&ctx, "origin.org", "t1", &json!({"pdus": []}))
            .await
            .unwrap();
        assert_eq!(status, 400);
        assert_eq!(body["errcode"], "M_MISSING_PARAM");
        let (status, body) = send(&ctx, "origin.org", "t1", &json!({"pdus": []}))
            .await
            .unwrap();
        assert_eq!(status, 400);
        assert_eq!(body["errcode"], "M_MISSING_PARAM");
        let too_many =
            json!({"origin": "origin.org", "origin_server_ts": 1, "pdus": vec![json!({}); 51]});
        let (status, body) = send(&ctx, "origin.org", "t2", &too_many).await.unwrap();
        assert_eq!(status, 400);
        assert_eq!(body["errcode"], "M_TOO_LARGE");
        let too_many_edus = json!({"origin": "origin.org", "origin_server_ts": 1, "pdus": [], "edus": vec![json!({}); 101]});
        let (status, body) = send(&ctx, "origin.org", "t3", &too_many_edus)
            .await
            .unwrap();
        assert_eq!(status, 400);
        assert_eq!(body["errcode"], "M_TOO_LARGE");
    }

    async fn outbox_rows(ctx: &Ctx) -> Vec<(String, String, Value)> {
        let rows = ctx
            .database
            .query_all_raw(repo::sql_stmt(
                ctx.database.get_database_backend(),
                "SELECT destination, edu_type, payload_json FROM federation_outbox ORDER BY destination",
                vec![],
            ))
            .await
            .unwrap();
        rows.into_iter()
            .map(|row| {
                (
                    row.try_get::<String>("", "destination").unwrap(),
                    row.try_get::<String>("", "edu_type").unwrap(),
                    serde_json::from_str(&row.try_get::<String>("", "payload_json").unwrap())
                        .unwrap(),
                )
            })
            .collect()
    }

    async fn receipt_rows(ctx: &Ctx) -> Vec<(String, String, String, String)> {
        let rows = ctx
            .database
            .query_all_raw(repo::sql_stmt(
                ctx.database.get_database_backend(),
                "SELECT receipt_type, user_id, event_id, data FROM receipts_linearized",
                vec![],
            ))
            .await
            .unwrap();
        rows.into_iter()
            .map(|row| {
                (
                    row.try_get::<String>("", "receipt_type").unwrap(),
                    row.try_get::<String>("", "user_id").unwrap(),
                    row.try_get::<String>("", "event_id").unwrap(),
                    row.try_get::<String>("", "data").unwrap(),
                )
            })
            .collect()
    }

    /// Receipts federate as `m.receipt` EDUs to remote residents, never back
    /// to the receipt's origin server, and never for unfederated types.
    #[tokio::test]
    async fn receipt_edu_goes_to_remote_residents_except_origin() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_room(&ctx, "!r:example.org", "10").await;
        for (id, user) in [
            ("$alice", "@alice:example.org"),
            ("$bob", "@bob:origin.org"),
            ("$carol", "@carol:other.example"),
        ] {
            seed_state(
                &ctx,
                "!r:example.org",
                id,
                user,
                "m.room.member",
                user,
                json!({"membership": "join"}),
            )
            .await;
        }

        send_receipt_edu(
            &ctx,
            "!r:example.org",
            "m.read",
            "@alice:example.org",
            "$event",
            Some("$thread"),
            1234,
            7,
        )
        .await;
        let rows = outbox_rows(&ctx).await;
        let destinations: Vec<&str> = rows.iter().map(|row| row.0.as_str()).collect();
        assert_eq!(destinations, ["origin.org", "other.example"]);
        for (_, edu_type, payload) in &rows {
            assert_eq!(edu_type, "m.receipt");
            assert_eq!(
                payload["!r:example.org"]["m.read"]["@alice:example.org"],
                json!({"data": {"ts": 1234, "thread_id": "$thread"}, "event_ids": ["$event"]})
            );
        }

        // `m.read.private` is not federated at all.
        send_receipt_edu(
            &ctx,
            "!r:example.org",
            "m.read.private",
            "@bob:origin.org",
            "$event2",
            None,
            99,
            8,
        )
        .await;
        assert_eq!(outbox_rows(&ctx).await.len(), 2);

        // A federated receipt whose own server is remote does not go back to
        // it.
        send_receipt_edu(
            &ctx,
            "!r:example.org",
            "m.read",
            "@bob:origin.org",
            "$event2",
            None,
            99,
            8,
        )
        .await;
        let destinations: Vec<String> = outbox_rows(&ctx)
            .await
            .into_iter()
            .map(|row| row.0)
            .collect();
        // The first call's rows stay; this receipt adds only `other.example`.
        assert_eq!(
            destinations,
            ["origin.org", "other.example", "other.example"]
        );

        // `m.fully_read` is account data, not a federated receipt.
        send_receipt_edu(
            &ctx,
            "!r:example.org",
            "m.fully_read",
            "@alice:example.org",
            "$event3",
            None,
            1,
            9,
        )
        .await;
        assert_eq!(outbox_rows(&ctx).await.len(), 3);
    }

    fn receipt_edu(room: &str, receipt_type: &str, user: &str, data: Value) -> Value {
        json!({
            "edu_type": "m.receipt",
            "content": {
                room: { receipt_type: { user: { "data": data, "event_ids": ["$event"] } } }
            },
        })
    }

    fn legacy_receipt_edu(room: &str, receipt_type: &str, user: &str, data: Value) -> Value {
        json!({
            "edu_type": "m.receipt",
            "content": { room: { receipt_type: { "$event": { user: data } } } },
        })
    }

    #[tokio::test]
    async fn legacy_inbound_receipt_shape_still_works() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_room(&ctx, "!r:example.org", "10").await;
        seed_member(&ctx, "!r:example.org", "@bob:origin.org", "$bob").await;
        let edu = legacy_receipt_edu(
            "!r:example.org",
            "m.read",
            "@bob:origin.org",
            json!({"ts": 12}),
        );
        handle_edu(&ctx, "origin.org", &edu).await.unwrap();
        let rows = receipt_rows(&ctx).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].2, "$event");
    }

    #[tokio::test]
    async fn multi_event_receipt_linearizes_to_the_newest_event() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_room(&ctx, "!r:example.org", "10").await;
        seed_member(&ctx, "!r:example.org", "@bob:origin.org", "$bob").await;
        seed_state(
            &ctx,
            "!r:example.org",
            "$old",
            "@bob:origin.org",
            "m.room.message",
            "",
            json!({"body": "old"}),
        )
        .await;
        seed_state(
            &ctx,
            "!r:example.org",
            "$new",
            "@bob:origin.org",
            "m.room.message",
            "",
            json!({"body": "new"}),
        )
        .await;
        let edu = json!({
            "edu_type": "m.receipt",
            "content": {
                "!r:example.org": {
                    "m.read": {
                        "@bob:origin.org": {
                            "data": {"ts": 12},
                            "event_ids": ["$old", "$new"],
                        }
                    }
                }
            },
        });
        handle_edu(&ctx, "origin.org", &edu).await.unwrap();
        let rows = receipt_rows(&ctx).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].2, "$new");
    }

    /// Inbound receipt EDUs: unknown types (including `m.read.private`),
    /// non-object content/data and a missing or non-integer `ts` are ignored;
    /// `ts` is retained and a replay writes nothing new.
    #[tokio::test]
    async fn inbound_receipt_edu_validates_and_is_idempotent() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_room(&ctx, "!r:example.org", "10").await;
        seed_member(&ctx, "!r:example.org", "@bob:origin.org", "$bob").await;

        // Unknown receipt type.
        handle_edu(
            &ctx,
            "origin.org",
            &json!({
                "edu_type": "m.receipt",
                "content": { "!r:example.org": { "m.fully_read": { "$event": { "@bob:origin.org": {"ts": 1} } } } },
            }),
        )
        .await
        .unwrap();
        // A private receipt sent by a peer is not accepted either: the origin
        // server's copy is authoritative.
        handle_edu(
            &ctx,
            "origin.org",
            &receipt_edu(
                "!r:example.org",
                "m.read.private",
                "@bob:origin.org",
                json!({"ts": 2}),
            ),
        )
        .await
        .unwrap();
        // Non-object content and non-object receipt data.
        handle_edu(
            &ctx,
            "origin.org",
            &json!({"edu_type": "m.receipt", "content": []}),
        )
        .await
        .unwrap();
        handle_edu(
            &ctx,
            "origin.org",
            &receipt_edu("!r:example.org", "m.read", "@bob:origin.org", json!("ts")),
        )
        .await
        .unwrap();
        // Missing and non-integer `ts`.
        handle_edu(
            &ctx,
            "origin.org",
            &receipt_edu("!r:example.org", "m.read", "@bob:origin.org", json!({})),
        )
        .await
        .unwrap();
        handle_edu(
            &ctx,
            "origin.org",
            &receipt_edu(
                "!r:example.org",
                "m.read",
                "@bob:origin.org",
                json!({"ts": "1"}),
            ),
        )
        .await
        .unwrap();
        assert!(receipt_rows(&ctx).await.is_empty());

        let edu = receipt_edu(
            "!r:example.org",
            "m.read",
            "@bob:origin.org",
            json!({"ts": 1234, "thread_id": "main", "extra": true}),
        );
        handle_edu(&ctx, "origin.org", &edu).await.unwrap();
        handle_edu(&ctx, "origin.org", &edu).await.unwrap();
        let rows = receipt_rows(&ctx).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "m.read");
        assert_eq!(rows[0].1, "@bob:origin.org");
        assert_eq!(
            serde_json::from_str::<Value>(&rows[0].3).unwrap(),
            json!({"ts": 1234, "thread_id": "main"})
        );
    }

    /// A duplicate `/send` whose transaction is still being processed waits
    /// for that request instead of processing the EDUs a second time.
    #[tokio::test]
    async fn send_waits_for_a_slow_winner_without_duplicate_edu() {
        let (ctx, _) = test_ctx(test_db().await).await;
        // Claim first so the spawned task is certainly the winner even if the
        // scheduler runs `send` before it.
        assert!(matches!(
            repo::federation::claim(&ctx.database, "origin.org", "slow")
                .await
                .unwrap(),
            repo::federation::Claim::New
        ));
        let db = ctx.database.clone();
        let winner = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(5_500)).await;
            repo::federation::complete_transaction(
                &db,
                "origin.org",
                "slow",
                200,
                r#"{"pdus":{"$winner":{}}}"#,
            )
            .await
            .unwrap();
        });
        let body = json!({
            "origin": "origin.org",
            "origin_server_ts": 1,
            "pdus": [],
            "edus": [receipt_edu("!r:example.org", "m.read", "@bob:origin.org", json!({"ts": 5}))],
        });
        let started = std::time::Instant::now();
        let (status, response) = send(&ctx, "origin.org", "slow", &body).await.unwrap();
        let elapsed = started.elapsed();
        winner.await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(response["pdus"], json!({"$winner": {}}));
        // Past the old 5s give-up point, so the fall-through would have shown.
        assert!(elapsed >= std::time::Duration::from_secs(5));
        // The loser never processed the transaction's receipt EDU.
        assert!(receipt_rows(&ctx).await.is_empty());
    }

    #[tokio::test]
    async fn inbound_direct_to_device_is_deduped_by_origin_and_message_id() {
        let (ctx, _) = test_ctx(test_db().await).await;
        let alice: OwnedUserId = "@alice:example.org".parse().unwrap();
        repo::devices::store_device(&ctx.database, &alice, &OwnedDeviceId::from("PHONE"), None)
            .await
            .unwrap();
        let edu = json!({
            "edu_type": "m.direct_to_device",
            "content": {
                "sender": "@bob:origin.org",
                "type": "m.room.encrypted",
                "message_id": "message-1",
                "messages": {
                    "@alice:example.org": {"PHONE": {"ciphertext": "x"}}
                }
            }
        });

        handle_edu(&ctx, "origin.org", &edu).await.unwrap();
        handle_edu(&ctx, "origin.org", &edu).await.unwrap();

        for table in ["device_federation_inbox", "device_inbox"] {
            let row = ctx
                .database
                .query_one_raw(repo::sql_stmt(
                    ctx.database.get_database_backend(),
                    format!("SELECT COUNT(*) FROM {table}"),
                    vec![],
                ))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.try_get_by_index::<i64>(0).unwrap(), 1, "{table}");
        }
        assert_eq!(
            repo::devices::get_device_federation_position(&ctx.database)
                .await
                .unwrap(),
            1
        );
        let row = ctx
            .database
            .query_one_raw(repo::sql_stmt(
                ctx.database.get_database_backend(),
                "SELECT message_json FROM device_inbox",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap();
        let message: Value =
            serde_json::from_str(&row.try_get_by_index::<String>(0).unwrap()).unwrap();
        assert_eq!(message["sender"], "@bob:origin.org");
        assert_eq!(message["content"]["ciphertext"], "x");
    }

    #[tokio::test]
    async fn inbound_device_list_update_is_journaled_once() {
        let (ctx, _) = test_ctx(test_db().await).await;
        let edu = json!({
            "edu_type": "m.device_list_update",
            "content": {
                "user_id": "@bob:origin.org",
                "device_id": "PHONE",
                "stream_id": 7,
                "keys": {"device_id": "PHONE"},
                "deleted": false,
            }
        });
        handle_edu(&ctx, "origin.org", &edu).await.unwrap();
        handle_edu(&ctx, "origin.org", &edu).await.unwrap();

        let row = ctx
            .database
            .query_one_raw(repo::sql_stmt(
                ctx.database.get_database_backend(),
                "SELECT stream_id, COUNT(*) FROM device_federation_stream \
                 WHERE origin = 'origin.org' AND user_id = '@bob:origin.org'",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get_by_index::<i64>(0).unwrap(), 7);
        assert_eq!(row.try_get_by_index::<i64>(1).unwrap(), 1);
        let row = ctx
            .database
            .query_one_raw(repo::sql_stmt(
                ctx.database.get_database_backend(),
                "SELECT stream_id FROM device_federation_last_update \
                 WHERE origin = 'origin.org' AND user_id = '@bob:origin.org'",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get_by_index::<i64>(0).unwrap(), 7);
    }

    #[tokio::test]
    async fn send_join_returns_pre_join_state_and_signature() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_public_room(&ctx, "!r:example.org", "$anchor").await;
        let (event_id, pdu) = signed_join(&ctx, "!r:example.org", "@new:example.org").await;
        let original = pdu.clone();
        let response = send_join(&ctx, "!r:example.org", &event_id, pdu, false, None)
            .await
            .unwrap();
        assert!(response["auth_chain"].as_array().is_some());
        assert!(response["state"].as_array().is_some());
        assert!(response["event"]["signatures"]["example.org"].is_object());
        assert_eq!(response["members_omitted"], false);
        // The join itself is not in the pre-join state.
        let state = response["state"].as_array().unwrap();
        assert!(!state.iter().any(|e| e["state_key"] == "@new:example.org"));
        // Re-sending the same event is idempotent.
        let again = send_join(&ctx, "!r:example.org", &event_id, original, false, None)
            .await
            .unwrap();
        assert!(again["state"].as_array().is_some());
    }

    #[tokio::test]
    async fn send_join_omits_members_and_lists_servers() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_public_room(&ctx, "!r:example.org", "$anchor").await;
        seed_state(
            &ctx,
            "!r:example.org",
            "$name",
            "@creator:example.org",
            "m.room.name",
            "",
            json!({"name": "R"}),
        )
        .await;
        let (event_id, pdu) = signed_join(&ctx, "!r:example.org", "@new:example.org").await;
        let response = send_join(&ctx, "!r:example.org", &event_id, pdu, true, None)
            .await
            .unwrap();
        assert_eq!(response["members_omitted"], true);
        assert_eq!(response["servers_in_room"], json!(["origin.org"]));
        assert!(
            response["state"]
                .as_array()
                .unwrap()
                .iter()
                .all(|event| event["type"] != "m.room.member")
        );
    }

    #[tokio::test]
    async fn make_join_negotiates_and_checks_origin() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_public_room(&ctx, "!r:example.org", "$anchor").await;
        let template = make_join(
            &ctx,
            "!r:example.org",
            "@u:origin.org",
            &["10".to_owned()],
            "origin.org",
        )
        .await
        .unwrap();
        assert_eq!(template["room_version"], "10");
        assert_eq!(template["event"]["content"]["membership"], "join");
        let error = make_join(
            &ctx,
            "!r:example.org",
            "@u:origin.org",
            &["9".to_owned()],
            "origin.org",
        )
        .await
        .unwrap_err();
        assert_eq!(wire_errcode(&error), "M_INCOMPATIBLE_ROOM_VERSION");
        let error = make_join(
            &ctx,
            "!r:example.org",
            "@u:other.org",
            &["10".to_owned()],
            "origin.org",
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
        assert!(
            make_join(
                &ctx,
                "!missing:example.org",
                "@u:origin.org",
                &["10".to_owned()],
                "origin.org"
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn restricted_join_gets_an_authoriser() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_public_room(&ctx, "!allow:example.org", "$allow_anchor").await;
        seed_room(&ctx, "!r:example.org", "10").await;
        seed_state(
            &ctx,
            "!r:example.org",
            "$r_create",
            "@creator:example.org",
            "m.room.create",
            "",
            json!({"room_version": "10", "creator": "@creator:example.org"}),
        )
        .await;
        seed_state(&ctx, "!r:example.org", "$r_join", "@creator:example.org", "m.room.join_rules", "", json!({"join_rule": "restricted", "allow": [{"type": "m.room_membership", "room_id": "!allow:example.org"}]})).await;
        seed_state(
            &ctx,
            "!r:example.org",
            "$r_pl",
            "@creator:example.org",
            "m.room.power_levels",
            "",
            json!({"users_default": 0, "invite": 0}),
        )
        .await;
        seed_member(
            &ctx,
            "!r:example.org",
            "@resident:origin.org",
            "$r_resident",
        )
        .await;
        seed_state(
            &ctx,
            "!r:example.org",
            "$anchor",
            "@resident:origin.org",
            "m.room.topic",
            "",
            json!({"topic": "x"}),
        )
        .await;
        seed_snapshot(
            &ctx,
            "$anchor",
            "!r:example.org",
            &[
                ("m.room.create", "", "$r_create"),
                ("m.room.join_rules", "", "$r_join"),
                ("m.room.power_levels", "", "$r_pl"),
                ("m.room.member", "@resident:origin.org", "$r_resident"),
            ],
        )
        .await;
        // The joining user is a member of the allow room.
        let txn = ctx.database.begin().await.unwrap();
        repo::rooms::upsert_local_current_membership(
            &txn,
            "!allow:example.org",
            "@u:origin.org",
            "$in_allow",
            "join",
            Some(1),
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
        let template = make_join(
            &ctx,
            "!r:example.org",
            "@u:origin.org",
            &["10".to_owned()],
            "origin.org",
        )
        .await
        .unwrap();
        assert_eq!(
            template["event"]["content"]["join_authorised_via_users_server"],
            "@resident:origin.org"
        );
    }

    #[tokio::test]
    async fn make_leave_requires_membership() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_public_room(&ctx, "!r:example.org", "$anchor").await;
        assert!(
            make_leave(&ctx, "!r:example.org", "@u:origin.org", "origin.org")
                .await
                .is_err()
        );
        let template = make_leave(&ctx, "!r:example.org", "@resident:origin.org", "origin.org")
            .await
            .unwrap();
        assert_eq!(template["event"]["content"]["membership"], "leave");
    }

    #[tokio::test]
    async fn query_keys_filters_devices() {
        let (ctx, _) = test_ctx(test_db().await).await;
        let mut keys_a = JsonDict::new();
        keys_a.insert("user_id".to_owned(), json!("@u:example.org"));
        keys_a.insert("device_id".to_owned(), json!("A"));
        keys_a.insert("keys".to_owned(), json!({"ed25519:A": "aaa"}));
        let mut keys_b = keys_a.clone();
        keys_b.insert("device_id".to_owned(), json!("B"));
        let mut query = Vec::new();
        for (device, keys) in [("A", &keys_a), ("B", &keys_b)] {
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO devices (user_id, device_id, display_name, hidden, last_seen) VALUES ('@u:example.org', '{device}', NULL, 0, NULL)"
                ))
                .await
                .unwrap();
            query.push((device.to_owned(), keys));
        }
        for (device, keys) in query {
            repo::keys::set_e2e_device_keys(&ctx.database, "@u:example.org", &device, 1, keys)
                .await
                .unwrap();
        }
        let response = query_keys(&ctx, &json!({"device_keys": {"@u:example.org": ["A"]}}))
            .await
            .unwrap();
        let devices = response["device_keys"]["@u:example.org"]
            .as_object()
            .unwrap();
        assert!(devices.contains_key("A"));
        assert!(!devices.contains_key("B"));
    }

    #[tokio::test]
    async fn query_profile_field_and_non_local() {
        let (ctx, _) = test_ctx(test_db().await).await;
        repo::accounts::register_user(
            &ctx.database,
            "@u:example.org",
            None,
            false,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        repo::accounts::set_profile_displayname(&ctx.database, "@u:example.org", Some("U"))
            .await
            .unwrap();
        let response = query_profile(&ctx, "@u:example.org", Some("displayname"))
            .await
            .unwrap();
        assert_eq!(response["displayname"], "U");
        assert!(
            query_profile(&ctx, "@u:example.org", Some("nope"))
                .await
                .is_err()
        );
        assert!(query_profile(&ctx, "@v:example.org", None).await.is_err());
    }

    #[tokio::test]
    async fn query_profile_serves_m_tz_and_custom_fields() {
        let (ctx, _) = test_ctx(test_db().await).await;
        repo::accounts::register_user(
            &ctx.database,
            "@u:example.org",
            None,
            false,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        repo::accounts::set_profile_displayname(&ctx.database, "@u:example.org", Some("U"))
            .await
            .unwrap();
        repo::accounts::set_profile_field(
            &ctx.database,
            "@u:example.org",
            "m.tz",
            &json!("Europe/Paris"),
        )
        .await
        .unwrap();
        repo::accounts::set_profile_field(
            &ctx.database,
            "@u:example.org",
            "org.example.color",
            &json!("red"),
        )
        .await
        .unwrap();

        let response = query_profile(&ctx, "@u:example.org", Some("m.tz"))
            .await
            .unwrap();
        assert_eq!(response, json!({"m.tz": "Europe/Paris"}));
        let response = query_profile(&ctx, "@u:example.org", Some("org.example.color"))
            .await
            .unwrap();
        assert_eq!(response, json!({"org.example.color": "red"}));

        // The full profile carries the public fields and every custom field.
        let response = query_profile(&ctx, "@u:example.org", None).await.unwrap();
        assert_eq!(response["displayname"], "U");
        assert_eq!(response["m.tz"], "Europe/Paris");
        assert_eq!(response["org.example.color"], "red");

        let error = query_profile(&ctx, "@u:example.org", Some("org.example.missing"))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, axum::http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn query_profile_percent_decodes_the_field() {
        let (ctx, _) = test_ctx(test_db().await).await;
        repo::accounts::register_user(
            &ctx.database,
            "@u:example.org",
            None,
            false,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        repo::accounts::set_profile_field(
            &ctx.database,
            "@u:example.org",
            "org.example.color",
            &json!("red"),
        )
        .await
        .unwrap();

        let response = query_profile(&ctx, "@u:example.org", Some("org.example.col%6Fr"))
            .await
            .unwrap();
        assert_eq!(response, json!({"org.example.color": "red"}));
    }

    #[tokio::test]
    async fn backfill_includes_anchor_and_timestamp() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_public_room(&ctx, "!r:example.org", "$anchor").await;
        let response = backfill(
            &ctx,
            "!r:example.org",
            &["$anchor".to_owned()],
            10,
            "origin.org",
        )
        .await
        .unwrap();
        assert_eq!(response["origin"], "example.org");
        assert!(response["origin_server_ts"].as_i64().is_some());
        assert!(
            response["pdus"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["event_id"] == "$anchor")
        );
    }

    #[tokio::test]
    async fn get_missing_honours_min_depth() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_public_room(&ctx, "!r:example.org", "$anchor").await;
        let response = get_missing_events(
            &ctx,
            "!r:example.org",
            &[],
            &["$anchor".to_owned()],
            10,
            2,
            false,
            "origin.org",
        )
        .await
        .unwrap();
        assert!(response["events"].as_array().unwrap().is_empty());
        let response = get_missing_events(
            &ctx,
            "!r:example.org",
            &[],
            &["$anchor".to_owned()],
            10,
            0,
            false,
            "origin.org",
        )
        .await
        .unwrap();
        assert_eq!(response["events"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn invite_v2_requires_version_and_create() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_room(&ctx, "!r:example.org", "10").await;
        let event = json!({
            "type": "m.room.member",
            "room_id": "!r:example.org",
            "sender": "@sender:origin.org",
            "state_key": "@invitee:example.org",
            "content": {"membership": "invite"},
            "origin_server_ts": 1,
            "depth": 1,
            "prev_events": [],
            "auth_events": [],
        });
        let no_version = json!({"event": event, "invite_room_state": []});
        let error = invite_v2(&ctx, "!r:example.org", "$i", no_version, "origin.org")
            .await
            .unwrap_err();
        assert_eq!(wire_errcode(&error), "M_MISSING_PARAM");
        let no_create = json!({"room_version": "10", "event": event, "invite_room_state": []});
        let error = invite_v2(&ctx, "!r:example.org", "$i", no_create, "origin.org")
            .await
            .unwrap_err();
        assert_eq!(wire_errcode(&error), "M_INVALID_PARAM");
    }

    /// A signed PDU with the content hash and reference-hash event id filled
    /// in (the create also gets its derived room id).
    async fn signed_pdu(ctx: &Ctx, mut pdu: Value, version: &str) -> (String, Value) {
        let rules = event_auth::room_version_rules(version).unwrap();
        let canonical: ruma::canonical_json::CanonicalJsonObject =
            serde_json::from_value(pdu.clone()).unwrap();
        let hash = ruma::signatures::content_hash(&canonical).unwrap();
        pdu["hashes"] = json!({"sha256": base64::engine::general_purpose::STANDARD_NO_PAD.encode(hash.as_bytes())});
        let event_id = format!(
            "${}",
            message::reference_hash_for_pdu(&pdu, &rules).unwrap()
        );
        // A v12+ create omits `room_id`; the id derives it on receipt.
        sign_pdu(ctx, &mut pdu, &rules).await.unwrap();
        (event_id, pdu)
    }

    #[tokio::test]
    async fn msc4242_create_rejects_prev_state_events() {
        let (ctx, _) = test_ctx(test_db().await).await;
        let create = json!({
            "type": "m.room.create",
            "state_key": "",
            "sender": "@creator:example.org",
            "content": {"room_version": "org.matrix.msc4242"},
            "origin_server_ts": 1,
            "depth": 1,
            "prev_events": [],
            "prev_state_events": ["$bogus"],
        });
        let (_, pdu) = signed_pdu(&ctx, create.clone(), "org.matrix.msc4242").await;
        let error = process_pdu(&ctx, pdu, None, false, 0).await.unwrap_err();
        assert_eq!(wire_errcode(&error), "M_BAD_JSON");

        let mut ok = create;
        ok["prev_state_events"] = json!([]);
        let (_, pdu) = signed_pdu(&ctx, ok, "org.matrix.msc4242").await;
        let result = process_pdu(&ctx, pdu, None, false, 0).await;
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[tokio::test]
    async fn prev_state_validation_requires_room_state_events() {
        let (ctx, _) = test_ctx(test_db().await).await;
        seed_room(&ctx, "!r:example.org", "org.matrix.msc4242").await;
        seed_state(
            &ctx,
            "!r:example.org",
            "$msg",
            "@a:origin.org",
            "m.room.message",
            "",
            json!({"body": "x"}),
        )
        .await;
        // seed_state always writes a state_key; a message row alone is not
        // enough. Store a genuine non-state body instead.
        ctx.database
            .execute_unprepared("UPDATE events SET state_key = NULL WHERE event_id = '$msg'")
            .await
            .unwrap();
        let error =
            validate_prev_state_events(&ctx.database, "!r:example.org", &["$msg".to_owned()])
                .await
                .unwrap_err();
        assert_eq!(wire_errcode(&error), "M_BAD_JSON");

        seed_state(
            &ctx,
            "!r:example.org",
            "$state",
            "@a:origin.org",
            "m.room.topic",
            "",
            json!({"topic": "x"}),
        )
        .await;
        validate_prev_state_events(&ctx.database, "!r:example.org", &["$state".to_owned()])
            .await
            .unwrap();
        let error =
            validate_prev_state_events(&ctx.database, "!r:example.org", &["$missing".to_owned()])
                .await
                .unwrap_err();
        assert_eq!(wire_errcode(&error), "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn unknown_legacy_prev_event_is_deoutliered_on_redelivery() {
        let (ctx, _) = test_ctx(test_db().await).await;
        let room = "!legacy:example.org";
        seed_room(&ctx, room, "10").await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO stream_sequences (stream_name, last_id) \
                 VALUES ('events_stream_seq', 1000000)",
            )
            .await
            .unwrap();
        let message = json!({
            "type": "m.room.message",
            "room_id": room,
            "sender": "@sender:example.org",
            "content": {"msgtype": "m.text", "body": "staged"},
            "origin_server_ts": 2,
            "depth": 2,
            "prev_events": ["$prev"],
            "auth_events": [],
        });
        let (event_id, pdu) = signed_pdu(&ctx, message, "10").await;
        process_pdu(&ctx, pdu.clone(), None, true, 0).await.unwrap();
        assert_eq!(
            repo::state::event_outlier(&ctx.database, &event_id)
                .await
                .unwrap(),
            Some(true)
        );
        assert!(
            repo::rooms::get_forward_extremities_for_room(&ctx.database, room)
                .await
                .unwrap()
                .is_empty()
        );

        seed_state(
            &ctx,
            room,
            "$prev",
            "@sender:example.org",
            "m.room.message",
            "",
            json!({"body": "previous"}),
        )
        .await;
        ctx.database
            .execute_unprepared("UPDATE events SET state_key = NULL WHERE event_id = '$prev'")
            .await
            .unwrap();
        seed_snapshot(&ctx, "$prev", room, &[]).await;
        process_pdu(&ctx, pdu, None, true, 0).await.unwrap();
        assert_eq!(
            repo::state::event_outlier(&ctx.database, &event_id)
                .await
                .unwrap(),
            Some(false)
        );
        assert_eq!(
            repo::rooms::get_forward_extremities_for_room(&ctx.database, room)
                .await
                .unwrap(),
            [event_id]
        );
    }

    #[tokio::test]
    async fn unknown_state_parent_stages_outlier_and_full_dag_unpartials_room() {
        let (mut ctx, _) = test_ctx(test_db().await).await;
        let room = "!dag:example.org";
        seed_room(&ctx, room, "org.matrix.msc4242").await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO stream_sequences (stream_name, last_id) \
                 VALUES ('events_stream_seq', 1000000)",
            )
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(
                "INSERT INTO stream_sequences (stream_name, last_id) \
                 VALUES ('state_group_id_seq', 1000000)",
            )
            .await
            .unwrap();
        let topic = json!({
            "type": "m.room.topic",
            "room_id": room,
            "sender": "@creator:example.org",
            "state_key": "",
            "content": {"topic": "staged"},
            "origin_server_ts": 2,
            "depth": 2,
            "prev_events": [],
            "prev_state_events": ["$create"],
        });
        let (event_id, pdu) = signed_pdu(&ctx, topic, "org.matrix.msc4242").await;
        // No outbound signer means get_missing_events cannot fill the gap;
        // this is deterministic outlier staging rather than an HTTP error.
        ctx.signer = None;
        assert_eq!(
            process_pdu(&ctx, pdu.clone(), None, true, 0).await.unwrap(),
            event_id
        );
        assert_eq!(
            repo::state::event_outlier(&ctx.database, &event_id)
                .await
                .unwrap(),
            Some(true)
        );
        assert!(
            repo::state::get_current_state_event_id(&ctx.database, room, "m.room.topic", "")
                .await
                .unwrap()
                .is_none(),
            "an outlier must not pretend to be current state"
        );
        assert!(
            repo::rooms::get_state_forward_extremities_for_room(&ctx.database, room)
                .await
                .unwrap()
                .is_empty(),
            "an outlier must not move the state DAG"
        );

        let txn = ctx.database.begin().await.unwrap();
        repo::state::stage_partial_state_room_txn(&txn, room, "origin.org", &event_id, 7, &[])
            .await
            .unwrap();
        repo::state::stage_partial_state_events_txn(&txn, room, std::slice::from_ref(&event_id))
            .await
            .unwrap();
        txn.commit().await.unwrap();

        seed_dag_event(
            &ctx,
            room,
            "$create",
            "m.room.create",
            Some(""),
            json!({"room_version": "org.matrix.msc4242"}),
            1,
            &[],
            false,
            false,
        )
        .await;
        seed_snapshot(&ctx, "$create", room, &[("m.room.create", "", "$create")]).await;

        // Re-delivery now has the full DAG: replace the outlier, build its
        // state group, and advance the durable partial-state markers.
        assert_eq!(
            process_pdu(&ctx, pdu, None, true, 0).await.unwrap(),
            event_id
        );
        assert_eq!(
            repo::state::event_outlier(&ctx.database, &event_id)
                .await
                .unwrap(),
            Some(false)
        );
        assert_eq!(
            repo::state::get_current_state_event_id(&ctx.database, room, "m.room.topic", "")
                .await
                .unwrap()
                .as_deref()
                .map(|id| id.as_str()),
            Some(event_id.as_str())
        );
        assert!(
            !repo::state::is_partial_state_room(&ctx.database, room)
                .await
                .unwrap()
        );
        assert!(
            !repo::state::is_partial_state_event(&ctx.database, &event_id)
                .await
                .unwrap()
        );
        assert_eq!(
            repo::state::get_un_partial_stated_rooms_token(&ctx.database)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            repo::rooms::get_state_forward_extremities_for_room(&ctx.database, room)
                .await
                .unwrap(),
            [event_id]
        );
    }

    #[tokio::test]
    async fn inbound_send_join_stages_and_full_response_unpartials() {
        let (ctx, _) = test_ctx(test_db().await).await;
        let create = json!({
            "type": "m.room.create",
            "sender": "@creator:example.org",
            "state_key": "",
            "content": {"room_version": "org.matrix.msc4242"},
            "origin_server_ts": 1,
            "depth": 1,
            "prev_events": [],
            "prev_state_events": [],
        });
        let (create_id, create) = signed_pdu(&ctx, create, "org.matrix.msc4242").await;
        let room = format!("!{}", create_id.trim_start_matches('$'));
        let creator_member = json!({
            "type": "m.room.member",
            "room_id": room,
            "sender": "@creator:example.org",
            "state_key": "@creator:example.org",
            "content": {"membership": "join"},
            "origin_server_ts": 2,
            "depth": 2,
            "prev_events": [create_id],
            "prev_state_events": [create_id],
        });
        let (creator_member_id, creator_member) =
            signed_pdu(&ctx, creator_member, "org.matrix.msc4242").await;
        let join_rules = json!({
            "type": "m.room.join_rules",
            "room_id": room,
            "sender": "@creator:example.org",
            "state_key": "",
            "content": {"join_rule": "public"},
            "origin_server_ts": 3,
            "depth": 3,
            "prev_events": [],
            "prev_state_events": [creator_member_id],
        });
        let (join_rules_id, join_rules) = signed_pdu(&ctx, join_rules, "org.matrix.msc4242").await;
        let join = json!({
            "type": "m.room.member",
            "room_id": room,
            "sender": "@creator:example.org",
            "state_key": "@creator:example.org",
            "content": {"membership": "join"},
            "origin_server_ts": 4,
            "depth": 4,
            "prev_events": [],
            "prev_state_events": [join_rules_id],
        });
        let (join_id, join) = signed_pdu(&ctx, join, "org.matrix.msc4242").await;
        let partial_response = json!({
            "state_dag": [create, creator_member, join_rules],
            "members_omitted": true,
            "partial_state_event_ids": [create_id],
            "servers_in_room": ["origin.org"],
        });
        let (stored, stream) = persist_send_join_response(
            &ctx,
            "origin.org",
            &room,
            "org.matrix.msc4242",
            join.clone(),
            &partial_response,
        )
        .await
        .unwrap();
        assert_eq!(stored, join_id);
        assert!(stream > 0);
        assert!(
            repo::state::is_partial_state_room(&ctx.database, &room)
                .await
                .unwrap()
        );
        assert_eq!(
            repo::state::get_partial_state_event_ids(&ctx.database, &room)
                .await
                .unwrap(),
            {
                let mut ids = vec![create_id.clone(), join_id.clone()];
                ids.sort();
                ids
            }
        );

        let full_response = json!({
            "state_dag": [create, creator_member, join_rules],
            "members_omitted": false,
        });
        persist_send_join_response(
            &ctx,
            "origin.org",
            &room,
            "org.matrix.msc4242",
            join,
            &full_response,
        )
        .await
        .unwrap();
        assert!(
            !repo::state::is_partial_state_room(&ctx.database, &room)
                .await
                .unwrap()
        );
        assert_eq!(
            repo::state::get_un_partial_stated_rooms_token(&ctx.database)
                .await
                .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn send_join_state_dag_returns_dag_and_partial_fields() {
        let (ctx, _) = test_ctx(test_db().await).await;
        let room = "!dag:example.org";
        seed_room(&ctx, room, "org.matrix.msc4242").await;
        seed_state(
            &ctx,
            room,
            "$create",
            "@creator:example.org",
            "m.room.create",
            "",
            json!({"room_version": "org.matrix.msc4242"}),
        )
        .await;
        seed_state(
            &ctx,
            room,
            "$topic",
            "@creator:example.org",
            "m.room.topic",
            "",
            json!({"topic": "x"}),
        )
        .await;
        seed_member(&ctx, room, "@resident:example.org", "$resident").await;
        for id in ["$create", "$topic", "$resident"] {
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO room_state_extremities (room_id, event_id) VALUES ('{room}', '{id}')"
                ))
                .await
                .unwrap();
        }
        let response = send_join_state_dag(
            &ctx,
            room,
            "$resident",
            &["$topic".to_owned()],
            json!({"event_id": "$resident"}),
            true,
            Some(5),
        )
        .await
        .unwrap();
        assert!(response["state_dag"].as_array().unwrap().len() >= 3);
        assert!(response.get("state").is_none());
        assert_eq!(response["members_omitted"], true);
        assert!(response["partial_state_event_ids"].as_array().is_some());
        assert!(response["partial_auth_chain_ids"].is_object());
        assert!(response["timeline"].as_array().is_some());
    }

    /// The served DAG is what the join can reach backwards: the live fork,
    /// never a superseded branch, an outlier or a soft-failed event.
    #[tokio::test]
    async fn send_join_state_dag_serves_only_reachable_live_state() {
        let (ctx, _) = test_ctx(test_db().await).await;
        let room = "!dag:example.org";
        seed_room(&ctx, room, "org.matrix.msc4242").await;
        seed_dag_event(
            &ctx,
            room,
            "$create",
            "m.room.create",
            Some(""),
            json!({"room_version": "org.matrix.msc4242"}),
            1,
            &[],
            false,
            false,
        )
        .await;
        // Superseded: still stored, no live tip reaches it.
        seed_dag_event(
            &ctx,
            room,
            "$stale",
            "m.room.topic",
            Some(""),
            json!({"topic": "stale"}),
            2,
            &["$create"],
            false,
            false,
        )
        .await;
        seed_dag_event(
            &ctx,
            room,
            "$topic",
            "m.room.topic",
            Some(""),
            json!({"topic": "live"}),
            2,
            &["$create"],
            false,
            false,
        )
        .await;
        // An outlier is never part of the DAG.
        seed_dag_event(
            &ctx,
            room,
            "$outlier",
            "m.room.topic",
            Some(""),
            json!({"topic": "outlier"}),
            2,
            &["$create"],
            true,
            false,
        )
        .await;
        // A soft-failed state event is not served, but the walk continues
        // through it.
        seed_dag_event(
            &ctx,
            room,
            "$soft",
            "m.room.topic",
            Some(""),
            json!({"topic": "soft"}),
            3,
            &["$topic"],
            false,
            true,
        )
        .await;
        for id in ["$topic", "$soft", "$outlier"] {
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO room_state_extremities (room_id, event_id) VALUES ('{room}', '{id}')"
                ))
                .await
                .unwrap();
        }
        // The join's state tips resolve to create, so its auth is reachable.
        seed_snapshot(&ctx, "$topic", room, &[("m.room.create", "", "$create")]).await;

        let join = json!({
            "event_id": "$join",
            "room_id": room,
            "sender": "@joiner:other.org",
            "type": "m.room.member",
            "state_key": "@joiner:other.org",
            "content": {"membership": "join"},
        });
        let response = send_join_state_dag(
            &ctx,
            room,
            "$join",
            &["$topic".to_owned()],
            join,
            true,
            Some(5),
        )
        .await
        .unwrap();
        let ids: Vec<&str> = response["state_dag"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|value| value["event_id"].as_str())
            .collect();
        assert_eq!(ids, ["$create", "$topic"]);
    }

    /// The partial-join timeline is pre-join filtered: world-readable events
    /// show, `joined` ones before the join do not, and the order is oldest
    /// first.
    #[tokio::test]
    async fn send_join_partial_timeline_applies_pre_join_visibility() {
        let (ctx, _) = test_ctx(test_db().await).await;
        let room = "!dag:example.org";
        seed_room(&ctx, room, "org.matrix.msc4242").await;
        seed_dag_event(
            &ctx,
            room,
            "$create",
            "m.room.create",
            Some(""),
            json!({"room_version": "org.matrix.msc4242"}),
            1,
            &[],
            false,
            false,
        )
        .await;
        seed_snapshot(&ctx, "$create", room, &[("m.room.create", "", "$create")]).await;
        seed_dag_event(
            &ctx,
            room,
            "$hv_world",
            "m.room.history_visibility",
            Some(""),
            json!({"history_visibility": "world_readable"}),
            2,
            &["$create"],
            false,
            false,
        )
        .await;
        seed_snapshot(
            &ctx,
            "$hv_world",
            room,
            &[
                ("m.room.create", "", "$create"),
                ("m.room.history_visibility", "", "$hv_world"),
            ],
        )
        .await;
        seed_dag_event(
            &ctx,
            room,
            "$visible",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "visible"}),
            3,
            &["$hv_world"],
            false,
            false,
        )
        .await;
        seed_snapshot(
            &ctx,
            "$visible",
            room,
            &[
                ("m.room.create", "", "$create"),
                ("m.room.history_visibility", "", "$hv_world"),
            ],
        )
        .await;
        seed_dag_event(
            &ctx,
            room,
            "$hv_joined",
            "m.room.history_visibility",
            Some(""),
            json!({"history_visibility": "joined"}),
            4,
            &["$visible"],
            false,
            false,
        )
        .await;
        seed_snapshot(
            &ctx,
            "$hv_joined",
            room,
            &[
                ("m.room.create", "", "$create"),
                ("m.room.history_visibility", "", "$hv_joined"),
            ],
        )
        .await;
        seed_dag_event(
            &ctx,
            room,
            "$hidden",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "hidden"}),
            5,
            &["$hv_joined"],
            false,
            false,
        )
        .await;
        seed_snapshot(
            &ctx,
            "$hidden",
            room,
            &[
                ("m.room.create", "", "$create"),
                ("m.room.history_visibility", "", "$hv_joined"),
            ],
        )
        .await;
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO room_state_extremities (room_id, event_id) VALUES ('{room}', '$hidden')"
            ))
            .await
            .unwrap();

        let join = json!({
            "event_id": "$join",
            "room_id": room,
            "sender": "@joiner:other.org",
            "type": "m.room.member",
            "state_key": "@joiner:other.org",
            "content": {"membership": "join"},
        });
        let response = send_join_state_dag(
            &ctx,
            room,
            "$join",
            &["$hidden".to_owned()],
            join,
            true,
            Some(64),
        )
        .await
        .unwrap();
        let ids: Vec<&str> = response["timeline"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|value| value["event_id"].as_str())
            .collect();
        assert_eq!(
            ids,
            ["$hv_world", "$visible", "$hv_joined"],
            "world-readable window and its boundary change, oldest first"
        );
    }
}
