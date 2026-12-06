//! Inbound server-server handlers. The edge verifies `X-Matrix`; these run on
//! the owning shard and re-verify PDUs cheaply.

use std::collections::BTreeSet;

use base64::Engine as _;

use ruma::api::Direction;
use ruma::api::error::ErrorKind;
use serde_json::{Map, Value, json};
use shitpost_cluster::federation::{FederationVerifier, VerifyError};
use shitpost_core::types::{EventBase, StateFilter, StateMap, UnpersistedEventContext};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;
use shitpost_data::sea_orm::{ConnectionTrait, TransactionTrait};

use crate::{Ctx, event_auth, message};

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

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

fn verifier(ctx: &Ctx) -> Result<FederationVerifier> {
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
    pdu["signatures"]
        .as_object_mut()
        .ok_or_else(|| ApiError::bad_json("signatures"))?;
    let signatures = pdu["signatures"].as_object_mut().unwrap();
    let entity = signatures
        .entry(ctx.config.server_name.to_string())
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| ApiError::bad_json("signature entity"))?;
    entity.insert(signature.key_id, Value::String(signature.signature));
    Ok(())
}

async fn stripped_room_state(ctx: &Ctx, room_id: &str) -> Result<Vec<Value>> {
    const TYPES: &[&str] = &[
        "m.room.create",
        "m.room.name",
        "m.room.avatar",
        "m.room.topic",
        "m.room.join_rules",
        "m.room.canonical_alias",
        "m.room.encryption",
    ];
    let state = repo::state::get_current_state_ids(&ctx.database, room_id, StateFilter::default())
        .await
        .map_err(db)?;
    let ids = state
        .into_iter()
        .filter(|(key, _)| TYPES.contains(&key.0.as_str()))
        .map(|(_, id)| id.to_string())
        .collect::<Vec<_>>();
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(body) = repo::events::get_event_json(&ctx.database, &id)
            .await
            .map_err(db)?
            && let Ok(value) = serde_json::from_str::<Value>(&body)
        {
            out.push(json!({
                "type": value["type"],
                "state_key": value["state_key"],
                "sender": value["sender"],
                "content": value["content"],
            }));
        }
    }
    Ok(out)
}

async fn process_pdu(
    ctx: &Ctx,
    mut pdu: Value,
    forced_version: Option<&str>,
    skip_auth: bool,
) -> Result<String> {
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
        repo::rooms::get_room_version(&ctx.database, room)
            .await
            .map_err(db)?
            .ok_or_else(|| ApiError::not_found("Unknown room"))?
    };
    let rules = event_auth::room_version_rules(&room_version)?;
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
        let redacted = ruma::canonical_json::redact(canonical, &rules.redaction, None)
            .map_err(|error| ApiError::bad_json(error.to_string()))?;
        pdu = serde_json::to_value(redacted)
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
    }

    let computed_id = format!("${}", message::reference_hash_for_pdu(&pdu, &rules)?);
    let hashed_ids = room_version.parse::<u8>().is_ok_and(|version| version >= 4);
    let event_id = match pdu["event_id"].as_str() {
        // Hashed ID: the URL/body value is advisory, the content wins.
        Some(_) if hashed_ids => computed_id,
        Some(id) => id.to_owned(),
        None => computed_id,
    };
    let v12_create = create
        && room_version
            .parse::<u8>()
            .is_ok_and(|version| version >= 12);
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
        None if create => format!("!{}", event_id.trim_start_matches('$')),
        None => return Err(ApiError::bad_json("missing room_id")),
    };
    if repo::events::get_event_json(&ctx.database, &event_id)
        .await
        .map_err(db)?
        .is_some()
    {
        return Ok(event_id);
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
    let (state_before, state_group) = if prev_events.is_empty() {
        // A PDU may arrive without prev_events (e.g. a test client or a
        // synthetic message). It still becomes a forward extremity, so it
        // must carry a state group; use the current tips as its state basis
        // instead of leaving the event unmapped.
        let tips = repo::rooms::get_forward_extremities_for_room(&ctx.database, &room_id)
            .await
            .map_err(db)?;
        if tips.is_empty() {
            (StateMap::new(), None)
        } else {
            message::state_before_at_tips(ctx, &rules, &tips).await?
        }
    } else {
        message::state_before_at_tips(ctx, &rules, &prev_events).await?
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
    if !skip_auth {
        let auth_state = event_auth::filter_auth_state(&rules, &event, &state_before)?;
        event_auth::check_auth_rules_for_event(
            ctx,
            &event,
            &auth_state,
            &prev_events,
            redacts.as_deref(),
        )
        .await?;
    }
    let auth_events = pdu["auth_events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    let txn = ctx.database.begin().await.map_err(db)?;
    if (create || forced_version.is_some())
        && repo::rooms::get_room(&ctx.database, &room_id)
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
        depth: pdu["depth"].as_i64().unwrap_or(0),
        redacts,
        pdu_json: pdu,
    };
    let region = ctx.cluster.as_ref().map(|cluster| cluster.self_region());
    repo::persist::persist_events_txn_region(&txn, &[item], region)
        .await
        .map_err(db)?;
    txn.commit().await.map_err(db)?;
    Ok(event_id)
}

async fn pdu_response_key(ctx: &Ctx, pdu: &Value) -> Option<String> {
    let room = pdu["room_id"].as_str()?;
    let version = repo::rooms::get_room_version(&ctx.database, room)
        .await
        .ok()??;
    let rules = event_auth::room_version_rules(&version).ok()?;
    Some(format!(
        "${}",
        message::reference_hash_for_pdu(pdu, &rules).ok()?
    ))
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
            // Another request won the claim; give it time to finish.
            for _ in 0..100 {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                if let Some((status, response)) =
                    repo::federation::get_transaction(&ctx.database, origin, txn_id)
                        .await
                        .map_err(db)?
                    && status != 0
                {
                    return Ok(replay(status, &response));
                }
            }
        }
        repo::federation::Claim::New => {}
    }
    let Some(pdus) = body["pdus"].as_array() else {
        return Ok((400, json!({"errcode": "M_NOT_JSON", "error": "pdus"})));
    };
    let mut results = Map::new();
    for (index, pdu) in pdus.iter().enumerate() {
        match process_pdu(ctx, pdu.clone(), None, false).await {
            Ok(event_id) => {
                results.insert(event_id, json!({}));
            }
            Err(error) => {
                let key = match pdu["event_id"].as_str() {
                    Some(id) => id.to_owned(),
                    None => pdu_response_key(ctx, pdu)
                        .await
                        .unwrap_or_else(|| index.to_string()),
                };
                results.insert(key, json!({"error": error.to_string()}));
            }
        }
    }
    if let Some(edus) = body["edus"].as_array() {
        for edu in edus {
            if let Err(error) = handle_edu(ctx, origin, edu).await {
                tracing::debug!(%error, "federation EDU");
            }
        }
    }
    let response = json!({"pdus": results});
    if let Ok(text) = serde_json::to_string(&response) {
        let _ =
            repo::federation::complete_transaction(&ctx.database, origin, txn_id, 200, &text).await;
    }
    Ok((200, response))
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
        if let Some(sender) = value["sender"]
            .as_str()
            .and_then(|sender| sender.parse::<ruma::OwnedUserId>().ok())
            && sender.server_name() == origin
        {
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

async fn handle_edu(ctx: &Ctx, origin: &str, edu: &Value) -> Result<()> {
    if edu["edu_type"].as_str() != Some("m.device_list_update") {
        return Ok(());
    }
    let content = edu["content"].clone();
    let user: ruma::OwnedUserId = content["user_id"]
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
        .map(ruma::OwnedDeviceId::from)
        .ok_or_else(|| ApiError::bad_json("EDU missing device_id"))?;
    let stream = content["stream_id"]
        .as_i64()
        .or_else(|| content["stream_id"].as_str().and_then(|v| v.parse().ok()))
        .ok_or_else(|| ApiError::bad_json("EDU missing stream_id"))?;
    let content: shitpost_core::types::JsonDict = content
        .as_object()
        .cloned()
        .ok_or_else(|| ApiError::bad_json("EDU content"))?;
    let txn = ctx.database.begin().await.map_err(db)?;
    if let Some(previous) =
        shitpost_data::repo::devices::get_device_list_last_stream_id_for_remote(&txn, &user)
            .await
            .map_err(db)?
            .and_then(|value| value.parse::<i64>().ok())
        && previous >= stream
    {
        txn.commit().await.map_err(db)?;
        return Ok(());
    }
    shitpost_data::repo::devices::update_remote_device_list_cache_entry(
        &txn,
        &user,
        &device,
        &content,
        &stream.to_string(),
    )
    .await
    .map_err(db)?;
    txn.commit().await.map_err(db)?;
    Ok(())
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

pub async fn state_ids(
    ctx: &Ctx,
    room_id: &str,
    event_id: Option<&str>,
    origin: &str,
) -> Result<Value> {
    require_server_in_room(ctx, origin, room_id).await?;
    Ok(json!({"pdus": state_ids_for(ctx, room_id, event_id).await?}))
}

pub async fn state(
    ctx: &Ctx,
    room_id: &str,
    event_id: Option<&str>,
    origin: &str,
) -> Result<Vec<Value>> {
    require_server_in_room(ctx, origin, room_id).await?;
    let ids = state_ids_for(ctx, room_id, event_id).await?;
    let mut out: Vec<Value> = Vec::with_capacity(ids.len());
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

pub async fn event(ctx: &Ctx, event_id: &str, origin: &str) -> Result<Value> {
    let body = repo::events::get_event_json(&ctx.database, event_id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Event not found"))?;
    let value: Value =
        serde_json::from_str(&body).map_err(|error| ApiError::internal_error(error.to_string()))?;
    if let Some(room) = value["room_id"].as_str() {
        require_server_in_room(ctx, origin, room).await?;
    }
    Ok(value)
}

pub async fn event_auth(ctx: &Ctx, event_id: &str, origin: &str) -> Result<Value> {
    let body = repo::events::get_event_json(&ctx.database, event_id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Event not found"))?;
    let event: Value =
        serde_json::from_str(&body).map_err(|error| ApiError::internal_error(error.to_string()))?;
    let room = event["room_id"]
        .as_str()
        .ok_or_else(|| ApiError::not_found("Event not found"))?;
    require_server_in_room(ctx, origin, room).await?;
    let ids = repo::rooms::get_auth_event_ids_for_event(&ctx.database, event_id)
        .await
        .map_err(db)?;
    let mut out: Vec<Value> = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(body) = repo::events::get_event_json(&ctx.database, &id)
            .await
            .map_err(db)?
            && let Ok(value) = serde_json::from_str(&body)
        {
            out.push(value);
        }
    }
    Ok(json!({"auth_chain": out}))
}

pub async fn backfill(
    ctx: &Ctx,
    room_id: &str,
    from: &str,
    limit: u32,
    origin: &str,
) -> Result<Value> {
    require_server_in_room(ctx, origin, room_id).await?;
    let (_, stream) = repo::events::get_event_ordering(&ctx.database, from, room_id)
        .await
        .map_err(db)?;
    let rows = ctx
        .database
        .query_all_raw(repo::sql_stmt(
            ctx.database.get_database_backend(),
            "SELECT j.json FROM events e JOIN event_json j ON j.event_id = e.event_id \
             WHERE e.room_id = ? AND e.stream_ordering < ? ORDER BY e.stream_ordering DESC LIMIT ?",
            vec![
                room_id.into(),
                stream.into(),
                (limit.min(100) as i64).into(),
            ],
        ))
        .await
        .map_err(db)?;
    let mut pdus: Vec<Value> = Vec::new();
    for row in rows {
        let body: String = row.try_get_by_index(0).map_err(db)?;
        if let Ok(value) = serde_json::from_str(&body) {
            pdus.push(value);
        }
    }
    Ok(json!({"origin": ctx.config.server_name.as_str(), "pdus": pdus}))
}

pub async fn get_missing_events(
    ctx: &Ctx,
    room_id: &str,
    earliest: &[String],
    latest: &[String],
    limit: u32,
) -> Result<Value> {
    let earliest: BTreeSet<&str> = earliest.iter().map(String::as_str).collect();
    let mut queue = latest.to_vec();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    while let Some(id) = queue.pop() {
        if earliest.contains(id.as_str()) || !seen.insert(id.clone()) {
            continue;
        }
        if out.len() >= limit.min(100) as usize {
            break;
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
        queue.extend(
            value["prev_events"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned)),
        );
        out.push(value);
    }
    Ok(json!({"events": out}))
}

pub async fn timestamp_to_event(ctx: &Ctx, room_id: &str, ts: i64, dir: &str) -> Result<Value> {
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
    Ok(json!({"room_id": room.room_id, "servers": [ctx.config.server_name.as_str()]}))
}

pub async fn query_profile(ctx: &Ctx, user_id: &str) -> Result<Value> {
    if repo::accounts::get_user_by_id(&ctx.database, user_id)
        .await?
        .is_none()
    {
        return Err(ApiError::not_found("User not found"));
    }
    let profile = repo::accounts::get_profileinfo(&ctx.database, user_id).await?;
    Ok(json!({
        "displayname": profile.display_name,
        "avatar_url": profile.avatar_url,
    }))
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

pub async fn query_keys(ctx: &Ctx, users: &[String]) -> Result<Value> {
    let rows = repo::keys::get_e2e_device_keys_for_cs_api(
        &ctx.database,
        users.iter().map(|user| (user.clone(), None)),
    )
    .await
    .map_err(db)?;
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
    let mut value = query_keys(ctx, &[user.to_owned()]).await?;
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
    let user_id: ruma::OwnedUserId = user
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
    Ok(json!({"user_id": user, "devices": out}))
}

async fn membership_template(
    ctx: &Ctx,
    room_id: &str,
    user: &str,
    membership: &str,
) -> Result<Value> {
    let room_version = repo::rooms::get_room_version(&ctx.database, room_id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Unknown room"))?;
    let rules = event_auth::room_version_rules(&room_version)
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let sender: ruma::OwnedUserId = user
        .parse()
        .map_err(|error: ruma::IdParseError| ApiError::internal_error(error.to_string()))?;
    let content = json!({"membership": membership});
    let raw = ruma::serde::Raw::new(&content)
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let state_before =
        repo::state::get_current_state_ids(&ctx.database, room_id, StateFilter::default())
            .await
            .map_err(db)?
            .into_iter()
            .map(|(key, id)| (key, id.to_string()))
            .collect();
    let auth_events = event_auth::compute_auth_events(
        &rules,
        &ruma::events::TimelineEventType::RoomMember,
        &sender,
        Some(sender.as_str()),
        raw.json(),
        &state_before,
    )?;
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
    Ok(json!({
        "room_version": room_version,
        "event": {
            "type": "m.room.member",
            "room_id": room_id,
            "sender": sender.as_str(),
            "state_key": sender.as_str(),
            "content": content,
            "origin_server_ts": shitpost_data::repo::auth::now_ms(),
            "depth": depth,
            "prev_events": prev_events,
            "auth_events": auth_events,
        }
    }))
}

pub async fn make_join(ctx: &Ctx, room_id: &str, user: &str) -> Result<Value> {
    membership_template(ctx, room_id, user, "join").await
}

pub async fn make_knock(ctx: &Ctx, room_id: &str, user: &str) -> Result<Value> {
    membership_template(ctx, room_id, user, "knock").await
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

async fn state_and_auth(
    ctx: &Ctx,
    room_id: &str,
    event_id: &str,
) -> Result<(Vec<Value>, Vec<Value>)> {
    let state = state_ids_for(ctx, room_id, Some(event_id)).await?;
    let auth = repo::rooms::get_auth_event_ids_for_event(&ctx.database, event_id)
        .await
        .map_err(db)?;
    Ok((pdu_list(ctx, state).await?, pdu_list(ctx, auth).await?))
}

fn check_room(room_id: &str, pdu: &Value) -> Result<()> {
    match pdu["room_id"].as_str() {
        Some(room) if room == room_id => Ok(()),
        Some(_) => Err(ApiError::bad_json("PDU room_id differs from the URL")),
        None => Err(ApiError::bad_json("PDU has no room_id")),
    }
}

pub async fn send_join(ctx: &Ctx, room_id: &str, _event_id: &str, mut pdu: Value) -> Result<Value> {
    check_room(room_id, &pdu)?;
    let stored = process_pdu(ctx, pdu.clone(), None, false).await?;
    pdu["event_id"] = json!(stored);
    let (state, auth_chain) = state_and_auth(ctx, room_id, &stored).await?;
    Ok(json!({"state": state, "auth_chain": auth_chain, "event": pdu}))
}

pub async fn send_knock(ctx: &Ctx, room_id: &str, _event_id: &str, pdu: Value) -> Result<Value> {
    check_room(room_id, &pdu)?;
    process_pdu(ctx, pdu.clone(), None, false).await?;
    let state = stripped_room_state(ctx, room_id).await?;
    Ok(json!({"knock_room_state": state}))
}

pub async fn send_leave(ctx: &Ctx, room_id: &str, _event_id: &str, pdu: Value) -> Result<Value> {
    check_room(room_id, &pdu)?;
    process_pdu(ctx, pdu, None, false).await?;
    Ok(json!({}))
}

pub async fn invite(
    ctx: &Ctx,
    room_id: &str,
    _event_id: &str,
    body: Value,
    origin: &str,
) -> Result<Value> {
    let wrapper = body.get("event").is_some();
    let mut pdu = if wrapper {
        body["event"].clone()
    } else {
        body.clone()
    };
    check_room(room_id, &pdu)?;
    if pdu["type"].as_str() != Some("m.room.member")
        || pdu["content"]["membership"].as_str() != Some("invite")
        || pdu["state_key"].as_str().is_none()
    {
        return Err(ApiError::bad_json(
            "invite must carry an invite membership event",
        ));
    }
    let sender: ruma::OwnedUserId = pdu["sender"]
        .as_str()
        .unwrap_or("")
        .parse()
        .map_err(|error: ruma::IdParseError| ApiError::bad_json(format!("sender: {error}")))?;
    if sender.server_name() != origin {
        return Err(ApiError::forbidden("Invite sender is not the origin"));
    }
    let invitee: ruma::OwnedUserId = pdu["state_key"]
        .as_str()
        .unwrap_or("")
        .parse()
        .map_err(|error: ruma::IdParseError| ApiError::bad_json(format!("state_key: {error}")))?;
    if invitee.server_name() != ctx.config.server_name {
        return Err(ApiError::forbidden("Invitee is not local"));
    }
    let local_version = repo::rooms::get_room_version(&ctx.database, room_id)
        .await
        .map_err(db)?;
    let version = local_version.clone().unwrap_or_else(|| {
        body["room_version"]
            .as_str()
            .or_else(|| {
                body["invite_room_state"]
                    .as_array()?
                    .iter()
                    .find(|event| event["type"].as_str() == Some("m.room.create"))
                    .and_then(|event| event["content"]["room_version"].as_str())
            })
            .unwrap_or("1")
            .to_owned()
    });
    let rules = event_auth::room_version_rules(&version)?;
    let unknown = local_version.is_none();
    let stored = process_pdu(
        ctx,
        pdu.clone(),
        unknown.then_some(version.as_str()),
        unknown,
    )
    .await?;
    pdu["event_id"] = json!(stored);
    sign_pdu(ctx, &mut pdu, &rules).await?;
    let _ = wrapper;
    Ok(json!({"event": pdu}))
}
