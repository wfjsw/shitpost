//! Internal second hop: room-op forwarding with a signed session assertion.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::Request as HttpRequest;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use shitpost_core::types::{GeneratedEndpoint, Session};
use shitpost_core::{ApiError, Result};

use crate::Ctx;
use crate::auth::login;

pub const ASSERTION: &str = "x-shitpost-assertion";
pub const FENCE: &str = "x-shitpost-fence";
pub const REGION: &str = "x-shitpost-region";
pub const HOP: &str = "x-shitpost-hop";
pub const ORIGIN_NODE: &str = "x-shitpost-origin-node";
pub const REQUEST_ID: &str = "x-shitpost-request-id";
pub const STALE_FENCE: &str = "org.shitpost.stale_fence";

const TTL_MS: i64 = 60_000;

/// Operations whose data lives on the room placement. A room ID in the path
/// is not enough: room tags, account data and room keys are user-shard data.
const ROOM_OPERATIONS: &[&str] = &[
    "getRelatingEvents",
    "getRelatingEventsWithRelType",
    "getRelatingEventsWithRelTypeAndEventType",
    "getThreadRoots",
    "getEventByTimestamp",
    "getEventContext",
    "roomInitialSync",
    "getRoomEvents",
    "redactEvent",
    "sendMessage",
    "postReceipt",
    "setReadMarker",
    "setTyping",
    "getLocalAliases",
    "getSpaceHierarchy",
    "getRoomVisibilityOnDirectory",
    "setRoomVisibilityOnDirectory",
    "reportEvent",
    "reportRoom",
    "updateAppserviceRoomDirectoryVisibility",
    "getRoomSummary",
    "getOneRoomEvent",
    "getJoinedMembersByRoom",
    "getMembersByRoom",
    "getRoomState",
    "getRoomStateWithKey",
    "upgradeRoom",
    "setRoomStateWithKey",
    "joinRoom",
    "knockRoom",
    "ban",
    "forgetRoom",
    "inviteUser",
    "inviteBy3PID",
    "joinRoomById",
    "kick",
    "leaveRoom",
    "unban",
];

fn room_operation(endpoint: &GeneratedEndpoint) -> bool {
    endpoint
        .operation_ids
        .iter()
        .any(|id| ROOM_OPERATIONS.contains(id))
}

#[derive(Serialize, Deserialize)]
struct Claims {
    v: u8,
    user: String,
    device: Option<String>,
    appservice: Option<String>,
    guest: bool,
    room: String,
    fence: i64,
    method: String,
    uri: String,
    body: String,
    origin: String,
    dest_region: String,
    request_id: String,
    iat: i64,
    exp: i64,
}

fn forward_uri(uri: &http::Uri) -> String {
    let path = uri.path();
    let Some(query) = uri.query() else {
        return path.to_owned();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| pair.split_once('=').map(|(name, _)| name) != Some("access_token"))
        .collect();
    if kept.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", kept.join("&"))
    }
}

fn digest(method: &Method, uri: &str, body: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(method.as_str().as_bytes());
    hash.update(b"\0");
    hash.update(uri.as_bytes());
    hash.update(b"\0");
    hash.update(body);
    format!("{:x}", hash.finalize())
}

fn room_from_endpoint(endpoint: &GeneratedEndpoint, path: &str) -> Option<String> {
    let actual: Vec<&str> = path.trim_matches('/').split('/').collect();
    for spec in endpoint.spec_paths {
        let wanted: Vec<&str> = spec.trim_matches('/').split('/').collect();
        if wanted.len() > actual.len() {
            continue;
        }
        for start in 0..=actual.len() - wanted.len() {
            let mut room = None;
            let mut matched = true;
            for (spec_segment, actual_segment) in wanted.iter().zip(&actual[start..]) {
                if spec_segment.starts_with('{') && spec_segment.ends_with('}') {
                    if *spec_segment == "{roomId}" || *spec_segment == "{room_id}" {
                        room = Some(
                            percent_decode_str(actual_segment)
                                .decode_utf8_lossy()
                                .into_owned(),
                        );
                    } else if *spec_segment == "{roomIdOrAlias}" {
                        // A bare room id is placement-routed like `{roomId}`;
                        // an alias stays with the home, which resolves it.
                        let value = percent_decode_str(actual_segment).decode_utf8_lossy();
                        if value.starts_with('!') {
                            room = Some(value.into_owned());
                        }
                    }
                } else if spec_segment != actual_segment {
                    matched = false;
                    break;
                }
            }
            if matched {
                return room;
            }
        }
    }
    None
}

fn stale_response(region: &str, fence: i64, placement: &str) -> http::Response<axum::body::Body> {
    let body = json!({
        "errcode": STALE_FENCE,
        "error": "Stale placement fence",
        "region": region,
        "fence": fence,
        "placement": placement,
    });
    let mut response = http::Response::new(axum::body::Body::from(body.to_string()));
    *response.status_mut() = StatusCode::CONFLICT;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Ok(value) = HeaderValue::from_str(region) {
        response.headers_mut().insert(REGION, value);
    }
    if let Ok(value) = HeaderValue::from_str(&fence.to_string()) {
        response.headers_mut().insert(FENCE, value);
    }
    response
}

fn header_i64(headers: &HeaderMap) -> Result<Option<i64>> {
    match headers.get(FENCE) {
        None => Ok(None),
        Some(value) => value
            .to_str()
            .ok()
            .and_then(|value| value.parse().ok())
            .map(Some)
            .ok_or_else(|| ApiError::invalid_param("invalid X-Shitpost-Fence")),
    }
}

pub(crate) struct AssertionTarget<'a> {
    room: &'a str,
    fence: i64,
    region: &'a str,
}

impl<'a> AssertionTarget<'a> {
    pub(crate) fn new(room: &'a str, fence: i64, region: &'a str) -> Self {
        Self {
            room,
            fence,
            region,
        }
    }
}

pub(crate) async fn assertion(
    ctx: &Ctx,
    session: &Session,
    target: AssertionTarget<'_>,
    method: &Method,
    uri: &str,
    body: &[u8],
) -> Result<String> {
    let signer = ctx
        .signer
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no internal signer"))?;
    let mut request_id = [0u8; 8];
    getrandom::fill(&mut request_id).expect("entropy");
    let now = shitpost_data::repo::auth::now_ms();
    let claims = Claims {
        v: 1,
        user: session.user_id.to_string(),
        device: session.device_id.as_ref().map(ToString::to_string),
        appservice: session.appservice_id.clone(),
        guest: session.is_guest,
        room: target.room.to_owned(),
        fence: target.fence,
        method: method.as_str().to_owned(),
        uri: uri.to_owned(),
        body: digest(method, uri, body),
        origin: ctx
            .cluster
            .as_ref()
            .map(|c| c.config().node_id().unwrap_or_default().to_owned())
            .unwrap_or_default(),
        dest_region: target.region.to_owned(),
        request_id: request_id.iter().map(|b| format!("{b:02x}")).collect(),
        iat: now,
        exp: now + TTL_MS,
    };
    let value =
        serde_json::to_value(&claims).map_err(|e| ApiError::internal_error(e.to_string()))?;
    let canonical: ruma::canonical_json::CanonicalJsonObject =
        serde_json::from_value(value).map_err(|e| ApiError::internal_error(e.to_string()))?;
    let payload = ruma::signatures::to_canonical_json_string_for_signing(&canonical)
        .map_err(|e| ApiError::internal_error(e.to_string()))?
        .into_bytes();
    let signature = signer
        .sign(&payload)
        .await
        .map_err(|e| ApiError::internal_error(e.to_string()))?;
    Ok(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(&payload),
        signature.signature
    ))
}

/// Fetch one room sync section from another placement.
pub(crate) async fn call_room_sync(
    ctx: &Ctx,
    region: &str,
    room_id: &str,
    fence: i64,
    user: &str,
    since: Option<&str>,
    full_state: bool,
) -> Result<serde_json::Value> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let base = cluster
        .region_urls()
        .get(region)
        .ok_or_else(|| ApiError::internal_error(format!("no url for region {region}")))?;
    let encode = |value: &str| {
        percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
    };
    let mut uri = format!(
        "/_internal/sync/room/{}?user_id={}&full_state={}",
        encode(room_id),
        encode(user),
        full_state
    );
    if let Some(since) = since {
        uri.push_str("&since=");
        uri.push_str(&encode(since));
    }
    let session = Session::user(
        user.parse().map_err(|_| ApiError::unknown_token(false))?,
        "".into(),
    );
    let assertion = assertion(
        ctx,
        &session,
        AssertionTarget {
            room: room_id,
            fence,
            region,
        },
        &Method::GET,
        &uri,
        &[],
    )
    .await?;
    let response = ctx
        .internal
        .get(format!("{}{}", base.trim_end_matches('/'), uri))
        .header(ASSERTION, assertion)
        .header(FENCE, fence.to_string())
        .header(REGION, cluster.self_region())
        .header(HOP, "1")
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("sync fan-in: {error}")))?;
    if !response.status().is_success() {
        return Err(ApiError::internal_error(format!(
            "sync fan-in {}: {}",
            response.status(),
            response.text().await.unwrap_or_default()
        )));
    }
    response
        .json()
        .await
        .map_err(|error| ApiError::internal_error(format!("sync fan-in JSON: {error}")))
}

/// Fetch a search section for one room from another placement.
pub(crate) async fn call_search_room(
    ctx: &Ctx,
    region: &str,
    room_id: &str,
    fence: i64,
    session: &Session,
    body: &[u8],
) -> Result<serde_json::Value> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let base = cluster
        .region_urls()
        .get(region)
        .ok_or_else(|| ApiError::internal_error(format!("no url for region {region}")))?;
    let encode = |value: &str| {
        percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
    };
    let uri = format!("/_internal/search/room/{}", encode(room_id));
    let assertion = assertion(
        ctx,
        session,
        AssertionTarget {
            room: room_id,
            fence,
            region,
        },
        &Method::POST,
        &uri,
        body,
    )
    .await?;
    let response = ctx
        .internal
        .post(format!("{}{}", base.trim_end_matches('/'), uri))
        .header(ASSERTION, assertion)
        .header(FENCE, fence.to_string())
        .header(REGION, cluster.self_region())
        .header(HOP, "1")
        .header(CONTENT_TYPE, "application/json")
        .body(body.to_vec())
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("search fan-in: {error}")))?;
    if !response.status().is_success() {
        return Err(ApiError::internal_error(format!(
            "search fan-in {}: {}",
            response.status(),
            response.text().await.unwrap_or_default()
        )));
    }
    response
        .json()
        .await
        .map_err(|error| ApiError::internal_error(format!("search fan-in JSON: {error}")))
}

/// Fetch push actions for one user from a room placement.
///
/// The directory serves the receiving endpoint; notification fan-in is not yet
/// wired to it, so keep it buildable until that caller lands.
#[allow(dead_code)]
pub(crate) async fn call_push_actions(
    ctx: &Ctx,
    region: &str,
    user_id: &str,
    session: &Session,
    since: i64,
) -> Result<serde_json::Value> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let base = cluster
        .region_urls()
        .get(region)
        .ok_or_else(|| ApiError::internal_error(format!("no url for region {region}")))?;
    let encoded =
        percent_encoding::utf8_percent_encode(user_id, percent_encoding::NON_ALPHANUMERIC);
    let uri = format!("/_internal/push_actions/{encoded}");
    let body = serde_json::to_vec(&serde_json::json!({"since": since}))
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let assertion = assertion(
        ctx,
        session,
        AssertionTarget::new(user_id, 0, region),
        &Method::POST,
        &uri,
        &body,
    )
    .await?;
    let response = ctx
        .internal
        .post(format!("{}{uri}", base.trim_end_matches('/')))
        .header(ASSERTION, assertion)
        .header(FENCE, "0")
        .header(REGION, cluster.self_region())
        .header(HOP, "1")
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("push fan-in: {error}")))?;
    if !response.status().is_success() {
        return Err(ApiError::internal_error(format!(
            "push fan-in {}: {}",
            response.status(),
            response.text().await.unwrap_or_default()
        )));
    }
    response
        .json()
        .await
        .map_err(|error| ApiError::internal_error(format!("push fan-in JSON: {error}")))
}

/// Seed one membership event into a member's home projection.
pub(crate) async fn call_seed_projection(
    ctx: &Ctx,
    region: &str,
    room_id: &str,
    fence: i64,
    user_id: &str,
    event: &serde_json::Value,
    stream_ordering: i64,
) -> Result<()> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let base = cluster
        .region_urls()
        .get(region)
        .ok_or_else(|| ApiError::internal_error(format!("no url for region {region}")))?;
    let session = Session::user(
        user_id
            .parse()
            .map_err(|_| ApiError::unknown_token(false))?,
        "".into(),
    );
    let encoded =
        percent_encoding::utf8_percent_encode(room_id, percent_encoding::NON_ALPHANUMERIC);
    let uri = format!("/_internal/projection/{encoded}");
    let body = serde_json::to_vec(&serde_json::json!({
        "event": event,
        "stream_ordering": stream_ordering,
        "region": cluster.self_region(),
    }))
    .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let assertion = assertion(
        ctx,
        &session,
        AssertionTarget::new(room_id, fence, region),
        &Method::POST,
        &uri,
        &body,
    )
    .await?;
    let response = ctx
        .internal
        .post(format!("{}{uri}", base.trim_end_matches('/')))
        .header(ASSERTION, assertion)
        .header(FENCE, fence.to_string())
        .header(REGION, cluster.self_region())
        .header(HOP, "1")
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("projection seed: {error}")))?;
    if !response.status().is_success() {
        return Err(ApiError::internal_error(format!(
            "projection seed {}: {}",
            response.status(),
            response.text().await.unwrap_or_default()
        )));
    }
    Ok(())
}

/// Fetch wakeup positions for one room from its placement. Returns the newest
/// position, if any.
pub(crate) async fn call_wakeups(
    ctx: &Ctx,
    region: &str,
    room_id: &str,
    fence: i64,
    user: &str,
    after: i64,
) -> Result<Option<i64>> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let base = cluster
        .region_urls()
        .get(region)
        .ok_or_else(|| ApiError::internal_error(format!("no url for region {region}")))?;
    let encode = |value: &str| {
        percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
    };
    let uri = format!(
        "/_internal/wakeups/{}?user_id={}&after={after}",
        encode(room_id),
        encode(user)
    );
    let session = Session::user(
        user.parse().map_err(|_| ApiError::unknown_token(false))?,
        "".into(),
    );
    let assertion = assertion(
        ctx,
        &session,
        AssertionTarget {
            room: room_id,
            fence,
            region,
        },
        &Method::GET,
        &uri,
        &[],
    )
    .await?;
    let response = ctx
        .internal
        .get(format!("{}{}", base.trim_end_matches('/'), uri))
        .header(ASSERTION, assertion)
        .header(FENCE, fence.to_string())
        .header(REGION, cluster.self_region())
        .header(HOP, "1")
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("wakeup fan-in: {error}")))?;
    if !response.status().is_success() {
        return Err(ApiError::internal_error(format!(
            "wakeup fan-in {}",
            response.status()
        )));
    }
    let value: serde_json::Value = response
        .json()
        .await
        .map_err(|error| ApiError::internal_error(format!("wakeup fan-in JSON: {error}")))?;
    Ok(value["last"].as_i64())
}

/// Fetch projection rows for one room after a position.
pub(crate) async fn call_projection(
    ctx: &Ctx,
    region: &str,
    room_id: &str,
    fence: i64,
    user: &str,
    after: i64,
) -> Result<Vec<(i64, i64, String)>> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let base = cluster
        .region_urls()
        .get(region)
        .ok_or_else(|| ApiError::internal_error(format!("no url for region {region}")))?;
    let encode = |value: &str| {
        percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
    };
    let uri = format!(
        "/_internal/projection/{}?user_id={}&after={after}",
        encode(room_id),
        encode(user)
    );
    let session = Session::user(
        user.parse().map_err(|_| ApiError::unknown_token(false))?,
        "".into(),
    );
    let assertion = assertion(
        ctx,
        &session,
        AssertionTarget {
            room: room_id,
            fence,
            region,
        },
        &Method::GET,
        &uri,
        &[],
    )
    .await?;
    let response = ctx
        .internal
        .get(format!("{}{}", base.trim_end_matches('/'), uri))
        .header(ASSERTION, assertion)
        .header(FENCE, fence.to_string())
        .header(REGION, cluster.self_region())
        .header(HOP, "1")
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("projection fan-in: {error}")))?;
    if !response.status().is_success() {
        return Err(ApiError::internal_error(format!(
            "projection fan-in {}",
            response.status()
        )));
    }
    let value: serde_json::Value = response
        .json()
        .await
        .map_err(|error| ApiError::internal_error(format!("projection fan-in JSON: {error}")))?;
    let mut rows = Vec::new();
    for row in value["rows"].as_array().into_iter().flatten() {
        let (Some(position), Some(ordering), Some(json)) =
            (row[0].as_i64(), row[1].as_i64(), row[2].as_str())
        else {
            continue;
        };
        rows.push((position, ordering, json.to_owned()));
    }
    Ok(rows)
}

fn user_uri(path: &str, user: &str) -> String {
    let encode = |value: &str| {
        percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
    };
    format!("{path}{}", encode(user))
}

async fn user_assertion(
    ctx: &Ctx,
    user: &str,
    fence: i64,
    region: &str,
    method: &Method,
    uri: &str,
    body: &[u8],
) -> Result<String> {
    let session = Session::user(
        user.parse().map_err(|_| ApiError::unknown_token(false))?,
        "".into(),
    );
    assertion(
        ctx,
        &session,
        AssertionTarget {
            room: user,
            fence,
            region,
        },
        method,
        uri,
        body,
    )
    .await
}

pub(crate) async fn call_snapshot(
    ctx: &Ctx,
    region: &str,
    user: &str,
    fence: i64,
    table: &str,
    after: &str,
    limit: u64,
) -> Result<serde_json::Value> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let base = cluster
        .region_urls()
        .get(region)
        .ok_or_else(|| ApiError::internal_error(format!("no url for region {region}")))?;
    let body = serde_json::to_vec(&json!({
        "table": table,
        "after": after,
        "limit": limit
    }))
    .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let mut uri = user_uri("/_internal/users/", user);
    uri.push_str("/snapshot");
    let assertion = user_assertion(ctx, user, fence, region, &Method::POST, &uri, &body).await?;
    let response = ctx
        .internal
        .post(format!("{}{}", base.trim_end_matches('/'), uri))
        .header(ASSERTION, assertion)
        .header(CONTENT_TYPE, "application/json")
        .header(FENCE, fence.to_string())
        .header(REGION, cluster.self_region())
        .header(HOP, "1")
        .body(body)
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("snapshot: {error}")))?;
    if !response.status().is_success() {
        return Err(ApiError::internal_error(format!(
            "snapshot {}",
            response.status()
        )));
    }
    response
        .json()
        .await
        .map_err(|error| ApiError::internal_error(format!("snapshot JSON: {error}")))
}

pub(crate) async fn call_delete_user(
    ctx: &Ctx,
    region: &str,
    user: &str,
    fence: i64,
) -> Result<()> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let base = cluster
        .region_urls()
        .get(region)
        .ok_or_else(|| ApiError::internal_error(format!("no url for region {region}")))?;
    let uri = user_uri("/_internal/users/", user) + "/delete";
    let assertion = user_assertion(ctx, user, fence, region, &Method::POST, &uri, &[]).await?;
    let response = ctx
        .internal
        .post(format!("{}{}", base.trim_end_matches('/'), uri))
        .header(ASSERTION, assertion)
        .header(FENCE, fence.to_string())
        .header(REGION, cluster.self_region())
        .header(HOP, "1")
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("delete user: {error}")))?;
    if !response.status().is_success() {
        return Err(ApiError::internal_error(format!(
            "delete user {}",
            response.status()
        )));
    }
    Ok(())
}

pub(crate) async fn call_replay(ctx: &Ctx, region: &str, user: &str, fence: i64) -> Result<u64> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let base = cluster
        .region_urls()
        .get(region)
        .ok_or_else(|| ApiError::internal_error(format!("no url for region {region}")))?;
    let uri = user_uri("/_internal/users/", user) + "/replay";
    let assertion = user_assertion(ctx, user, fence, region, &Method::POST, &uri, &[]).await?;
    let response = ctx
        .internal
        .post(format!("{}{}", base.trim_end_matches('/'), uri))
        .header(ASSERTION, assertion)
        .header(FENCE, fence.to_string())
        .header(REGION, cluster.self_region())
        .header(HOP, "1")
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("replay: {error}")))?;
    if !response.status().is_success() {
        return Err(ApiError::internal_error(format!(
            "replay {}",
            response.status()
        )));
    }
    let value: serde_json::Value = response
        .json()
        .await
        .map_err(|error| ApiError::internal_error(format!("replay JSON: {error}")))?;
    Ok(value["replayed"].as_u64().unwrap_or(0))
}

pub(crate) async fn call_queue(
    ctx: &Ctx,
    region: &str,
    user: &str,
    fence: i64,
    limit: u64,
) -> Result<serde_json::Value> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let base = cluster
        .region_urls()
        .get(region)
        .ok_or_else(|| ApiError::internal_error(format!("no url for region {region}")))?;
    let mut uri = user_uri("/_internal/users/", user);
    uri.push_str(&format!("/queue?limit={limit}"));
    let assertion = user_assertion(ctx, user, fence, region, &Method::GET, &uri, &[]).await?;
    let response = ctx
        .internal
        .get(format!("{}{}", base.trim_end_matches('/'), uri))
        .header(ASSERTION, assertion)
        .header(FENCE, fence.to_string())
        .header(REGION, cluster.self_region())
        .header(HOP, "1")
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("queue: {error}")))?;
    if !response.status().is_success() {
        return Err(ApiError::internal_error(format!(
            "queue {}",
            response.status()
        )));
    }
    response
        .json()
        .await
        .map_err(|error| ApiError::internal_error(format!("queue JSON: {error}")))
}

pub(crate) async fn ack_queue(
    ctx: &Ctx,
    region: &str,
    user: &str,
    fence: i64,
    through: i64,
) -> Result<()> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let base = cluster
        .region_urls()
        .get(region)
        .ok_or_else(|| ApiError::internal_error(format!("no url for region {region}")))?;
    let uri = format!("{} /queue/ack", user_uri("/_internal/users/", user)).replace(' ', "");
    let body = serde_json::to_vec(&serde_json::json!({"through": through}))
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let assertion = user_assertion(ctx, user, fence, region, &Method::POST, &uri, &body).await?;
    let response = ctx
        .internal
        .post(format!("{}{}", base.trim_end_matches('/'), uri))
        .header(ASSERTION, assertion)
        .header(FENCE, fence.to_string())
        .header(REGION, cluster.self_region())
        .header(HOP, "1")
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("ack: {error}")))?;
    if !response.status().is_success() {
        return Err(ApiError::internal_error(format!(
            "ack {}",
            response.status()
        )));
    }
    Ok(())
}

/// Validate an assertion-bearing request and build its session.
pub async fn session(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Option<Session>> {
    let Some(value) = request.headers().get(ASSERTION) else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| ApiError::unknown_token(false))?;
    let (payload, signature) = value
        .split_once('.')
        .ok_or_else(|| ApiError::unknown_token(false))?;
    let payload = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| ApiError::unknown_token(false))?;
    let value: Value =
        serde_json::from_slice(&payload).map_err(|_| ApiError::unknown_token(false))?;
    let canonical: ruma::canonical_json::CanonicalJsonObject =
        serde_json::from_value(value.clone()).map_err(|_| ApiError::unknown_token(false))?;
    let signed = ruma::signatures::to_canonical_json_string_for_signing(&canonical)
        .map_err(|_| ApiError::unknown_token(false))?
        .into_bytes();
    let claims: Claims =
        serde_json::from_value(value).map_err(|_| ApiError::unknown_token(false))?;
    let now = shitpost_data::repo::auth::now_ms();
    if claims.v != 1 || claims.exp < now - 5_000 || claims.iat > now + 5_000 {
        return Err(ApiError::unknown_token(false));
    }
    if claims.dest_region
        != ctx
            .cluster
            .as_ref()
            .map(|c| c.self_region().to_owned())
            .unwrap_or_default()
    {
        return Err(ApiError::unknown_token(false));
    }
    let signer = ctx
        .signer
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no internal signer"))?;
    let public = signer
        .public_key()
        .await
        .map_err(|e| ApiError::internal_error(e.to_string()))?;
    shitpost_cluster::signer::verify_signature(&public, &signed, signature)
        .map_err(|_| ApiError::unknown_token(false))?;

    let uri = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    if claims.method != request.method().as_str() || claims.uri != uri {
        return Err(ApiError::unknown_token(false));
    }
    if claims.body != digest(request.method(), uri, request.body()) {
        return Err(ApiError::unknown_token(false));
    }
    if let Some(room_id) = room_from_request_path(request.uri().path()) {
        if room_id != claims.room {
            return Err(ApiError::unknown_token(false));
        }
        if let Some(cluster) = &ctx.cluster {
            match cluster.directory().get_room(&room_id).await {
                Ok(Some(placement)) if claims.fence < placement.fence => {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        ruma::api::error::ErrorKind::Unknown,
                        "stale placement fence",
                    ));
                }
                Ok(_) => {}
                Err(error) if read_request(request.method()) => {
                    // Quorum loss also prevents placement CAS writes. The
                    // edge's signed fence is therefore safe to serve from its
                    // bounded stale cache instead of failing the whole hop.
                    tracing::warn!(%error, %room_id, "placement directory unavailable; using asserted fence");
                }
                Err(error) => {
                    return Err(ApiError::internal_error(error.to_string()));
                }
            }
        }
    }
    Ok(Some(Session {
        user_id: claims
            .user
            .parse()
            .map_err(|_| ApiError::unknown_token(false))?,
        device_id: claims.device.map(|d| d.into()),
        appservice_id: claims.appservice,
        is_guest: claims.guest,
    }))
}

fn room_from_request_path(path: &str) -> Option<String> {
    let segments: Vec<&str> = path.split('/').collect();
    for (index, segment) in segments.iter().enumerate() {
        let skip = match *segment {
            "rooms" | "wakeups" | "projection" | "room-import" => 1,
            "sync" | "search" if segments.get(index + 1) == Some(&"room") => 2,
            _ => continue,
        };
        let raw = *segments.get(index + skip)?;
        if !raw.is_empty() {
            return Some(percent_decode_str(raw).decode_utf8_lossy().into_owned());
        }
    }
    None
}

fn hop_name(name: &http::HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
    )
}

fn read_request(method: &Method) -> bool {
    matches!(method, &Method::GET | &Method::HEAD)
}

fn forward_headers(headers: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        if !hop_name(name) && name != AUTHORIZATION && name != ASSERTION {
            out.append(name.clone(), value.clone());
        }
    }
    out
}

/// Forward a room-scoped request to its placement, or leave it local.
pub async fn maybe_forward(
    ctx: &Ctx,
    endpoint: &GeneratedEndpoint,
    request: &HttpRequest<Bytes>,
) -> Result<Option<http::Response<axum::body::Body>>> {
    let Some(cluster) = &ctx.cluster else {
        return Ok(None);
    };
    if !room_operation(endpoint) {
        return Ok(None);
    }
    let Some(room_id) = room_from_endpoint(endpoint, request.uri().path()) else {
        return Ok(None);
    };
    let observed = header_i64(request.headers())?;
    let fresh = request
        .headers()
        .get(HOP)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u8>().ok())
        .unwrap_or(0)
        == 0;
    let read = read_request(request.method());
    let placement = match cluster.ensure_room(&room_id).await {
        Ok(placement) => placement,
        Err(error)
            if read
                && request
                    .headers()
                    .get(REGION)
                    .and_then(|value| value.to_str().ok())
                    == Some(cluster.self_region()) =>
        {
            tracing::warn!(%error, %room_id, "placement lookup unavailable; using edge region and fence");
            return Ok(None);
        }
        Err(error) if read && !fresh && request.headers().contains_key(ASSERTION) => {
            // The edge already chose this region from its stale cache. Let
            // `internal::session` authenticate the assertion and its fence;
            // placement CAS is closed while the directory has no quorum.
            tracing::warn!(%error, %room_id, "placement lookup unavailable on internal hop");
            return Ok(None);
        }
        Err(error) => return Err(ApiError::internal_error(error.to_string())),
    };

    if fresh {
        if placement.region == cluster.self_region() {
            return Ok(None);
        }
    } else {
        if let Some(fence) = observed
            && fence < placement.fence
        {
            return Ok(Some(stale_response(
                &placement.region,
                placement.fence,
                &placement.region,
            )));
        }
        if placement.region != cluster.self_region() {
            let mut response = http::Response::new(axum::body::Body::from(
                json!({"errcode":"org.shitpost.hop_loop","error":"Second hop repeated"})
                    .to_string(),
            ));
            *response.status_mut() = StatusCode::LOOP_DETECTED;
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            return Ok(Some(response));
        }
        return Ok(None);
    }

    let session = login::authenticate(ctx, request).await?;
    let safe = matches!(
        request.method(),
        &Method::GET | &Method::HEAD | &Method::OPTIONS | &Method::PUT | &Method::DELETE
    ) || endpoint
        .spec_paths
        .iter()
        .any(|p| p.contains("{txnId}") || p.contains("{txn_id}"));

    let mut placement = placement;
    for attempt in 0..=1 {
        let uri = forward_uri(request.uri());
        let assertion = assertion(
            ctx,
            &session,
            AssertionTarget {
                room: &room_id,
                fence: placement.fence,
                region: &placement.region,
            },
            request.method(),
            &uri,
            request.body(),
        )
        .await?;
        let base = cluster
            .region_urls()
            .get(&placement.region)
            .ok_or_else(|| ApiError::internal_error("unknown region"))?;
        let url = format!("{}{}", base.trim_end_matches('/'), uri);
        let mut headers = forward_headers(request.headers());
        headers.insert(
            ASSERTION,
            HeaderValue::from_str(&assertion)
                .map_err(|e| ApiError::internal_error(e.to_string()))?,
        );
        headers.insert(HOP, HeaderValue::from_static("1"));
        headers.insert(
            FENCE,
            HeaderValue::from_str(&placement.fence.to_string())
                .map_err(|e| ApiError::internal_error(e.to_string()))?,
        );
        if !headers.contains_key(ORIGIN_NODE)
            && let Some(node) = cluster.config().node_id()
            && let Ok(value) = HeaderValue::from_str(node)
        {
            headers.insert(ORIGIN_NODE, value);
        }
        let response = ctx
            .internal
            .request(request.method().clone(), &url)
            .headers(headers)
            .body(reqwest::Body::from(request.body().clone()))
            .send()
            .await
            .map_err(|e| ApiError::internal_error(format!("second hop: {e}")))?;
        if response.status() == StatusCode::CONFLICT {
            if attempt == 0
                && safe
                && let Some(next) = cluster
                    .directory()
                    .get_room(&room_id)
                    .await
                    .map_err(|e| ApiError::internal_error(e.to_string()))?
                && next.fence > placement.fence
            {
                placement = next;
                continue;
            }
            let mut out = http::Response::new(axum::body::Body::from(
                json!({"errcode":"M_UNKNOWN","error":"Placement moved"}).to_string(),
            ));
            *out.status_mut() = StatusCode::BAD_GATEWAY;
            out.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            return Ok(Some(out));
        }
        let status = response.status();
        let headers: Vec<_> = response
            .headers()
            .iter()
            .filter(|(name, _)| !hop_name(name))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        let mut out = http::Response::new(axum::body::Body::from_stream(response.bytes_stream()));
        *out.status_mut() = status;
        for (name, value) in headers {
            out.headers_mut().append(name, value);
        }
        return Ok(Some(out));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use shitpost_cluster::directory::Directory as _;
    use shitpost_cluster::{Cluster, MemoryDirectory, PlacementKind, PlacementState};
    use shitpost_core::Config;
    use shitpost_core::cluster::{SignerConfig, SignerKind};
    use shitpost_core::config::ClusterConfig;
    use shitpost_data::sea_orm::ConnectionTrait;

    #[test]
    fn outage_fallback_only_serves_reads() {
        assert!(read_request(&Method::GET));
        assert!(read_request(&Method::HEAD));
        assert!(!read_request(&Method::PUT));
        assert!(!read_request(&Method::POST));
        assert!(!read_request(&Method::DELETE));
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

    async fn test_db() -> shitpost_data::sea_orm::DatabaseConnection {
        use shitpost_data::sea_orm::{ConnectOptions, Database};
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.unwrap();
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
            include_str!("../../shitpost-data/src/migrations/3000_state_dags.sql"),
            include_str!("../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
        ] {
            for statement in split_sql(file) {
                db.execute_unprepared(&statement).await.unwrap();
            }
        }
        db
    }

    async fn test_ctx(dir: std::sync::Arc<MemoryDirectory>) -> Ctx {
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        let key = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
        let path = std::env::temp_dir().join(format!(
            "assertion-key-{}-{}.pem",
            std::process::id(),
            shitpost_data::repo::auth::now_ms()
        ));
        std::fs::write(
            &path,
            key.to_pkcs8_pem(Default::default()).unwrap().as_bytes(),
        )
        .unwrap();
        let cluster_config = ClusterConfig {
            region: Some("a".into()),
            node_id: Some("n1".into()),
            region_urls: [("a".into(), "http://a.invalid".into())].into(),
            ..Default::default()
        };
        let cluster = Cluster::from_directory(cluster_config.clone(), dir);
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
        let config = Config {
            public_base_url: None,
            cluster: cluster_config,
            ldap: shitpost_core::config::LdapConfig::default(),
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
                enable_registration_without_verification: true,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: std::time::Duration::from_secs(86400),
            },
            turn: Box::new(shitpost_core::config::TurnConfig::default()),
            ephemeral: shitpost_core::config::EphemeralConfig {
                typing_timeout: std::time::Duration::from_secs(120),
                presence_timeout: std::time::Duration::from_secs(60),
            },

            ..Default::default()
        };
        let database = test_db().await;
        Ctx {
            objects: std::sync::Arc::new(crate::media::store::LocalStore::new(
                config.media.media_store_path.clone(),
            )),
            config: Box::new(config),
            database,
            temp: shitpost_ephemeral::Temp::connect(None).await.unwrap(),
            notify: shitpost_ephemeral::Notify::connect(None).await.unwrap(),
            cache: shitpost_ephemeral::Cache::connect(None).await.unwrap(),
            http: reqwest::Client::new(),
            internal: reqwest::Client::new(),
            cluster: Some(cluster),
            signer: Some(signer),
        }
    }

    #[tokio::test]
    async fn assertion_round_trips_and_binds_the_request() {
        let dir = std::sync::Arc::new(MemoryDirectory::default());
        dir.create_room("!r:example.org", "a").await.unwrap();
        let ctx = test_ctx(dir.clone()).await;
        let user: ruma::OwnedUserId = "@alice:example.org".try_into().unwrap();
        let user_session = Session::user(user.clone(), "DEV".into());
        let method = Method::POST;
        let uri = "/_matrix/client/v3/rooms/%21r%3Aexample.org/send/m.room.message/t1";
        let body = Bytes::from_static(b"{\"body\":\"x\"}");
        let header = assertion(
            &ctx,
            &user_session,
            AssertionTarget {
                room: "!r:example.org",
                fence: 1,
                region: "a",
            },
            &method,
            uri,
            &body,
        )
        .await
        .unwrap();
        let request = HttpRequest::builder()
            .method(method)
            .uri(uri)
            .header(ASSERTION, header)
            .body(body.clone())
            .unwrap();
        let verified = super::session(&ctx, &request).await.unwrap().unwrap();
        assert_eq!(verified.user_id, user);
        assert_eq!(
            verified.device_id.as_deref().map(AsRef::as_ref),
            Some("DEV")
        );

        let tampered = HttpRequest::builder()
            .method(Method::POST)
            .uri(uri)
            .header(ASSERTION, request.headers()[ASSERTION].to_owned())
            .body(Bytes::from_static(b"{\"body\":\"y\"}"))
            .unwrap();
        assert!(super::session(&ctx, &tampered).await.is_err());
        let _ = (PlacementKind::Room, PlacementState::Settled);
    }
    async fn upstream() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = axum::Router::new().fallback(move |request: axum::extract::Request| {
            let count = count.clone();
            async move {
                count.fetch_add(1, Ordering::SeqCst);
                let (parts, body) = request.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                json!({
                    "assertion": parts.headers.get(ASSERTION).and_then(|v| v.to_str().ok()),
                    "authorization": parts.headers.get("authorization").and_then(|v| v.to_str().ok()),
                    "hop": parts.headers.get(HOP).and_then(|v| v.to_str().ok()),
                    "fence": parts.headers.get(FENCE).and_then(|v| v.to_str().ok()),
                    "query": parts.uri.query(),
                    "body": String::from_utf8_lossy(&body),
                }).to_string()
            }
        });
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (format!("http://{address}"), hits)
    }

    fn endpoint() -> GeneratedEndpoint {
        GeneratedEndpoint::new(
            &["room_send"],
            &["sendMessage"],
            "PUT",
            &["/rooms/{roomId}/send/{eventType}/{txnId}"],
            "/_matrix/client/v3/rooms/{roomId}/send/{eventType}/{txnId}",
            true,
        )
    }

    #[tokio::test]
    async fn second_hop_forwards_assertion_without_bearer_and_retries_stale() {
        use std::sync::atomic::Ordering;
        let dir = std::sync::Arc::new(MemoryDirectory::default());
        let mut ctx = test_ctx(dir.clone()).await;
        shitpost_data::repo::accounts::register_user(
            &ctx.database,
            "@alice:example.org",
            None,
            false,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        shitpost_data::repo::auth::add_access_token_to_user(
            &ctx.database,
            "@alice:example.org",
            "tok",
            Some("DEV"),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let (url, hits) = upstream().await;
        let mut cluster_config = ctx.cluster.as_ref().unwrap().config().clone();
        cluster_config.region_urls.insert("b".into(), url);
        ctx.cluster = Some(Cluster::from_directory(cluster_config, dir.clone()));
        dir.create_room("!r:example.org", "b").await.unwrap();

        let uri = "/_matrix/client/v3/rooms/%21r%3Aexample.org/send/m.room.message/t1?foo=1&access_token=tok";
        assert!(room_operation(&endpoint()));
        assert_eq!(
            room_from_endpoint(&endpoint(), uri.split('?').next().unwrap()).as_deref(),
            Some("!r:example.org")
        );
        let request = HttpRequest::builder()
            .method(Method::PUT)
            .uri(uri)
            .header(AUTHORIZATION, "Bearer tok")
            .header(FENCE, "1")
            .body(Bytes::from_static(b"{\"body\":\"x\"}"))
            .unwrap();
        let response = maybe_forward(&ctx, &endpoint(), &request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let seen: Value = serde_json::from_slice(&body).unwrap();
        assert!(seen["assertion"].as_str().unwrap().contains('.'));
        assert!(seen["authorization"].is_null());
        assert_eq!(seen["hop"], "1");
        assert_eq!(seen["fence"], "1");
        assert_eq!(seen["body"], "{\"body\":\"x\"}");
        assert_eq!(seen["query"], "foo=1");

        ctx.cluster
            .as_ref()
            .unwrap()
            .update_room("!r:example.org", 1, "b", PlacementState::Moving)
            .await
            .unwrap();
        let request = HttpRequest::builder()
            .method(Method::PUT)
            .uri(uri)
            .header(AUTHORIZATION, "Bearer tok")
            .header(FENCE, "1")
            .body(Bytes::from_static(b"{\"body\":\"x\"}"))
            .unwrap();
        // Home repairs the stale fence and forwards to the current placement.
        let response = maybe_forward(&ctx, &endpoint(), &request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let seen: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(seen["fence"], "2");

        // A placement-side replay gets the private 409 with the current row.
        let request = HttpRequest::builder()
            .method(Method::PUT)
            .uri(uri)
            .header(AUTHORIZATION, "Bearer tok")
            .header(FENCE, "1")
            .header(HOP, "1")
            .body(Bytes::from_static(b"{\"body\":\"x\"}"))
            .unwrap();
        let response = maybe_forward(&ctx, &endpoint(), &request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(response.headers()[FENCE], "2");
        assert_eq!(response.headers()[REGION], "b");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    async fn token_ctx(dir: std::sync::Arc<MemoryDirectory>) -> Ctx {
        let ctx = test_ctx(dir).await;
        shitpost_data::repo::accounts::register_user(
            &ctx.database,
            "@alice:example.org",
            None,
            false,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        shitpost_data::repo::auth::add_access_token_to_user(
            &ctx.database,
            "@alice:example.org",
            "tok",
            Some("DEV"),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        ctx
    }

    #[tokio::test]
    async fn edge_hop_zero_still_forwards_to_placement() {
        use std::sync::atomic::Ordering;
        let dir = std::sync::Arc::new(MemoryDirectory::default());
        let mut ctx = token_ctx(dir.clone()).await;
        let (url, hits) = upstream().await;
        let mut cluster_config = ctx.cluster.as_ref().unwrap().config().clone();
        cluster_config.region_urls.insert("b".into(), url);
        ctx.cluster = Some(Cluster::from_directory(cluster_config, dir.clone()));
        dir.create_room("!r:example.org", "b").await.unwrap();

        let uri = "/_matrix/client/v3/rooms/%21r%3Aexample.org/send/m.room.message/t1";
        let request = HttpRequest::builder()
            .method(Method::PUT)
            .uri(uri)
            .header(AUTHORIZATION, "Bearer tok")
            .header(HOP, "0")
            .body(Bytes::from_static(b"{\"body\":\"x\"}"))
            .unwrap();
        let response = maybe_forward(&ctx, &endpoint(), &request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let seen: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(seen["hop"], "1");
        assert_eq!(seen["fence"], "1");

        // An edge-fresh request with a stale fence is repaired, not rejected.
        dir.update_placement(
            PlacementKind::Room,
            "!r:example.org",
            1,
            "b",
            PlacementState::Moving,
        )
        .await
        .unwrap();
        let request = HttpRequest::builder()
            .method(Method::PUT)
            .uri(uri)
            .header(AUTHORIZATION, "Bearer tok")
            .header(HOP, "0")
            .header(FENCE, "1")
            .body(Bytes::from_static(b"{\"body\":\"x\"}"))
            .unwrap();
        let response = maybe_forward(&ctx, &endpoint(), &request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let seen: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(seen["fence"], "2");
    }

    #[test]
    fn fence_path_extraction_covers_internal_routes() {
        for path in [
            "/_matrix/client/v3/rooms/%21r%3Aexample.org/send/m.room.message/t1",
            "/_internal/sync/room/%21r%3Aexample.org",
            "/_internal/search/room/%21r%3Aexample.org",
            "/_internal/wakeups/%21r%3Aexample.org",
            "/_internal/projection/%21r%3Aexample.org",
            "/_internal/room-import/%21r%3Aexample.org",
        ] {
            assert_eq!(
                room_from_request_path(path).as_deref(),
                Some("!r:example.org"),
                "{path}"
            );
        }
        assert_eq!(
            room_from_request_path("/_internal/users/%40alice%3Aexample.org/snapshot"),
            None
        );
    }

    #[tokio::test]
    async fn internal_fence_checks_run_on_placement_paths() {
        let dir = std::sync::Arc::new(MemoryDirectory::default());
        let ctx = token_ctx(dir.clone()).await;
        dir.create_room("!r:example.org", "a").await.unwrap();
        dir.update_placement(
            PlacementKind::Room,
            "!r:example.org",
            1,
            "a",
            PlacementState::Settled,
        )
        .await
        .unwrap();

        let user: ruma::OwnedUserId = "@alice:example.org".try_into().unwrap();
        let session = Session::user(user, "DEV".into());
        let uri = "/_internal/wakeups/%21r%3Aexample.org?user_id=%40alice%3Aexample.org&after=0";
        let header = assertion(
            &ctx,
            &session,
            AssertionTarget {
                room: "!r:example.org",
                fence: 1,
                region: "a",
            },
            &Method::GET,
            uri,
            &[],
        )
        .await
        .unwrap();
        let request = HttpRequest::builder()
            .method(Method::GET)
            .uri(uri)
            .header(ASSERTION, header)
            .body(Bytes::new())
            .unwrap();
        let error = super::session(&ctx, &request).await.unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::CONFLICT);
    }
}
