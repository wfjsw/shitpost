//! `dehydrated_device` — MSC3814 dehydrated devices.
//!
//! PUT stores the user's one dehydrated device and its keys, GET reports the
//! metadata, the events endpoint pages its to-device backlog without deleting
//! it, and DELETE removes everything. The device is an ordinary
//! `hidden = false` device row (the wildcard to-device fan-out must see it) and
//! the keys live in the normal `e2e_*` tables; this module only owns the
//! `device_data` row and the composition.
//!
//! DELETE and PUT are deliberately UIA-free, unlike `deleteDevice(s)`.

use axum::response::Response;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode};
use ruma::api::client::dehydrated_device::{
    DehydratedDeviceData, delete_dehydrated_device, get_dehydrated_device as get_dehydrated,
    get_events, put_dehydrated_device,
};
use ruma::api::{IncomingRequest, IncomingRequestExt, OutgoingResponseExt};
use ruma::serde::Raw;
use ruma::{OwnedDeviceId, OwnedOneTimeKeyId};
use serde_json::{Value as JsonValue, json, value::to_raw_value};
use shitpost_core::types::JsonDict;
use shitpost_core::{ApiError, Result};
use shitpost_data::repo::{
    auth::now_ms, dehydrated_devices as dehydrated_repo, devices, keys as keys_repo, to_device,
};
use shitpost_data::sea_orm::TransactionTrait;

use crate::Ctx;

/// Batched event read size. The response carries `next_batch` only while a
/// further batch exists.
const EVENTS_BATCH: u64 = 100;

/// `limit` query parameter: default [`EVENTS_BATCH`], integer-shaped.
fn limit_param(raw: Option<String>) -> Result<u64> {
    match raw {
        None => Ok(EVENTS_BATCH),
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| ApiError::invalid_param("limit must be an integer")),
    }
}

/// Percent-decode one path segment (ruma's path arguments must be decoded).
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// First value of a query parameter, percent-decoded.
fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    query?.split('&').find_map(|pair| {
        let mut parts = pair.splitn(2, '=');
        let key = parts.next()?;
        let value = parts.next().unwrap_or("");
        (percent_decode(key) == name).then(|| percent_decode(value))
    })
}

fn db_error(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    match &error {
        shitpost_data::sea_orm::DbErr::RecordNotFound(message) => {
            ApiError::not_found(message.clone())
        }
        shitpost_data::sea_orm::DbErr::Custom(message)
            if message.contains("already taken by a non-hidden device")
                || message.contains("The device ID is in use") =>
        {
            ApiError::invalid_param(message.clone())
        }
        other => ApiError::internal_error(other.to_string()),
    }
}

fn json_dict(value: &JsonValue) -> Result<JsonDict> {
    value
        .as_object()
        .cloned()
        .ok_or_else(|| ApiError::bad_json("expected a JSON object"))
}

/// `400 M_INVALID_SIGNATURE` (ruma has no `ErrorKind` for it).
fn invalid_signature(message: impl Into<String>) -> ApiError {
    ApiError(ruma::api::error::Error::new(
        StatusCode::BAD_REQUEST,
        ruma::api::error::ErrorBody::Json(json!({
            "errcode": "M_INVALID_SIGNATURE",
            "error": message.into(),
        })),
    ))
}

fn ruma_response<T: ruma::api::OutgoingResponse>(response: T) -> Result<Response> {
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// Parse one `device_data` object and validate its algorithm-tagged shape.
///
/// The settled `m.dehydration.v1.olm` and `m.dehydration.v2` algorithm names
/// are normalised onto the unstable spellings ruma's enum knows before
/// validation.
fn parse_device_data<T>(raw: &Raw<T>) -> Result<JsonValue> {
    let mut value: JsonValue = raw
        .deserialize_as()
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    if let Some(object) = value.as_object_mut() {
        let unstable = match object.get("algorithm").and_then(JsonValue::as_str) {
            Some("m.dehydration.v1.olm") => Some("org.matrix.msc3814.v1.olm"),
            Some("m.dehydration.v2") => Some("org.matrix.msc3814.v2"),
            _ => None,
        };
        if let Some(unstable) = unstable {
            object.insert(
                "algorithm".to_owned(),
                JsonValue::String(unstable.to_owned()),
            );
        }
    }
    let _: DehydratedDeviceData = serde_json::from_value(value.clone())
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    Ok(value)
}

/// The dehydrated-device endpoints are hidden when the feature is off for
/// this user (global switch + per-user override).
async fn ensure_enabled(ctx: &Ctx, user_id: &str) -> Result<()> {
    if !crate::experimental_features::enabled(
        &ctx.database,
        user_id,
        "org.matrix.msc3814",
        ctx.config.dehydrated_devices_enabled,
    )
    .await?
    {
        return Err(ApiError::not_found("Dehydrated devices are disabled"));
    }
    Ok(())
}

/// The public Curve25519 identity key must be the device id, unpadded Base64.
fn check_device_id_is_identity_key(device_id: &str) -> Result<()> {
    // `Base64::parse` also accepts padded input; MSC3814 requires the unpadded
    // form (43 characters for a 32-byte key).
    if device_id.contains('=')
        || !device_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
    {
        return Err(ApiError::invalid_param("device_id must be unpadded Base64"));
    }
    let key: ruma::serde::Base64 = ruma::serde::Base64::parse(device_id)
        .map_err(|_| ApiError::invalid_param("device_id must be unpadded Base64"))?;
    if key.as_bytes().len() != 32 {
        return Err(ApiError::invalid_param(
            "device_id must be a 32-byte Curve25519 public key",
        ));
    }
    Ok(())
}

/// Validate the uploaded device keys and mark them `dehydrated: true`.
///
/// The flag is not part of ruma's `DeviceKeys`, so the object is handled as
/// JSON and only shape-checked here; the client's cross-signature covers the
/// object as uploaded.
async fn check_device_keys(
    ctx: &Ctx,
    user_id: &ruma::UserId,
    device_id: &str,
    value: JsonValue,
) -> Result<JsonDict> {
    let mut keys = json_dict(&value)?;
    if keys.get("user_id").and_then(JsonValue::as_str) != Some(user_id.as_str()) {
        return Err(ApiError::bad_json(
            "Provided `user_id` in `device_keys` does not match that of the authenticated user",
        ));
    }
    if keys.get("device_id").and_then(JsonValue::as_str) != Some(device_id) {
        return Err(ApiError::bad_json(
            "Provided `device_id` in `device_keys` does not match `device_id`",
        ));
    }
    let identity_key_id = format!("curve25519:{device_id}");
    if keys
        .get("keys")
        .and_then(JsonValue::as_object)
        .and_then(|map| map.get(&identity_key_id))
        .and_then(JsonValue::as_str)
        != Some(device_id)
    {
        return Err(ApiError::invalid_param(format!(
            "device_keys must carry the Curve25519 identity key under {identity_key_id:?}"
        )));
    }

    // The device must be signed by the user's current self-signing key.
    let mut self_signing =
        keys_repo::get_e2e_cross_signing_key(&ctx.database, user_id.as_str(), Some("self_signing"))
            .await
            .map_err(db_error)?;
    let self_signing = self_signing.remove("self_signing").ok_or_else(|| {
        invalid_signature("A dehydrated device must be cross-signed: no self-signing key")
    })?;
    let (signing_key_id, public_key) = crate::keys::cross_signing_verify_key(&self_signing)?;
    crate::keys::verify_signed_json(&keys, user_id.as_str(), &signing_key_id, &public_key)?;

    keys.insert("dehydrated".to_owned(), JsonValue::Bool(true));
    Ok(keys)
}

// ---------------------------------------------------------------------------
// PUT /dehydrated_device
// ---------------------------------------------------------------------------

/// `PUT /_matrix/client/v3/dehydrated_device` — upload a dehydrated device.
pub async fn put_dehydrated_device(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = crate::auth::login::authenticate(ctx, &request).await?;
    ensure_enabled(ctx, session.user_id.as_str()).await?;
    let request = parse_request::<put_dehydrated_device::unstable::Request>(request, 0)?;
    let device_id = request.device_id.clone();
    check_device_id_is_identity_key(device_id.as_str())?;
    crate::account::check_device_name_length(request.initial_device_display_name.as_deref())?;

    let device_data = parse_device_data(&request.device_data)?;
    let device_keys = check_device_keys(
        ctx,
        &session.user_id,
        device_id.as_str(),
        request
            .device_keys
            .deserialize_as()
            .map_err(|error| ApiError::bad_json(error.to_string()))?,
    )
    .await?;

    // One-time keys use the `/keys/upload` `algorithm:key_id` shape.
    let mut one_time_keys: Vec<(String, String, JsonDict)> = Vec::new();
    for (key_id, raw) in &request.one_time_keys {
        let (algorithm, key_id) = crate::keys::split_key_id(key_id.as_str())?;
        one_time_keys.push((
            algorithm,
            key_id,
            json_dict(
                &raw.deserialize_as::<JsonValue>()
                    .map_err(|error| ApiError::bad_json(error.to_string()))?,
            )?,
        ));
    }

    // A fallback key is mandatory: an exhausted dehydrated device must stay
    // claimable.
    if request.fallback_keys.is_empty() {
        return Err(ApiError::invalid_param(
            "A dehydrated device must have a fallback key",
        ));
    }
    let mut fallback_keys = JsonDict::new();
    for (key_id, raw) in &request.fallback_keys {
        let _ = crate::keys::split_key_id(key_id.as_str())?;
        let value: JsonValue = raw
            .deserialize_as()
            .map_err(|error| ApiError::bad_json(error.to_string()))?;
        fallback_keys.insert(key_id.to_string(), value);
    }

    let time_now = now_ms();
    let device_data_text = serde_json::to_string(&device_data)?;
    let device_keys_value = JsonValue::Object(device_keys);

    let txn = ctx.database.begin().await.map_err(db_error)?;
    // The replacement gets fresh keys, so every pending to-device message
    // encrypted for the old device is undecryptable. Delete the whole old
    // backlog rather than carrying it onto the new device.
    if let Some(old) = dehydrated_repo::get_dehydrated_device(&txn, &session.user_id)
        .await
        .map_err(db_error)?
    {
        let old_id = OwnedDeviceId::from(old.device_id.as_str());
        devices::delete_devices(&txn, &session.user_id, std::slice::from_ref(&old_id))
            .await
            .map_err(db_error)?;
        keys_repo::delete_e2e_keys_by_device(&txn, session.user_id.as_str(), old_id.as_str())
            .await
            .map_err(db_error)?;
        to_device::delete_messages_for_device(&txn, &session.user_id, &old_id, i64::MAX)
            .await
            .map_err(db_error)?;
        crate::keys::notify_device_update(ctx, &txn, &session.user_id, &[old_id]).await?;
    }

    devices::store_device(
        &txn,
        &session.user_id,
        &device_id,
        request.initial_device_display_name.as_deref(),
    )
    .await
    .map_err(db_error)?;

    keys_repo::set_e2e_device_keys(
        &txn,
        session.user_id.as_str(),
        device_id.as_str(),
        time_now,
        &json_dict(&device_keys_value)?,
    )
    .await
    .map_err(db_error)?;
    if !one_time_keys.is_empty() {
        keys_repo::add_e2e_one_time_keys(
            &txn,
            session.user_id.as_str(),
            device_id.as_str(),
            time_now,
            one_time_keys,
        )
        .await
        .map_err(db_error)?;
    }
    keys_repo::set_e2e_fallback_keys(
        &txn,
        session.user_id.as_str(),
        device_id.as_str(),
        &fallback_keys,
    )
    .await
    .map_err(db_error)?;
    dehydrated_repo::store_dehydrated_device(
        &txn,
        &session.user_id,
        &device_id,
        &device_data_text,
        time_now,
    )
    .await
    .map_err(db_error)?;
    crate::keys::notify_device_update(
        ctx,
        &txn,
        &session.user_id,
        std::slice::from_ref(&device_id),
    )
    .await?;
    txn.commit().await.map_err(db_error)?;

    ruma_response(put_dehydrated_device::unstable::Response::new(device_id))
}

// ---------------------------------------------------------------------------
// GET /dehydrated_device
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/dehydrated_device` — read the device metadata.
pub async fn get_dehydrated_device(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = crate::auth::login::authenticate(ctx, &request).await?;
    ensure_enabled(ctx, session.user_id.as_str()).await?;
    let _ = parse_request::<get_dehydrated::unstable::Request>(request, 0)?;
    let row = dehydrated_repo::get_dehydrated_device(&ctx.database, &session.user_id)
        .await
        .map_err(db_error)?
        .ok_or_else(|| ApiError::not_found("No dehydrated device"))?;
    let mut device_data: JsonValue = serde_json::from_str(&row.device_data)
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    // Storage normalises algorithms to ruma's unstable spellings; the settled
    // MSC names are what clients wrote and read back.
    if let Some(object) = device_data.as_object_mut() {
        let stable = match object.get("algorithm").and_then(JsonValue::as_str) {
            Some("org.matrix.msc3814.v1.olm") => Some("m.dehydration.v1.olm"),
            Some("org.matrix.msc3814.v2") => Some("m.dehydration.v2"),
            _ => None,
        };
        if let Some(stable) = stable {
            object.insert("algorithm".to_owned(), JsonValue::String(stable.to_owned()));
        }
    }
    let device_data = Raw::<DehydratedDeviceData>::from_json(
        to_raw_value(&device_data).map_err(|error| ApiError::internal_error(error.to_string()))?,
    );
    ruma_response(get_dehydrated::unstable::Response::new(
        OwnedDeviceId::from(row.device_id.as_str()),
        device_data,
    ))
}

// ---------------------------------------------------------------------------
// GET/POST /dehydrated_device/{device_id}/events
// ---------------------------------------------------------------------------

/// `GET|POST /_matrix/client/v3/dehydrated_device/{device_id}/events`.
///
/// The MSC's wire form is GET with `?from=`; ruma models POST with a
/// `next_batch` body field. Both are served. Reads are non-destructive.
pub async fn get_events(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = crate::auth::login::authenticate(ctx, &request).await?;
    ensure_enabled(ctx, session.user_id.as_str()).await?;

    // Both the stable and unstable prefixes end in `.../{deviceId}/events`;
    // read the segment before the final `events` for either method.
    let segments: Vec<&str> = request
        .uri()
        .path()
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let arg = segments
        .len()
        .checked_sub(2)
        .and_then(|index| segments.get(index))
        .ok_or_else(|| ApiError::unrecognized("missing device id"))?;
    let path_device = OwnedDeviceId::from(percent_decode(arg).as_str());
    // Synapse `parse_integer(request, "limit", default=100)` then
    // `min(limit, 100)`. POST callers may carry it in the body.
    let query_uri = request.uri().to_owned();
    let (device_id, from, limit) = if request.method() == http::Method::POST {
        let body_limit = serde_json::from_slice::<JsonValue>(request.body())
            .ok()
            .and_then(|body| body.get("limit").and_then(JsonValue::as_u64));
        let query_limit = query_param(query_uri.query(), "limit");
        let request = parse_request::<get_events::unstable::Request>(request, 1)?;
        (
            path_device,
            request.next_batch,
            match (body_limit, query_limit) {
                (Some(limit), _) => limit,
                (None, Some(raw)) => raw
                    .parse::<u64>()
                    .map_err(|_| ApiError::invalid_param("limit must be an integer"))?,
                (None, None) => EVENTS_BATCH,
            },
        )
    } else {
        (
            path_device,
            query_param(query_uri.query(), "from"),
            limit_param(query_param(query_uri.query(), "limit"))?,
        )
    };
    let limit = limit.min(EVENTS_BATCH);

    let row = dehydrated_repo::get_dehydrated_device(&ctx.database, &session.user_id)
        .await
        .map_err(db_error)?
        .ok_or_else(|| ApiError::not_found("No dehydrated device"))?;
    if row.device_id != device_id.as_str() {
        // Synapse's DehydratedDeviceEventsServlet answers a non-matching device
        // with the same "No dehydrated device" 404 as a missing row.
        return Err(ApiError::not_found("No dehydrated device"));
    }

    let from_stream_id = match from.as_deref() {
        None | Some("") => 0,
        Some(token) => token
            .parse::<i64>()
            .map_err(|_| ApiError::invalid_param("from must be a next_batch token"))?,
    };
    let to_stream_id = to_device::get_to_device_stream_token(&ctx.database)
        .await
        .map_err(db_error)?;

    let (events, has_more) = dehydrated_repo::get_events(
        &ctx.database,
        &session.user_id,
        &device_id,
        from_stream_id,
        to_stream_id,
        limit,
    )
    .await
    .map_err(db_error)?;

    let next_batch = if has_more {
        events.last().map(|(stream_id, _)| stream_id.to_string())
    } else {
        None
    };
    let events: Vec<JsonValue> = events
        .into_iter()
        .map(|(_, message)| JsonValue::Object(message))
        .collect();

    let mut body = json!({ "events": events });
    if let Some(next_batch) = next_batch {
        body["next_batch"] = JsonValue::String(next_batch);
    }
    let bytes = serde_json::to_vec(&body)?;
    let mut response = Response::new(axum::body::Body::from(bytes));
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::header::HeaderValue::from_static("application/json"),
    );
    Ok(response)
}

// ---------------------------------------------------------------------------
// DELETE /dehydrated_device
// ---------------------------------------------------------------------------

/// `DELETE /_matrix/client/v3/dehydrated_device` — delete without UIAA.
pub async fn delete_dehydrated_device(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = crate::auth::login::authenticate(ctx, &request).await?;
    ensure_enabled(ctx, session.user_id.as_str()).await?;
    let _ = parse_request::<delete_dehydrated_device::unstable::Request>(request, 0)?;

    let txn = ctx.database.begin().await.map_err(db_error)?;
    let device_id = dehydrated_repo::delete_dehydrated_device(&txn, &session.user_id)
        .await
        .map_err(db_error)?
        .ok_or_else(|| ApiError::not_found("No dehydrated device"))?;
    let device = OwnedDeviceId::from(device_id.as_str());
    let to_device_stream_id = to_device::get_to_device_stream_token(&txn)
        .await
        .map_err(db_error)?;
    devices::delete_devices(&txn, &session.user_id, std::slice::from_ref(&device))
        .await
        .map_err(db_error)?;
    keys_repo::delete_e2e_keys_by_device(&txn, session.user_id.as_str(), device.as_str())
        .await
        .map_err(db_error)?;
    to_device::delete_messages_for_device(&txn, &session.user_id, &device, to_device_stream_id)
        .await
        .map_err(db_error)?;
    crate::keys::notify_device_update(ctx, &txn, &session.user_id, std::slice::from_ref(&device))
        .await?;
    txn.commit().await.map_err(db_error)?;

    ruma_response(delete_dehydrated_device::unstable::Response::new(device))
}

/// Local `parse_request` (same path-argument recovery as the keys handlers).
fn parse_request<T: IncomingRequest>(request: HttpRequest<Bytes>, arg_count: usize) -> Result<T> {
    let path = request.uri().path();
    let segments: Vec<String> = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(percent_decode)
        .collect();
    let args: Vec<&str> = segments
        .iter()
        .skip(segments.len().saturating_sub(arg_count))
        .map(String::as_str)
        .collect();
    let (parts, body) = request.into_parts();
    Ok(T::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &args,
    )?)
}

// Keep the unused `OwnedOneTimeKeyId` import meaningful for future callers.
#[allow(dead_code)]
type DehydratedOneTimeKeyId = OwnedOneTimeKeyId;

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};
    use http::header;
    use rand_core::OsRng;
    use ruma::CanonicalJsonObject;
    use ruma::signatures::to_canonical_json_string_for_signing;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::DatabaseConnection;
    use shitpost_data::repo::{accounts, auth as auth_repo};
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};
    use std::collections::BTreeMap;
    use std::time::Duration;

    pub(super) const USER: &str = "@alice:example.org";

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0150_accounts_experimental.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../shitpost-data/src/migrations/0300_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/1000_to_device.sql"),
            include_str!("../../shitpost-data/src/migrations/1100_keys.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
            include_str!("../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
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

    pub(super) async fn test_ctx() -> Ctx {
        let config = shitpost_core::Config {
            public_base_url: None,
            ldap: shitpost_core::config::LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            idp: IdpConfig::default(),
            threepid: ThreepidConfig::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: MediaConfig {
                max_upload_size: 50 * 1024 * 1024,
                dynamic_thumbnails: false,
                url_preview_enabled: false,
                ..Default::default()
            },
            registration: RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: false,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: Duration::from_secs(24 * 60 * 60),
            },
            turn: Box::new(TurnConfig::default()),
            ephemeral: EphemeralConfig {
                typing_timeout: Duration::from_secs(2 * 60),
                presence_timeout: Duration::from_secs(60),
            },
            ..Default::default()
        };
        let ctx = Ctx::new(config, test_db().await).await.unwrap();
        accounts::register_user(
            &ctx.database,
            USER,
            Some("hash"),
            true,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        devices::store_device(
            &ctx.database,
            &ruma::OwnedUserId::try_from(USER).unwrap(),
            &OwnedDeviceId::from("CLIENT"),
            None,
        )
        .await
        .unwrap();
        auth_repo::add_access_token_to_user(
            &ctx.database,
            USER,
            "tok",
            Some("CLIENT"),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        ctx
    }

    fn b64(bytes: &[u8]) -> String {
        let encoded: ruma::serde::Base64 = ruma::serde::Base64::new(bytes.to_vec());
        encoded.to_string()
    }

    pub(super) fn device_id() -> String {
        b64(&[7u8; 32])
    }

    pub(super) fn request(
        method: http::Method,
        uri: &str,
        body: Option<JsonValue>,
    ) -> HttpRequest<Bytes> {
        let mut builder = HttpRequest::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, "Bearer tok");
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let bytes = body
            .map(|body| Bytes::from(serde_json::to_vec(&body).unwrap()))
            .unwrap_or_default();
        builder.body(bytes).unwrap()
    }

    fn sign(object: &mut JsonDict, key: &SigningKey, key_id: &str) {
        let canonical: CanonicalJsonObject =
            serde_json::from_value(JsonValue::Object(object.clone())).unwrap();
        let signed = to_canonical_json_string_for_signing(&canonical).unwrap();
        let signature = key.sign(signed.as_bytes());
        object.insert(
            "signatures".to_owned(),
            json!({(USER): {(key_id): b64(&signature.to_bytes())}}),
        );
    }

    /// Store a self-signing key and return the pair used to sign device keys.
    async fn seed_self_signing(ctx: &Ctx) -> (SigningKey, String) {
        let key = SigningKey::generate(&mut OsRng);
        let public_key = b64(key.verifying_key().as_bytes());
        let key_id = format!("ed25519:{public_key}");
        let key_json = json!({
            "user_id": USER,
            "usage": ["self_signing"],
            "keys": {(key_id.clone()): (public_key.clone())},
        });
        keys_repo::set_e2e_cross_signing_key(
            &ctx.database,
            USER,
            "self_signing",
            &json_dict(&key_json).unwrap(),
            1,
        )
        .await
        .unwrap();
        (key, key_id)
    }

    fn device_keys(device_id: &str, key: &SigningKey, key_id: &str) -> JsonValue {
        let mut keys = json_dict(&json!({
            "user_id": USER,
            "device_id": device_id,
            "algorithms": ["m.olm.curve25519-aes-sha2"],
            "keys": {(format!("curve25519:{device_id}")): device_id},
        }))
        .unwrap();
        sign(&mut keys, key, key_id);
        JsonValue::Object(keys)
    }

    fn put_body(device_id: &str, key: &SigningKey, key_id: &str) -> JsonValue {
        json!({
            "device_id": device_id,
            "device_data": {
                "algorithm": "org.matrix.msc3814.v2",
                "device_pickle": "pickle",
                "nonce": "nonce",
            },
            "device_keys": device_keys(device_id, key, key_id),
            "one_time_keys": {"signed_curve25519:AAAAHQ": {"key": "one", "signatures": {}}},
            "fallback_keys": {"signed_curve25519:AAAAHg": {"key": "fallback", "signatures": {}}},
        })
    }

    async fn body_json(response: Response) -> JsonValue {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn errcode(error: &ApiError) -> String {
        match &error.0.body {
            ruma::api::error::ErrorBody::Json(body) => body
                .get("errcode")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_owned(),
            _ => error.errcode().as_str().to_owned(),
        }
    }

    #[tokio::test]
    async fn put_stores_a_hidden_false_device_with_keys_and_flag() {
        let ctx = test_ctx().await;
        let (key, key_id) = seed_self_signing(&ctx).await;
        let device = device_id();
        let response = put_dehydrated_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                Some(put_body(&device, &key, &key_id)),
            ),
        )
        .await
        .unwrap();
        assert_eq!(body_json(response).await["device_id"], device);

        let user: ruma::OwnedUserId = USER.try_into().unwrap();
        let row = devices::get_device(&ctx.database, &user, &OwnedDeviceId::from(device.as_str()))
            .await
            .unwrap()
            .unwrap();
        assert!(!row.hidden);

        let stored = keys_repo::get_e2e_device_keys_for_cs_api(
            &ctx.database,
            [(USER.to_owned(), Some(device.clone()))],
        )
        .await
        .unwrap();
        let keys = stored.get(&(USER.to_owned(), device.clone())).unwrap();
        assert_eq!(keys["dehydrated"], json!(true));
        assert_eq!(
            keys_repo::get_e2e_unused_fallback_key_types(&ctx.database, USER, &device)
                .await
                .unwrap(),
            vec!["signed_curve25519".to_owned()]
        );

        let metadata = body_json(
            get_dehydrated_device(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v3/dehydrated_device",
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(metadata["device_id"], device);
        // The uploaded unstable spelling is stored normalised but reported
        // under the settled stable name.
        assert_eq!(
            metadata["device_data"]["algorithm"],
            json!("m.dehydration.v2")
        );
        assert_eq!(metadata["device_data"]["nonce"], "nonce");
    }

    #[tokio::test]
    async fn put_accepts_the_stable_dehydration_algorithm_on_the_stable_route() {
        let ctx = test_ctx().await;
        let (key, key_id) = seed_self_signing(&ctx).await;
        let device = device_id();
        let mut body = put_body(&device, &key, &key_id);
        body["device_data"]["algorithm"] = json!("m.dehydration.v2");

        put_dehydrated_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                Some(body),
            ),
        )
        .await
        .unwrap();

        let metadata = body_json(
            get_dehydrated_device(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v3/dehydrated_device",
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        // The stable name is stored in the normalised unstable spelling but
        // preserved on the wire.
        assert_eq!(
            metadata["device_data"]["algorithm"],
            json!("m.dehydration.v2")
        );
        assert_eq!(metadata["device_data"]["nonce"], "nonce");
    }

    #[tokio::test]
    async fn put_replaces_the_previous_device_and_its_backlog() {
        let ctx = test_ctx().await;
        let (key, key_id) = seed_self_signing(&ctx).await;
        let first = device_id();
        put_dehydrated_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                Some(put_body(&first, &key, &key_id)),
            ),
        )
        .await
        .unwrap();

        // Old backlog must not follow the replacement.
        let user: ruma::OwnedUserId = USER.try_into().unwrap();
        let mut messages = BTreeMap::new();
        messages.insert(
            OwnedDeviceId::from(first.as_str()),
            json_dict(&json!({"type": "m.test", "sender": USER, "content": {}})).unwrap(),
        );
        let mut per_user = BTreeMap::new();
        per_user.insert(user.clone(), messages);
        to_device::add_local_messages_from_client_to_device_inbox(
            &ctx.database.begin().await.unwrap(),
            &per_user,
            "master",
        )
        .await
        .unwrap();

        let second = b64(&[8u8; 32]);
        put_dehydrated_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                Some(put_body(&second, &key, &key_id)),
            ),
        )
        .await
        .unwrap();

        let row = dehydrated_repo::get_dehydrated_device(&ctx.database, &user)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.device_id, second);
        assert!(
            devices::get_device(&ctx.database, &user, &OwnedDeviceId::from(first.as_str()))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            keys_repo::get_e2e_device_keys_for_cs_api(
                &ctx.database,
                [(USER.to_owned(), Some(first.clone()))],
            )
            .await
            .unwrap()
            .is_empty()
        );
        let (events, _) = dehydrated_repo::get_events(
            &ctx.database,
            &user,
            &OwnedDeviceId::from(first.as_str()),
            0,
            i64::MAX,
            100,
        )
        .await
        .unwrap();
        assert!(events.is_empty());
    }

    #[tokio::test]
    async fn put_maps_the_stable_v1_algorithm_both_ways() {
        let ctx = test_ctx().await;
        let (key, key_id) = seed_self_signing(&ctx).await;
        let device = device_id();
        let mut body = put_body(&device, &key, &key_id);
        body["device_data"] = json!({
            "algorithm": "m.dehydration.v1.olm",
            "device_pickle": "pickle",
        });

        put_dehydrated_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                Some(body),
            ),
        )
        .await
        .unwrap();

        let user: ruma::OwnedUserId = USER.try_into().unwrap();
        let stored = dehydrated_repo::get_dehydrated_device(&ctx.database, &user)
            .await
            .unwrap()
            .unwrap();
        let stored_data: JsonValue = serde_json::from_str(&stored.device_data).unwrap();
        assert_eq!(stored_data["algorithm"], json!("org.matrix.msc3814.v1.olm"));

        let metadata = body_json(
            get_dehydrated_device(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v3/dehydrated_device",
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(
            metadata["device_data"]["algorithm"],
            json!("m.dehydration.v1.olm")
        );
        assert_eq!(metadata["device_data"]["device_pickle"], "pickle");
    }

    #[tokio::test]
    async fn login_rehydrates_only_the_matching_device_and_preserves_its_state() {
        let ctx = test_ctx().await;
        let (key, key_id) = seed_self_signing(&ctx).await;
        let device = device_id();
        put_dehydrated_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                Some(put_body(&device, &key, &key_id)),
            ),
        )
        .await
        .unwrap();

        let user: ruma::OwnedUserId = USER.try_into().unwrap();
        let mut messages = BTreeMap::new();
        messages.insert(
            OwnedDeviceId::from(device.as_str()),
            json_dict(&json!({"type": "m.test", "sender": USER, "content": {"n": 1}})).unwrap(),
        );
        let mut per_user = BTreeMap::new();
        per_user.insert(user.clone(), messages);
        let txn = ctx.database.begin().await.unwrap();
        to_device::add_local_messages_from_client_to_device_inbox(&txn, &per_user, "master")
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // An ordinary login under another ID must not consume the dehydrated
        // device before its owner chooses to restore it.
        let other = crate::auth::login::issue_session(
            &ctx,
            &user,
            Some(&OwnedDeviceId::from("OTHER")),
            None,
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(other.device_id, "OTHER");
        assert!(
            dehydrated_repo::get_dehydrated_device(&ctx.database, &user)
                .await
                .unwrap()
                .is_some()
        );

        let issued = crate::auth::login::issue_session(
            &ctx,
            &user,
            Some(&OwnedDeviceId::from(device.as_str())),
            Some("rehydrated"),
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(issued.device_id, device);
        let token = auth_repo::get_user_by_access_token(&ctx.database, &issued.access_token)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(token.user_id, USER);
        assert_eq!(token.device_id.as_deref(), Some(device.as_str()));
        assert!(
            dehydrated_repo::get_dehydrated_device(&ctx.database, &user)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            devices::get_device(&ctx.database, &user, &OwnedDeviceId::from(device.as_str()))
                .await
                .unwrap()
                .is_some()
        );

        let stored = keys_repo::get_e2e_device_keys_for_cs_api(
            &ctx.database,
            [(USER.to_owned(), Some(device.clone()))],
        )
        .await
        .unwrap();
        assert_eq!(
            stored.get(&(USER.to_owned(), device.clone())).unwrap()["dehydrated"],
            json!(false)
        );
        assert!(
            keys_repo::get_e2e_one_time_keys(
                &ctx.database,
                USER,
                &device,
                "signed_curve25519",
                ["AAAAHQ"],
            )
            .await
            .unwrap()
            .contains_key("AAAAHQ")
        );
        assert_eq!(
            keys_repo::get_e2e_unused_fallback_key_types(&ctx.database, USER, &device)
                .await
                .unwrap(),
            vec!["signed_curve25519".to_owned()]
        );

        // Rehydration adopts the existing device; unlike PUT replacement and
        // DELETE it must not throw away messages which the client has not read.
        let (events, _) = dehydrated_repo::get_events(
            &ctx.database,
            &user,
            &OwnedDeviceId::from(device.as_str()),
            0,
            i64::MAX,
            100,
        )
        .await
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].1["content"]["n"], 1);
    }

    #[tokio::test]
    async fn put_validates_identity_key_fallback_and_cross_signature() {
        let ctx = test_ctx().await;
        let (key, key_id) = seed_self_signing(&ctx).await;
        let device = device_id();

        let mut body = put_body(&device, &key, &key_id);
        body.as_object_mut().unwrap().remove("fallback_keys");
        let err = put_dehydrated_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                Some(body),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_INVALID_PARAM");

        let other = SigningKey::generate(&mut OsRng);
        let err = put_dehydrated_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                Some(put_body(&device, &other, &key_id)),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_INVALID_SIGNATURE");

        let bad = b64(&[1u8; 16]);
        let err = put_dehydrated_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                Some(put_body(&bad, &key, &key_id)),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_INVALID_PARAM");
    }

    #[tokio::test]
    async fn put_rejects_a_padded_device_id() {
        let ctx = test_ctx().await;
        let (key, key_id) = seed_self_signing(&ctx).await;
        // A 32-byte key with standard Base64 padding (44 chars) is valid
        // Base64 but not the unpadded form MSC3814 requires.
        let device = format!("{}=", device_id());
        let err = put_dehydrated_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                Some(put_body(&device, &key, &key_id)),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_INVALID_PARAM");
    }

    #[tokio::test]
    async fn events_page_without_deleting_and_reject_a_wrong_device() {
        let ctx = test_ctx().await;
        let (key, key_id) = seed_self_signing(&ctx).await;
        let device = device_id();
        put_dehydrated_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                Some(put_body(&device, &key, &key_id)),
            ),
        )
        .await
        .unwrap();

        let user: ruma::OwnedUserId = USER.try_into().unwrap();
        let mut messages = BTreeMap::new();
        messages.insert(
            OwnedDeviceId::from(device.as_str()),
            json_dict(&json!({"type": "m.test", "sender": USER, "content": {"n": 1}})).unwrap(),
        );
        let mut per_user = BTreeMap::new();
        per_user.insert(user, messages);
        let txn = ctx.database.begin().await.unwrap();
        to_device::add_local_messages_from_client_to_device_inbox(&txn, &per_user, "master")
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let encoded =
            percent_encoding::utf8_percent_encode(&device, percent_encoding::NON_ALPHANUMERIC)
                .to_string();
        let path = format!("/_matrix/client/v3/dehydrated_device/{encoded}/events");
        let first = body_json(
            get_events(&ctx, request(http::Method::GET, &path, None))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(first["events"].as_array().unwrap().len(), 1);
        assert!(first.get("next_batch").is_none());

        // A read is non-destructive.
        let again = body_json(
            get_events(&ctx, request(http::Method::GET, &path, None))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(again["events"].as_array().unwrap().len(), 1);

        // POST carries `next_batch` in the body (ruma's wire shape).
        let post = body_json(
            get_events(
                &ctx,
                request(http::Method::POST, &path, Some(json!({"next_batch": "0"}))),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(post["events"].as_array().unwrap().len(), 1);

        let wrong = format!(
            "/_matrix/client/v3/dehydrated_device/{}/events",
            b64(&[9u8; 32])
        );
        let err = get_events(&ctx, request(http::Method::GET, &wrong, None))
            .await
            .unwrap_err();
        assert_eq!(err.0.status_code, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn events_limit_defaults_to_and_caps_at_100() {
        let ctx = test_ctx().await;
        let (key, key_id) = seed_self_signing(&ctx).await;
        let device = device_id();
        put_dehydrated_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                Some(put_body(&device, &key, &key_id)),
            ),
        )
        .await
        .unwrap();

        let user: ruma::OwnedUserId = USER.try_into().unwrap();
        let mut sql = String::new();
        for index in 0..105 {
            let message = json!({"type": "m.test", "sender": USER, "content": {"n": index}});
            sql.push_str(&format!(
                "INSERT INTO device_inbox (user_id, device_id, stream_id, message_json) \
                 VALUES ('{user}', '{device}', {index}, '{}');",
                serde_json::to_string(&message).unwrap().replace('\'', "''")
            ));
        }
        ctx.database.execute_unprepared(&sql).await.unwrap();
        ctx.database
            .execute_unprepared(
                "UPDATE stream_sequences SET last_id = 105 WHERE stream_name = 'to_device'",
            )
            .await
            .unwrap();

        let encoded =
            percent_encoding::utf8_percent_encode(&device, percent_encoding::NON_ALPHANUMERIC)
                .to_string();
        let path = format!("/_matrix/client/v3/dehydrated_device/{encoded}/events");

        // Default 100.
        let default = body_json(
            get_events(&ctx, request(http::Method::GET, &path, None))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(default["events"].as_array().unwrap().len(), 100);
        assert!(default.get("next_batch").is_some());

        // An explicit smaller limit is honoured.
        let small = body_json(
            get_events(
                &ctx,
                request(http::Method::GET, &format!("{path}?limit=5"), None),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(small["events"].as_array().unwrap().len(), 5);
        assert!(small.get("next_batch").is_some());

        // Larger values are capped at 100.
        let capped = body_json(
            get_events(
                &ctx,
                request(http::Method::GET, &format!("{path}?limit=1000"), None),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(capped["events"].as_array().unwrap().len(), 100);

        // POST reads it off the body.
        let post = body_json(
            get_events(
                &ctx,
                request(http::Method::POST, &path, Some(json!({"limit": 3}))),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(post["events"].as_array().unwrap().len(), 3);

        let err = get_events(
            &ctx,
            request(http::Method::GET, &format!("{path}?limit=abc"), None),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_INVALID_PARAM");
    }

    #[tokio::test]
    async fn delete_removes_row_device_keys_and_backlog() {
        let ctx = test_ctx().await;
        let (key, key_id) = seed_self_signing(&ctx).await;
        let device = device_id();
        put_dehydrated_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                Some(put_body(&device, &key, &key_id)),
            ),
        )
        .await
        .unwrap();

        let response = delete_dehydrated_device(
            &ctx,
            request(
                http::Method::DELETE,
                "/_matrix/client/v3/dehydrated_device",
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(body_json(response).await["device_id"], device);

        let user: ruma::OwnedUserId = USER.try_into().unwrap();
        assert!(
            dehydrated_repo::get_dehydrated_device(&ctx.database, &user)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            devices::get_device(&ctx.database, &user, &OwnedDeviceId::from(device.as_str()))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            keys_repo::get_e2e_unused_fallback_key_types(&ctx.database, USER, &device)
                .await
                .unwrap()
                .is_empty()
        );

        let err = delete_dehydrated_device(
            &ctx,
            request(
                http::Method::DELETE,
                "/_matrix/client/v3/dehydrated_device",
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0.status_code, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn ordinary_device_deletion_cascades_the_dehydrated_row() {
        let ctx = test_ctx().await;
        let (key, key_id) = seed_self_signing(&ctx).await;
        let device = device_id();
        put_dehydrated_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                Some(put_body(&device, &key, &key_id)),
            ),
        )
        .await
        .unwrap();

        keys_repo::delete_e2e_keys_by_device(&ctx.database, USER, &device)
            .await
            .unwrap();
        let user: ruma::OwnedUserId = USER.try_into().unwrap();
        assert!(
            dehydrated_repo::get_dehydrated_device(&ctx.database, &user)
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[cfg(test)]
mod feature_gate_tests {
    use super::tests::{USER, device_id, test_ctx};
    use super::*;
    use shitpost_data::sea_orm::ConnectionTrait;

    #[tokio::test]
    async fn per_user_override_controls_the_dehydrated_gate() {
        let mut ctx = test_ctx().await;
        ensure_enabled(&ctx, USER).await.expect("default on");
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('{USER}', 'org.matrix.msc3814', FALSE)"
            ))
            .await
            .unwrap();
        let error = ensure_enabled(&ctx, USER).await.unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);

        ctx.config.dehydrated_devices_enabled = false;
        ctx.database
            .execute_unprepared(&format!(
                "UPDATE per_user_experimental_features SET enabled = TRUE \
                 WHERE user_id = '{USER}' AND feature = 'org.matrix.msc3814'"
            ))
            .await
            .unwrap();
        ensure_enabled(&ctx, USER)
            .await
            .expect("enabled by override");
    }

    #[tokio::test]
    async fn disabled_feature_makes_every_handler_404() {
        let ctx = test_ctx().await;
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('{USER}', 'org.matrix.msc3814', FALSE)"
            ))
            .await
            .unwrap();
        let device = device_id();
        let events = format!("/_matrix/client/v3/dehydrated_device/{device}/events");

        let put = put_dehydrated_device(
            &ctx,
            super::tests::request(
                http::Method::PUT,
                "/_matrix/client/v3/dehydrated_device",
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(put.0.status_code, http::StatusCode::NOT_FOUND);
        let get = get_dehydrated_device(
            &ctx,
            super::tests::request(
                http::Method::GET,
                "/_matrix/client/v3/dehydrated_device",
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(get.0.status_code, http::StatusCode::NOT_FOUND);
        let page = get_events(
            &ctx,
            super::tests::request(http::Method::GET, &events, None),
        )
        .await
        .unwrap_err();
        assert_eq!(page.0.status_code, http::StatusCode::NOT_FOUND);
        let delete = delete_dehydrated_device(
            &ctx,
            super::tests::request(
                http::Method::DELETE,
                "/_matrix/client/v3/dehydrated_device",
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(delete.0.status_code, http::StatusCode::NOT_FOUND);
    }
}
