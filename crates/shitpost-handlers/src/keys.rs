//! `keys` service group: device keys, one-time keys, cross-signing, and
//! room-key backups. One function per operationId.
//!
//! Synapse's cut: `rest/client/keys.py` and `rest/client/room_keys.py` over
//! `handlers/e2e_keys.py` and `handlers/e2e_room_keys.py`. The servlets parse
//! and authorise; the algorithms live in the handlers and are ported here as
//! free functions over the `keys` repository.
//!
//! Concurrency (the stateless contract): Synapse's `ReadWriteLock` around
//! room-key upload and its one-time-key upload worker lock are process-local
//! linearizers and are therefore not copied. Every multi-step write runs
//! inside one `DatabaseTransaction`; the unique constraints on the `e2e_*`
//! tables are the race backstop — two processes upserting the same backup
//! session cannot both believe they created it, and a one-time key is claimed
//! by whichever DELETE lands first.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

use axum::response::Response;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode};
use ruma::api::client::backup::{
    BackupAlgorithm, KeyBackupData, RoomKeyBackup, add_backup_keys, add_backup_keys_for_room,
    add_backup_keys_for_session, create_backup_version, delete_backup_keys,
    delete_backup_keys_for_room, delete_backup_keys_for_session, delete_backup_version,
    get_backup_info, get_backup_keys, get_backup_keys_for_room, get_backup_keys_for_session,
    get_latest_backup_info, update_backup_version,
};
use ruma::api::client::keys::{
    claim_keys, get_key_changes, get_keys, upload_keys, upload_signatures, upload_signing_keys,
};
use ruma::api::error::{ErrorKind, WrongRoomKeysVersionErrorData};
use ruma::api::{IncomingRequest, IncomingRequestExt, OutgoingResponseExt};
use ruma::encryption::{CrossSigningKey, DeviceKeys, OneTimeKey};
use ruma::serde::Raw;
use ruma::signatures::{to_canonical_json_string_for_signing, verify_canonical_json_bytes};
use ruma::{
    CanonicalJsonObject, OneTimeKeyAlgorithm, OwnedDeviceId, OwnedOneTimeKeyId, OwnedRoomId,
    OwnedUserId, SigningKeyAlgorithm, UserId,
};
use serde_json::{Value as JsonValue, json, value::to_raw_value};
use shitpost_core::types::{JsonDict, RoomKey, SignatureListItem};
use shitpost_core::{ApiError, Result, Session};
use shitpost_data::repo::{
    auth::now_ms, devices, events, keys as keys_repo, rooms, state, streams,
};
use shitpost_data::sea_orm::{DatabaseTransaction, DbErr, TransactionTrait};

use crate::Ctx;

// ---------------------------------------------------------------------------
// request plumbing: token, path arguments, transactions
// ---------------------------------------------------------------------------

/// Percent-decode one path segment (ruma's `path_args` must be decoded).
/// Only `%XX` is decoded — a literal `+` in a path segment stays `+`
/// (RFC 3986; form-encoding's `+` → space does not apply to URI paths, and
/// megolm session ids routinely contain `+`).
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
    String::from_utf8(out)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}

/// Percent-decoded path segments of the request URI, in order.
fn path_segments(request: &HttpRequest<Bytes>) -> Vec<String> {
    request
        .uri()
        .path()
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(percent_decode)
        .collect()
}

/// Parse `request` into ruma's request type, passing the trailing
/// `arg_count` path segments as the path arguments. The generated route table
/// already matched the pattern; these are its `{placeholders}`.
fn parse_request<T: IncomingRequest>(request: HttpRequest<Bytes>, arg_count: usize) -> Result<T> {
    let segments = path_segments(&request);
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

/// Resolve the caller from the verified access token — the shared
/// [`crate::auth::login::authenticate`] seam (Synapse `Auth.get_user_by_req`).
///
/// `allow_guest` mirrors the servlet's flag: the room-key backup endpoints
/// refuse guest access, the bare keys endpoints allow it.
async fn authed_session(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    allow_guest: bool,
) -> Result<Session> {
    let session = crate::auth::login::authenticate(ctx, request).await?;
    if !allow_guest && session.is_guest {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            ErrorKind::GuestAccessForbidden,
            "Guest access not allowed",
        ));
    }
    Ok(session)
}

/// Map a repository error onto the one error type. `RecordNotFound` is the
/// repository's "no such row" seam and becomes the spec's 404.
fn db_error(error: DbErr) -> ApiError {
    match &error {
        DbErr::RecordNotFound(message) => ApiError::not_found(message.clone()),
        DbErr::Custom(message) if message.contains("already taken by a non-hidden device") => {
            ApiError::invalid_param(message.clone())
        }
        other => ApiError::internal_error(other.to_string()),
    }
}

/// `400 M_INVALID_SIGNATURE`. ruma's `ErrorKind` has no variant for this
/// errcode, so the body carries the spec's fields directly — Synapse
/// `SynapseError(400, msg, Codes.INVALID_SIGNATURE)`.
fn invalid_signature(message: impl Into<String>) -> ApiError {
    ApiError(ruma::api::error::Error::new(
        StatusCode::BAD_REQUEST,
        ruma::api::error::ErrorBody::Json(json!({
            "errcode": "M_INVALID_SIGNATURE",
            "error": message.into(),
        })),
    ))
}

/// `400 M_TOO_MANY_KEYS`. Like [`invalid_signature`], ruma's `ErrorKind` has
/// no variant for this errcode, so the body carries the spec's fields
/// directly — Synapse `SynapseError(400, "Too many one time keys",
/// Codes.TOO_MANY_KEYS)`.
fn too_many_keys(message: impl Into<String>) -> ApiError {
    ApiError(ruma::api::error::Error::new(
        StatusCode::BAD_REQUEST,
        ruma::api::error::ErrorBody::Json(json!({
            "errcode": "M_TOO_MANY_KEYS",
            "error": message.into(),
        })),
    ))
}

// ---------------------------------------------------------------------------
// signed-JSON plumbing (Synapse `signedjson` + `handlers/e2e_keys.py` helpers)
// ---------------------------------------------------------------------------

/// Strip `signatures` and `unsigned` from an object — the payload a Matrix
/// signature covers, and `_check_device_signature`'s comparison view.
fn strip_signature_envelope(object: &JsonDict) -> JsonDict {
    object
        .iter()
        .filter(|(key, _)| key.as_str() != "signatures" && key.as_str() != "unsigned")
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// Synapse `verify_signed_json`: verify the one signature `signer` made with
/// `key_id` over the canonical form of `object`.
pub(crate) fn verify_signed_json(
    object: &JsonDict,
    signer: &str,
    key_id: &str,
    public_key: &[u8],
) -> Result<()> {
    let invalid = || invalid_signature("Invalid signature");
    let signature = object
        .get("signatures")
        .and_then(JsonValue::as_object)
        .and_then(|signatures| signatures.get(signer))
        .and_then(JsonValue::as_object)
        .and_then(|signer_sigs| signer_sigs.get(key_id))
        .and_then(JsonValue::as_str)
        .ok_or_else(invalid)?;
    let signature: ruma::serde::Base64 =
        ruma::serde::Base64::parse(signature).map_err(|_| invalid())?;
    let canonical: CanonicalJsonObject = serde_json::from_value(JsonValue::Object(object.clone()))
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    let signed = to_canonical_json_string_for_signing(&canonical)
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    verify_canonical_json_bytes(
        &SigningKeyAlgorithm::Ed25519,
        public_key,
        signature.as_bytes(),
        signed.as_bytes(),
    )
    .map_err(|_| invalid())
}

/// Synapse `get_verify_key_from_cross_signing_key`: the single entry of
/// `keys` is `ed25519:<unpadded base64 pubkey>`.
pub(crate) fn cross_signing_verify_key(key: &JsonDict) -> Result<(String, Vec<u8>)> {
    let invalid = || ApiError::invalid_param("Invalid cross-signing key");
    let keys = key
        .get("keys")
        .and_then(JsonValue::as_object)
        .filter(|keys| keys.len() == 1)
        .ok_or_else(invalid)?;
    let (key_id, key_data) = keys.iter().next().expect("one entry");
    let public_key: ruma::serde::Base64 =
        ruma::serde::Base64::parse(key_data.as_str().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
    Ok((key_id.clone(), public_key.into_inner()))
}

/// Synapse `_check_cross_signing_key`: shape check, plus a signature check
/// when the key must carry the master key's signature.
fn check_cross_signing_key(
    key: &JsonDict,
    user_id: &str,
    key_type: &str,
    signing_key: Option<(&str, &[u8])>,
) -> Result<()> {
    let valid_shape = key.get("user_id").and_then(JsonValue::as_str) == Some(user_id)
        && key
            .get("usage")
            .and_then(JsonValue::as_array)
            .is_some_and(|usage| usage.iter().any(|item| item.as_str() == Some(key_type)))
        && key
            .get("keys")
            .and_then(JsonValue::as_object)
            .is_some_and(|keys| keys.len() == 1);
    if !valid_shape {
        return Err(ApiError::invalid_param(format!("Invalid {key_type} key")));
    }
    if let Some((key_id, public_key)) = signing_key
        && verify_signed_json(key, user_id, key_id, public_key).is_err()
    {
        return Err(invalid_signature(format!(
            "Invalid signature on {key_type} key"
        )));
    }
    Ok(())
}

/// Synapse `_check_device_signature`: the uploaded object must match the
/// stored copy outside `signatures`/`unsigned`, and carry a valid signature
/// by the given verify key.
fn check_device_signature(
    user_id: &str,
    verify_key_id: &str,
    verify_key: &[u8],
    signed: &JsonDict,
    stored: &JsonDict,
) -> Result<()> {
    if strip_signature_envelope(signed) != strip_signature_envelope(stored) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "Key does not match",
        ));
    }
    verify_signed_json(signed, user_id, verify_key_id, verify_key)
        .map_err(|_| invalid_signature("Invalid signature"))
}

/// Synapse `_one_time_keys_match`: two one-time keys agree when equal after
/// dropping `signatures` (different uploads may sign differently).
fn one_time_keys_match(old_key: &JsonValue, new_key: &JsonValue) -> bool {
    match (old_key, new_key) {
        (JsonValue::Object(old), JsonValue::Object(new)) => {
            strip_signature_envelope(old) == strip_signature_envelope(new)
        }
        _ => old_key == new_key,
    }
}

/// Synapse `_exception_to_failure` for signature uploads: the per-key error
/// object ruma's `upload_signatures` response carries.
fn signature_failure(message: &str) -> upload_signatures::v3::Failure {
    serde_json::from_value(json!({
        "errcode": "M_INVALID_SIGNATURE",
        "error": message,
    }))
    .expect("failure shape matches the ruma model")
}

// ---------------------------------------------------------------------------
// room-key backup plumbing (Synapse `handlers/e2e_room_keys.py`)
// ---------------------------------------------------------------------------

/// Parse one `KeyBackupData` object. `is_verified` must be a boolean when
/// present (Synapse raises `M_INVALID_PARAM` otherwise); the numeric fields
/// are optional to stay in step with the nullable columns.
fn parse_room_key(raw: &JsonValue) -> Result<RoomKey> {
    let object = raw
        .as_object()
        .ok_or_else(|| ApiError::invalid_param("room key must be a JSON object"))?;
    let is_verified = match object.get("is_verified") {
        Some(JsonValue::Bool(value)) => Some(*value),
        Some(JsonValue::Null) | None => None,
        Some(_) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                ErrorKind::InvalidParam,
                "is_verified must be a boolean",
            ));
        }
    };
    let number = |field: &str| -> Result<Option<i32>> {
        match object.get(field) {
            None | Some(JsonValue::Null) => Ok(None),
            Some(JsonValue::Number(number)) => {
                let value = number.as_i64().unwrap_or(i64::from(i32::MAX));
                i32::try_from(value)
                    .map(Some)
                    .map_err(|_| ApiError::invalid_param(format!("{field} out of range")))
            }
            Some(_) => Err(ApiError::invalid_param(format!("{field} must be a number"))),
        }
    };
    let session_data = object
        .get("session_data")
        .cloned()
        .ok_or_else(|| ApiError::missing_param("session_data"))?;
    Ok(RoomKey {
        first_message_index: number("first_message_index")?,
        forwarded_count: number("forwarded_count")?,
        is_verified,
        session_data,
    })
}

/// Synapse `_should_replace_room_key`: verified beats unverified, then older
/// `first_message_index`, then lower `forwarded_count`. A stored NULL index or
/// count loses to any concrete value — Python raises on that comparison, and
/// "the new key tells us more" is the useful reading.
fn should_replace_room_key(current: &RoomKey, new: &RoomKey) -> bool {
    if new.is_verified == Some(true) && current.is_verified != Some(true) {
        return true;
    }
    if new.first_message_index.unwrap_or(i32::MAX) < current.first_message_index.unwrap_or(i32::MAX)
    {
        return true;
    }
    new.forwarded_count.unwrap_or(i32::MAX) < current.forwarded_count.unwrap_or(i32::MAX)
}

/// Parse the `version` query/path parameter. Synapse answers 404 for a
/// version that is not an integer ("it isn't there").
fn parse_version(version: &str) -> Result<i64> {
    version
        .parse()
        .map_err(|_| ApiError::not_found("Unknown backup version"))
}

/// The etag a version row carries; NULL reads as 0 (Synapse).
fn current_etag(version_info: &JsonDict) -> i64 {
    version_info
        .get("etag")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0)
}

/// Per-user limit for the whole `/room_keys/*` surface: Synapse keys its
/// `rc_message`-style buckets per user, and a backup upload is one action
/// regardless of how many sessions the batch carries.
const RC_ROOM_KEYS: shitpost_ephemeral::RateLimit = shitpost_ephemeral::RateLimit {
    burst_count: 60,
    rate_hz: 5.0,
};

/// Process-local leaky bucket for the no-Redis case, `key -> (performed, at)`.
///
/// Synapse's limiter is process-local per worker, so this fallback is the
/// faithful reading when the deployment has no shared store; Redis, when
/// configured, carries the bucket across processes instead.
static ROOM_KEYS_BUCKETS: LazyLock<Mutex<HashMap<String, (f64, Instant)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Resolve the caller (guests refused) and spend one action from their
/// `/room_keys/*` bucket. Every room-key endpoint starts here, so no path
/// escapes the limit.
async fn authed_room_keys_session(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Session> {
    let session = authed_session(ctx, request, false).await?;
    room_keys_rate_limit(ctx, &session).await?;
    Ok(session)
}

/// `429 M_LIMIT_EXCEEDED` with `Retry-After` once the caller's bucket is full.
async fn room_keys_rate_limit(ctx: &Ctx, session: &Session) -> Result<()> {
    let key = format!("room_keys:{}", session.user_id);
    let outcome = if ctx.temp.is_available() {
        ctx.temp
            .rate_limit(&key, RC_ROOM_KEYS, 1, true)
            .await
            .map_err(|error| ApiError::internal_error(format!("rate limit: {error}")))?
    } else {
        // The in-process bucket is per `Ctx` as well as per user: one `Ctx`
        // lives per process in production, and parallel unit tests each have
        // their own, so their buckets never bleed into one another.
        consume_room_keys_in_process(&format!("{key}:{:p}", ctx))
    };
    if outcome.allowed {
        Ok(())
    } else {
        Err(ApiError::limit_exceeded(
            outcome.retry_after.map(ruma::api::error::RetryAfter::Delay),
        ))
    }
}

/// [`RC_ROOM_KEYS`] over [`ROOM_KEYS_BUCKETS`].
fn consume_room_keys_in_process(key: &str) -> shitpost_ephemeral::RateLimitOutcome {
    let now = Instant::now();
    let mut buckets = ROOM_KEYS_BUCKETS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if buckets.len() > 1024 {
        buckets.retain(|_, (performed, at)| {
            *performed - at.elapsed().as_secs_f64() * RC_ROOM_KEYS.rate_hz > 0.0
        });
    }
    let (performed, at) = buckets.entry(key.to_owned()).or_insert((0.0, now));
    *performed = (*performed - at.elapsed().as_secs_f64() * RC_ROOM_KEYS.rate_hz).max(0.0);
    *at = now;
    let allowed = *performed + 1.0 <= RC_ROOM_KEYS.burst_count as f64;
    let retry_after = (!allowed).then(|| {
        std::time::Duration::from_secs_f64(
            (*performed + 1.0 - RC_ROOM_KEYS.burst_count as f64) / RC_ROOM_KEYS.rate_hz,
        )
    });
    if allowed {
        *performed += 1.0;
    }
    shitpost_ephemeral::RateLimitOutcome {
        allowed,
        retry_after,
    }
}

/// Synapse `get_room_keys`'s "make sure the backup version exists" step: a
/// deleted or never-created version is `404 M_NOT_FOUND`, never an empty 200
/// (`handlers/e2e_room_keys.py` raises `NotFoundError("Unknown backup
/// version")` before reading rows). The explicit version `GET` and `DELETE`
/// do not use this — they tolerate the `deleted` flag.
async fn require_backup_version(ctx: &Ctx, user_id: &str, version: i64) -> Result<()> {
    keys_repo::require_live_e2e_room_keys_version(&ctx.database, user_id, version)
        .await
        .map_err(db_error)?;
    Ok(())
}

fn raw_key_backup_data(value: &JsonValue) -> Result<Raw<KeyBackupData>> {
    Ok(Raw::from_json(
        to_raw_value(value).map_err(|error| ApiError::bad_json(error.to_string()))?,
    ))
}

fn raw_cross_signing_key(value: &JsonDict) -> Result<Raw<CrossSigningKey>> {
    Ok(Raw::from_json(
        to_raw_value(value).map_err(|error| ApiError::bad_json(error.to_string()))?,
    ))
}

fn raw_device_keys(value: &JsonDict) -> Result<Raw<DeviceKeys>> {
    Ok(Raw::from_json(
        to_raw_value(value).map_err(|error| ApiError::bad_json(error.to_string()))?,
    ))
}

fn raw_one_time_key(value: &JsonValue) -> Result<Raw<OneTimeKey>> {
    Ok(Raw::from_json(
        to_raw_value(value).map_err(|error| ApiError::bad_json(error.to_string()))?,
    ))
}

fn json_dict(value: &JsonValue) -> Result<JsonDict> {
    value
        .as_object()
        .cloned()
        .ok_or_else(|| ApiError::bad_json("expected a JSON object"))
}

/// Synapse `DeviceHandler.notify_device_update`: poke the device-list stream
/// for every room the user is joined to, so `/keys/changes` and `/sync` see
/// the change, then journal and queue the same update for remote residents.
pub(crate) async fn notify_device_update(
    ctx: &Ctx,
    txn: &DatabaseTransaction,
    user_id: &OwnedUserId,
    device_ids: &[OwnedDeviceId],
) -> Result<()> {
    if device_ids.is_empty() {
        return Ok(());
    }
    let room_ids: Vec<OwnedRoomId> = rooms::get_rooms_for_user(txn, user_id.as_str())
        .await
        .map_err(db_error)?
        .into_iter()
        .filter_map(|room_id| room_id.try_into().ok())
        .collect();
    let stream = devices::add_device_change_to_streams(txn, user_id, device_ids, &room_ids)
        .await
        .map_err(db_error)?;
    let Some(cluster) = &ctx.cluster else {
        return Ok(());
    };
    let destinations = shitpost_data::repo::federation_outbox::remote_destinations_for_user(
        txn,
        user_id.as_str(),
        ctx.config.server_name.as_str(),
    )
    .await
    .map_err(db_error)?;
    if destinations.is_empty() {
        return Ok(());
    }
    let keys = keys_repo::get_e2e_device_keys_for_cs_api(
        txn,
        device_ids
            .iter()
            .map(|device| (user_id.to_string(), Some(device.to_string()))),
    )
    .await
    .map_err(db_error)?;
    let stream = stream.unwrap_or_default();
    for device in device_ids {
        let key = keys
            .get(&(user_id.to_string(), device.to_string()))
            .cloned()
            .unwrap_or_default();
        let deleted = key.is_empty();
        let content = json!({
            "user_id": user_id,
            "device_id": device,
            "stream_id": stream,
            "keys": key,
            "deleted": deleted,
        });
        devices::record_device_list_federation_update(
            txn,
            ctx.config.server_name.as_str(),
            user_id,
            device,
            stream,
            content
                .as_object()
                .expect("device-list content is an object"),
            devices::DEFAULT_WRITER_INSTANCE,
        )
        .await
        .map_err(db_error)?;
        let id = format!("edu-{}-{}-{}", user_id, device, stream);
        for destination in &destinations {
            shitpost_data::repo::federation_outbox::enqueue_edu(
                txn,
                cluster.self_region(),
                destination,
                &id,
                "m.device_list_update",
                &content,
            )
            .await
            .map_err(db_error)?;
        }
    }
    Ok(())
}

/// Synapse `DeviceHandler.notify_user_signature_update`: record a
/// `user_signature_stream` change for each target user whose cross-signing
/// key received (or dropped) a signature, so `/keys/changes` reports it to
/// them and to the signer. The id comes from the device-list sequence and the
/// watermark moves in the same transaction, exactly like a device-list poke.
async fn notify_user_signature_update(
    txn: &DatabaseTransaction,
    from_user_id: &OwnedUserId,
    user_ids: &[String],
) -> Result<()> {
    if user_ids.is_empty() {
        return Ok(());
    }
    let stream_id =
        streams::stream_id_alloc::allocate_stream_ids(txn, devices::DEVICE_LISTS_STREAM, 1)
            .await
            .map_err(db_error)?[0];
    keys_repo::add_user_signature_changes(
        txn,
        stream_id,
        from_user_id.as_str(),
        user_ids.iter().map(String::as_str),
    )
    .await
    .map_err(db_error)?;
    streams::stream_positions::advance_stream_position(
        txn,
        devices::DEVICE_LISTS_STREAM,
        devices::DEFAULT_WRITER_INSTANCE,
        stream_id,
        true,
    )
    .await
    .map_err(db_error)?;
    Ok(())
}

/// Whether `user_id` is hosted here — Synapse `is_mine_id`.
fn is_local(ctx: &Ctx, user_id: &UserId) -> bool {
    user_id.server_name() == ctx.config.server_name
}

/// The instance map every stream token encodes against, read fresh (it is
/// never cached in process memory).
async fn stream_instances(ctx: &Ctx) -> Result<shitpost_core::StreamInstances> {
    crate::stream_instances(ctx).await
}

// ---------------------------------------------------------------------------
// POST /keys/upload — uploadKeys
// ---------------------------------------------------------------------------

/// New one-time keys accepted in one upload (Synapse `MAX_ONE_TIME_KEYS`).
const MAX_ONE_TIME_KEYS: usize = 100;

/// `POST /_matrix/client/v3/keys/upload` — uploadKeys
///
/// Synapse: `rest/client/keys.py:KeyUploadServlet` +
/// `handlers/e2e_keys.py:upload_keys_for_user`. Stores device identity keys,
/// one-time keys, and fallback keys, then answers with the remaining
/// one-time-key counts.
pub async fn upload_keys(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_session(ctx, &request, true).await?;
    let request = parse_request::<upload_keys::v3::Request>(request, 0)?;
    let device_id = session.device_id.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "To upload keys, you must pass device_id when authenticating",
        )
    })?;
    let time_now = now_ms();

    // The repository stores canonical JSON, so the ruma `Raw` fields are
    // decoded once here.
    let mut device_keys: Option<JsonDict> = None;
    if let Some(raw) = &request.device_keys {
        let value: JsonValue = raw
            .deserialize_as()
            .map_err(|error| ApiError::bad_json(error.to_string()))?;
        let object = json_dict(&value)?;
        if object.get("user_id").and_then(JsonValue::as_str) != Some(session.user_id.as_str()) {
            return Err(ApiError::bad_json(
                "Provided `user_id` in `device_keys` does not match that of the authenticated user",
            ));
        }
        if object.get("device_id").and_then(JsonValue::as_str) != Some(device_id.as_str()) {
            return Err(ApiError::bad_json(
                "Provided `device_id` in `device_keys` does not match that of the authenticated user device",
            ));
        }
        device_keys = Some(object);
    }

    // One-time keys: `algorithm:key_id` -> key. A key carrying
    // `fallback: true` is a fallback key (MSC2732) and leaves this list for
    // the fallback block; a missing or `false` flag is an ordinary one-time
    // key. Re-uploading the same id with different content is an error
    // (Synapse `_upload_one_time_keys_for_user`); the unique
    // (user, device, algorithm, key_id) constraint is the race backstop.
    let mut one_time_keys: Vec<(String, String, JsonDict)> = Vec::new();
    let mut fallback_keys = JsonDict::new();
    for (full_key_id, raw) in &request.one_time_keys {
        let (algorithm, key_id) = split_key_id(full_key_id.as_str())?;
        let value: JsonValue = raw
            .deserialize_as()
            .map_err(|error| ApiError::bad_json(error.to_string()))?;
        if value.get("fallback").and_then(JsonValue::as_bool) == Some(true) {
            fallback_keys.insert(full_key_id.to_string(), value);
        } else {
            one_time_keys.push((algorithm, key_id, json_dict(&value)?));
        }
    }
    for (key_id, raw) in &request.fallback_keys {
        let _ = split_key_id(key_id.as_str())?;
        let value: JsonValue = raw
            .deserialize_as()
            .map_err(|error| ApiError::bad_json(error.to_string()))?;
        fallback_keys.insert(key_id.to_string(), value);
    }

    let txn = ctx.database.begin().await.map_err(db_error)?;
    if let Some(device_keys) = device_keys {
        let changed = keys_repo::set_e2e_device_keys(
            &txn,
            session.user_id.as_str(),
            device_id.as_str(),
            time_now,
            &device_keys,
        )
        .await
        .map_err(db_error)?;
        if changed {
            notify_device_update(
                ctx,
                &txn,
                &session.user_id,
                std::slice::from_ref(&device_id),
            )
            .await?;
        }
        // Synapse `check_device_registered`: keys must not outlive a racing
        // device delete without a device row to belong to.
        devices::store_device(&txn, &session.user_id, &device_id, None)
            .await
            .map_err(db_error)?;
    }

    if !one_time_keys.is_empty() {
        let mut grouped: HashMap<String, Vec<String>> = HashMap::new();
        for (algorithm, key_id, _) in &one_time_keys {
            grouped
                .entry(algorithm.clone())
                .or_default()
                .push(key_id.clone());
        }
        // Only keys that are not stored yet count against Synapse's
        // MAX_ONE_TIME_KEYS (re-uploads are accepted on top of a full set).
        let mut new_keys = 0usize;
        for (algorithm, key_ids) in &grouped {
            let existing = keys_repo::get_e2e_one_time_keys(
                &txn,
                session.user_id.as_str(),
                device_id.as_str(),
                algorithm,
                key_ids.iter().map(String::as_str),
            )
            .await
            .map_err(db_error)?;
            for (key_algorithm, key_id, key) in &one_time_keys {
                if key_algorithm != algorithm {
                    continue;
                }
                match existing.get(key_id) {
                    Some(old)
                        if !one_time_keys_match(
                            &JsonValue::Object(old.clone()),
                            &JsonValue::Object(key.clone()),
                        ) =>
                    {
                        return Err(ApiError::new(
                            StatusCode::BAD_REQUEST,
                            ErrorKind::Unknown,
                            format!(
                                "One time key {algorithm}:{key_id} already exists. \
                                 Old key: {old:?}; new key: {key:?}"
                            ),
                        ));
                    }
                    Some(_) => {}
                    None => new_keys += 1,
                }
            }
        }
        if new_keys > MAX_ONE_TIME_KEYS {
            return Err(too_many_keys(format!(
                "Too many one time keys: at most {MAX_ONE_TIME_KEYS} new keys may be uploaded at once"
            )));
        }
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

    if !fallback_keys.is_empty() {
        keys_repo::set_e2e_fallback_keys(
            &txn,
            session.user_id.as_str(),
            device_id.as_str(),
            &fallback_keys,
        )
        .await
        .map_err(db_error)?;
    }

    let counts =
        keys_repo::count_e2e_one_time_keys(&txn, session.user_id.as_str(), device_id.as_str())
            .await
            .map_err(db_error)?;
    txn.commit().await.map_err(db_error)?;
    counts_response(counts)
}

/// Split an `algorithm:key_id` name the way Synapse does (`split(":")`).
pub(crate) fn split_key_id(full_key_id: &str) -> Result<(String, String)> {
    let mut parts = full_key_id.splitn(2, ':');
    match (parts.next(), parts.next()) {
        (Some(algorithm), Some(key_id)) if !algorithm.is_empty() && !key_id.is_empty() => {
            Ok((algorithm.to_owned(), key_id.to_owned()))
        }
        _ => Err(ApiError::bad_json(format!(
            "Invalid key id {full_key_id:?}. Expected \"<algorithm>:<key_id>\"."
        ))),
    }
}

/// A count as the wire's unsigned JSON integer.
fn count_uint(count: i64) -> ruma::UInt {
    ruma::UInt::new(count.max(0) as u64).unwrap_or(ruma::UInt::MAX)
}

/// `one_time_key_counts`, keyed by algorithm name.
fn counts_response(counts: HashMap<String, i32>) -> Result<Response> {
    let mut one_time_key_counts = BTreeMap::new();
    for (algorithm, count) in counts {
        one_time_key_counts.insert(
            OneTimeKeyAlgorithm::from(algorithm.as_str()),
            count_uint(i64::from(count)),
        );
    }
    let response = upload_keys::v3::Response::new(one_time_key_counts);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

// ---------------------------------------------------------------------------
// POST /keys/query — queryKeys
// ---------------------------------------------------------------------------

/// The federation endpoint that serves remote device and cross-signing keys.
const FEDERATION_QUERY_KEYS: &str = "/_matrix/federation/v1/user/keys/query";

/// The federation endpoint that serves remote one-time keys.
const FEDERATION_CLAIM_KEYS: &str = "/_matrix/federation/v1/user/keys/claim";

/// Remote-key wait when the client sends no `timeout` — the spec's
/// recommended 10 seconds.
const DEFAULT_REMOTE_KEY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Ceiling for a client `timeout`: the service deadline layer answers `408`
/// at 30 s, so waiting longer cannot reach the client.
const MAX_REMOTE_KEY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The per-request wait budget for remote key queries: the client's `timeout`
/// (zero returns without waiting), capped by the request deadline.
fn remote_key_wait(timeout: Option<std::time::Duration>) -> std::time::Duration {
    timeout
        .unwrap_or(DEFAULT_REMOTE_KEY_TIMEOUT)
        .min(MAX_REMOTE_KEY_TIMEOUT)
}

/// Wait for one remote key reply, turning the elapsed budget into a per-domain
/// `504` failure instead of failing the whole request.
async fn awaited_remote_keys(
    wait: std::time::Duration,
    reply: impl Future<Output = std::result::Result<JsonDict, (u16, String)>>,
) -> std::result::Result<JsonDict, (u16, String)> {
    match tokio::time::timeout(wait, reply).await {
        Ok(reply) => reply,
        Err(_) => Err((
            StatusCode::GATEWAY_TIMEOUT.as_u16(),
            format!(
                "Remote server did not answer within {} ms",
                wait.as_millis()
            ),
        )),
    }
}

/// One signed federation key request. A `200` yields the reply body; a
/// non-200, a transport failure (reported as `502`), or a body that is not a
/// JSON object yields `(status, reason)` for the per-domain failure entry.
async fn federated_keys_post(
    ctx: &Ctx,
    domain: &str,
    uri: &str,
    body: &JsonValue,
) -> std::result::Result<JsonDict, (u16, String)> {
    let (status, bytes) = crate::directory::federation_post(ctx, domain, uri, body)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY.as_u16(), error.to_string()))?;
    if status != StatusCode::OK.as_u16() {
        return Err((status, format!("Remote server answered {status}")));
    }
    let value: JsonValue = serde_json::from_slice(&bytes).map_err(|error| {
        (
            StatusCode::BAD_GATEWAY.as_u16(),
            format!("Bad remote JSON: {error}"),
        )
    })?;
    match value {
        JsonValue::Object(object) => Ok(object),
        _ => Err((
            StatusCode::BAD_GATEWAY.as_u16(),
            "Remote key reply is not an object".to_owned(),
        )),
    }
}

/// Record a per-destination failure in the response's `failures` map.
fn per_domain_failure(
    failures: &mut BTreeMap<String, JsonValue>,
    domain: &str,
    (status, message): (u16, String),
) {
    failures.insert(
        domain.to_owned(),
        json!({"status": status, "message": message}),
    );
}

/// Fold a remote server's own `failures` map into ours.
fn merge_remote_failures(failures: &mut BTreeMap<String, JsonValue>, remote: Option<&JsonValue>) {
    let Some(remote) = remote.and_then(JsonValue::as_object) else {
        return;
    };
    for (server, failure) in remote {
        failures.insert(server.clone(), failure.clone());
    }
}

/// A remote key-query reply, before conversion into ruma's raw-key maps.
#[derive(Default, serde::Deserialize)]
struct RemoteKeyReply {
    #[serde(default)]
    device_keys: BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceId, JsonDict>>,
    #[serde(default)]
    master_keys: BTreeMap<OwnedUserId, JsonDict>,
    #[serde(default)]
    self_signing_keys: BTreeMap<OwnedUserId, JsonDict>,
    #[serde(default)]
    user_signing_keys: BTreeMap<OwnedUserId, JsonDict>,
    #[serde(default)]
    failures: BTreeMap<String, JsonValue>,
}

/// Fold one remote key-query reply into the response maps.
///
/// Returns the reply's device dicts per user so the caller can refresh the
/// remote-device cache with exactly what the server answered.
#[allow(clippy::too_many_arguments)]
fn merge_remote_keys(
    reply: JsonDict,
    device_keys: &mut BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceId, Raw<DeviceKeys>>>,
    master_keys: &mut BTreeMap<OwnedUserId, Raw<CrossSigningKey>>,
    self_signing_keys: &mut BTreeMap<OwnedUserId, Raw<CrossSigningKey>>,
    user_signing_keys: &mut BTreeMap<OwnedUserId, Raw<CrossSigningKey>>,
    failures: &mut BTreeMap<String, JsonValue>,
) -> std::result::Result<Vec<(OwnedUserId, Vec<JsonDict>)>, String> {
    let reply: RemoteKeyReply =
        serde_json::from_value(JsonValue::Object(reply)).map_err(|error| error.to_string())?;
    let mut resynced = Vec::with_capacity(reply.device_keys.len());
    for (user_id, devices) in &reply.device_keys {
        let mut cached = Vec::with_capacity(devices.len());
        for (device_id, device) in devices {
            let keys = raw_device_keys(device).map_err(|error| error.to_string())?;
            device_keys
                .entry(user_id.clone())
                .or_default()
                .insert(device_id.clone(), keys);
            let mut device = device.clone();
            device
                .entry("device_id".to_owned())
                .or_insert_with(|| JsonValue::String(device_id.to_string()));
            cached.push(device);
        }
        resynced.push((user_id.clone(), cached));
    }
    for (user_id, key) in &reply.master_keys {
        master_keys.insert(
            user_id.clone(),
            raw_cross_signing_key(key).map_err(|error| error.to_string())?,
        );
    }
    for (user_id, key) in &reply.self_signing_keys {
        self_signing_keys.insert(
            user_id.clone(),
            raw_cross_signing_key(key).map_err(|error| error.to_string())?,
        );
    }
    for (user_id, key) in &reply.user_signing_keys {
        user_signing_keys.insert(
            user_id.clone(),
            raw_cross_signing_key(key).map_err(|error| error.to_string())?,
        );
    }
    merge_remote_failures(
        failures,
        Some(&JsonValue::Object(
            reply
                .failures
                .into_iter()
                .collect::<serde_json::Map<_, _>>(),
        )),
    );
    Ok(resynced)
}

/// A remote key-claim reply, before conversion into ruma's raw-key maps.
#[derive(Default, serde::Deserialize)]
struct RemoteClaimReply {
    #[serde(default)]
    one_time_keys:
        BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceId, BTreeMap<OwnedOneTimeKeyId, JsonValue>>>,
    #[serde(default)]
    failures: BTreeMap<String, JsonValue>,
}

/// Fold one remote key-claim reply into the response map.
fn merge_remote_claims(
    reply: JsonDict,
    one_time_keys: &mut BTreeMap<
        OwnedUserId,
        BTreeMap<OwnedDeviceId, BTreeMap<OwnedOneTimeKeyId, Raw<OneTimeKey>>>,
    >,
    failures: &mut BTreeMap<String, JsonValue>,
) -> std::result::Result<(), String> {
    let reply: RemoteClaimReply =
        serde_json::from_value(JsonValue::Object(reply)).map_err(|error| error.to_string())?;
    for (user_id, devices) in &reply.one_time_keys {
        for (device_id, keys) in devices {
            for (key_id, key) in keys {
                let key = raw_one_time_key(key).map_err(|error| error.to_string())?;
                one_time_keys
                    .entry(user_id.clone())
                    .or_default()
                    .entry(device_id.clone())
                    .or_default()
                    .insert(key_id.clone(), key);
            }
        }
    }
    failures.extend(reply.failures);
    Ok(())
}

/// `POST /_matrix/client/v3/keys/query` — queryKeys
///
/// Synapse: `rest/client/keys.py:KeyQueryServlet` +
/// `handlers/e2e_keys.py:query_devices` + `query_local_devices` +
/// `get_cross_signing_keys_from_cache`. Local users are served from the
/// repository; remote users with a fresh durable device cache are served from
/// it, the rest are split per destination server and queried over signed
/// federation, one concurrent request per server. A user's cache is marked
/// stale for the duration of the resync and unmarked by the reply. A failure
/// for a server is recorded under `failures` while the others still answer.
pub async fn query_keys(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_session(ctx, &request, true).await?;
    let request = parse_request::<get_keys::v3::Request>(request, 0)?;

    let mut local_query: Vec<(String, Option<String>)> = Vec::new();
    let mut remote_users: BTreeMap<String, BTreeMap<OwnedUserId, Vec<OwnedDeviceId>>> =
        BTreeMap::new();
    for (user_id, device_ids) in &request.device_keys {
        if !is_local(ctx, user_id) {
            remote_users
                .entry(user_id.server_name().as_str().to_owned())
                .or_default()
                .insert(user_id.clone(), device_ids.clone());
            continue;
        }
        if device_ids.is_empty() {
            local_query.push((user_id.to_string(), None));
        } else {
            for device_id in device_ids {
                local_query.push((user_id.to_string(), Some(device_id.to_string())));
            }
        }
    }

    // Every queried user appears in the result map, even with no devices
    // (Synapse `query_local_devices` seeds an empty entry).
    let mut device_keys: BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceId, Raw<DeviceKeys>>> =
        BTreeMap::new();
    for user_id in request.device_keys.keys() {
        device_keys.entry(user_id.clone()).or_default();
    }

    let stored = keys_repo::get_e2e_device_keys_for_cs_api(&ctx.database, local_query)
        .await
        .map_err(db_error)?;
    for ((user_id, device_id), device_info) in stored {
        let Ok(user_id) = user_id.parse::<OwnedUserId>() else {
            continue;
        };
        let device_id = OwnedDeviceId::from(device_id.as_str());
        device_keys
            .entry(user_id)
            .or_default()
            .insert(device_id, raw_device_keys(&device_info)?);
    }

    // Cross-signing keys: everyone sees master and self-signing keys; a user
    // only ever sees their own user-signing key (Synapse
    // `get_cross_signing_keys_from_cache`). The requester's own signatures
    // over the returned keys are folded in (Synapse
    // `get_e2e_cross_signing_keys_bulk(user_ids, from_user_id)`), so a client
    // can see which keys it has already signed.
    let local_user_ids: Vec<&str> = request
        .device_keys
        .keys()
        .filter(|user_id| is_local(ctx, user_id))
        .map(|user_id| user_id.as_str())
        .collect();
    let cross_signing = keys_repo::get_e2e_cross_signing_keys_bulk_with_signatures(
        &ctx.database,
        local_user_ids,
        session.user_id.as_str(),
    )
    .await
    .map_err(db_error)?;
    let mut master_keys = BTreeMap::new();
    let mut self_signing_keys = BTreeMap::new();
    let mut user_signing_keys = BTreeMap::new();
    for (user_id, key_types) in cross_signing {
        let Ok(user_id) = user_id.parse::<OwnedUserId>() else {
            continue;
        };
        if let Some(master) = key_types.get("master") {
            master_keys.insert(user_id.clone(), raw_cross_signing_key(master)?);
        }
        if let Some(self_signing) = key_types.get("self_signing") {
            self_signing_keys.insert(user_id.clone(), raw_cross_signing_key(self_signing)?);
        }
        if user_id == session.user_id
            && let Some(user_signing) = key_types.get("user_signing")
        {
            user_signing_keys.insert(user_id.clone(), raw_cross_signing_key(user_signing)?);
        }
    }

    // Remote users whose device list is in the durable cache (known
    // extremity, no stale mark) are served from it without a federation
    // round-trip — Synapse `_query_devices_for_destination`'s cached path.
    let remote_user_ids: Vec<OwnedUserId> = remote_users
        .values()
        .flat_map(|users| users.keys().cloned())
        .collect();
    let cached_users = devices::get_users_whose_devices_are_cached(&ctx.database, &remote_user_ids)
        .await
        .map_err(db_error)?;
    for user_id in &cached_users {
        let requested = request.device_keys.get(user_id);
        let cached = devices::get_cached_device_content_for_user(&ctx.database, user_id)
            .await
            .map_err(db_error)?;
        for (device_id, device) in cached {
            if requested.is_some_and(|ids| !ids.is_empty() && !ids.contains(&device_id)) {
                continue;
            }
            device_keys
                .entry(user_id.clone())
                .or_default()
                .insert(device_id, raw_device_keys(&device)?);
        }
    }
    for users in remote_users.values_mut() {
        users.retain(|user_id, _| !cached_users.contains(user_id));
    }
    remote_users.retain(|_, users| !users.is_empty());

    // Everything left needs a resync: mark the cache stale before asking, so a
    // crash mid-request leaves it marked; the successful path below clears the
    // mark again (Synapse `multi_user_device_resync` /
    // `mark_remote_users_device_caches_as_stale`).
    let to_resync: Vec<OwnedUserId> = remote_users
        .values()
        .flat_map(|users| users.keys().cloned())
        .collect();
    if !to_resync.is_empty() {
        let txn = ctx.database.begin().await.map_err(db_error)?;
        devices::mark_remote_users_device_caches_as_stale(&txn, &to_resync, now_ms())
            .await
            .map_err(db_error)?;
        txn.commit().await.map_err(db_error)?;
    }

    // One signed request per destination, each carrying only that server's
    // users (Synapse `query_remote_devices`). The client's `timeout` bounds
    // each remote wait; an elapsed wait is a per-domain `504` failure.
    let wait = remote_key_wait(request.timeout);
    let remote_requests = remote_users.iter().map(|(domain, users)| async move {
        let body = json!({"device_keys": users});
        let result = awaited_remote_keys(
            wait,
            federated_keys_post(ctx, domain, FEDERATION_QUERY_KEYS, &body),
        )
        .await;
        (domain.as_str(), result)
    });
    let remote_results = futures_util::future::join_all(remote_requests).await;

    let mut failures = BTreeMap::new();
    for (domain, result) in remote_results {
        let result = result.and_then(|reply| {
            merge_remote_keys(
                reply,
                &mut device_keys,
                &mut master_keys,
                &mut self_signing_keys,
                &mut user_signing_keys,
                &mut failures,
            )
            .map_err(|message| (StatusCode::BAD_GATEWAY.as_u16(), message))
        });
        match result {
            Ok(resynced) => {
                // A successful resync replaces that user's cache and clears
                // the stale mark, so the next query is answered locally.
                let txn = ctx.database.begin().await.map_err(db_error)?;
                for user_id in remote_users
                    .get(domain)
                    .into_iter()
                    .flatten()
                    .map(|(u, _)| u)
                {
                    let devices = resynced
                        .iter()
                        .find(|(user, _)| *user == *user_id)
                        .map(|(_, devices)| devices.as_slice())
                        .unwrap_or(&[]);
                    devices::update_remote_device_list_cache(&txn, user_id, devices, 0)
                        .await
                        .map_err(db_error)?;
                    devices::mark_remote_user_device_cache_as_valid(&txn, user_id)
                        .await
                        .map_err(db_error)?;
                }
                txn.commit().await.map_err(db_error)?;
            }
            Err(failure) => per_domain_failure(&mut failures, domain, failure),
        }
    }

    let mut response = get_keys::v3::Response::new();
    response.failures = failures;
    response.device_keys = device_keys;
    response.master_keys = master_keys;
    response.self_signing_keys = self_signing_keys;
    response.user_signing_keys = user_signing_keys;
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

// ---------------------------------------------------------------------------
// POST /keys/claim — claimKeys
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/v3/keys/claim` — claimKeys
///
/// Synapse: `rest/client/keys.py:OneTimeKeyServlet` +
/// `handlers/e2e_keys.py:claim_one_time_keys` + `claim_local_one_time_keys`.
/// Claims one one-time key per (user, device, algorithm), oldest first,
/// falling back to the fallback key when none remain. Remote users are split
/// per destination server and claimed over signed federation, one concurrent
/// request per server, with a failure for a server recorded under `failures`
/// while the others still answer.
pub async fn claim_keys(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let _session = authed_session(ctx, &request, true).await?;
    let request = parse_request::<claim_keys::v3::Request>(request, 0)?;

    // Synapse hard-codes a count of 1 for the stable endpoint.
    let mut local_query: Vec<(String, String, String, u32)> = Vec::new();
    let mut remote_users: BTreeMap<
        String,
        BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceId, OneTimeKeyAlgorithm>>,
    > = BTreeMap::new();
    for (user_id, devices) in &request.one_time_keys {
        if !is_local(ctx, user_id) {
            remote_users
                .entry(user_id.server_name().as_str().to_owned())
                .or_default()
                .insert(user_id.clone(), devices.clone());
            continue;
        }
        for (device_id, algorithm) in devices {
            local_query.push((
                user_id.to_string(),
                device_id.to_string(),
                algorithm.to_string(),
                1,
            ));
        }
    }

    let (otk_results, missing) =
        keys_repo::claim_e2e_one_time_keys_with_missing(&ctx.database, local_query)
            .await
            .map_err(db_error)?;

    // Fallback keys only fill a shortfall on the stable endpoint
    // (`always_include_fallback_keys = False`), and the claimed fallback is
    // marked used so `/sync` reports it as consumed.
    let fallback_query: Vec<(String, String, String, bool)> = missing
        .into_iter()
        .map(|((user_id, device_id, algorithm), _)| (user_id, device_id, algorithm, true))
        .collect();
    let fallback_results = keys_repo::claim_e2e_fallback_keys(&ctx.database, fallback_query)
        .await
        .map_err(db_error)?;

    let mut merged: BTreeMap<
        OwnedUserId,
        BTreeMap<OwnedDeviceId, BTreeMap<OwnedOneTimeKeyId, Raw<OneTimeKey>>>,
    > = BTreeMap::new();
    for result in [otk_results, fallback_results] {
        for (user_id, devices) in result {
            let Ok(user_id) = user_id.parse::<OwnedUserId>() else {
                continue;
            };
            for (device_id, keys) in devices {
                let device_id = OwnedDeviceId::from(device_id.as_str());
                for (key_id, key) in keys {
                    let Ok(key_id) = key_id.parse::<OwnedOneTimeKeyId>() else {
                        continue;
                    };
                    merged
                        .entry(user_id.clone())
                        .or_default()
                        .entry(device_id.clone())
                        .or_default()
                        .insert(key_id, raw_one_time_key(&key)?);
                }
            }
        }
    }

    // One signed request per destination, each carrying only that server's
    // users (Synapse `claim_remote_one_time_keys`). The client's `timeout`
    // bounds each remote wait; an elapsed wait is a per-domain `504` failure.
    let wait = remote_key_wait(request.timeout);
    let remote_requests = remote_users.iter().map(|(domain, users)| async move {
        let body = json!({"one_time_keys": users});
        let result = awaited_remote_keys(
            wait,
            federated_keys_post(ctx, domain, FEDERATION_CLAIM_KEYS, &body),
        )
        .await;
        (domain.as_str(), result)
    });
    let remote_results = futures_util::future::join_all(remote_requests).await;

    let mut failures = BTreeMap::new();
    for (domain, result) in remote_results {
        let result = result.and_then(|reply| {
            merge_remote_claims(reply, &mut merged, &mut failures)
                .map_err(|message| (StatusCode::BAD_GATEWAY.as_u16(), message))
        });
        if let Err(failure) = result {
            per_domain_failure(&mut failures, domain, failure);
        }
    }

    let mut response = claim_keys::v3::Response::new(merged);
    response.failures = failures;
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

// ---------------------------------------------------------------------------
// GET /keys/changes — getKeysChanges
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/keys/changes` — getKeysChanges
///
/// Synapse: `rest/client/keys.py:KeyChangesServlet` +
/// `handlers/device.py:get_user_ids_changed` +
/// `generate_sync_entry_for_device_list`. The `to` parameter is accepted and
/// ignored, exactly as Synapse ignores it; the window is `(from, now]`.
pub async fn get_keys_changes(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_session(ctx, &request, true).await?;
    let request = parse_request::<get_key_changes::v3::Request>(request, 0)?;

    let instances = stream_instances(ctx).await?;
    let from_token = shitpost_core::StreamToken::decode(&request.from, &instances)
        .map_err(|error| ApiError::invalid_param(error.0))?;
    let from_stream_id = from_token.device_list_key.get_max_stream_pos();
    let to_stream_id =
        streams::stream_positions::get_current_token(&ctx.database, devices::DEVICE_LISTS_STREAM)
            .await
            .map_err(db_error)?;
    let now_room_token = events::get_current_room_stream_token(&ctx.database)
        .await
        .map_err(db_error)?;

    // Synapse `joined_room_ids = get_rooms_for_user(user_id)`: the rooms the
    // caller is in *now* — historic memberships must not leak into `changed`.
    let joined_rooms: HashSet<String> =
        rooms::get_rooms_for_user(&ctx.database, session.user_id.as_str())
            .await
            .map_err(db_error)?;

    // -- membership deltas over the room stream window ----------------------
    // Synapse `get_user_ids_changed` steps 1 and 2, the
    // `newly_joined_*` / `newly_left_*` sets it feeds
    // `generate_sync_entry_for_device_list` with.
    let mut newly_joined_rooms: HashSet<String> = HashSet::new();
    let mut newly_left_rooms: HashSet<String> = HashSet::new();
    let own_membership = state::get_current_state_delta_membership_changes_for_user(
        &ctx.database,
        session.user_id.as_str(),
        Some(from_token.room_key.clone()),
        now_room_token.clone(),
    )
    .await
    .map_err(db_error)?;
    for change in membership_transitions(ctx, own_membership).await? {
        if change.new_membership.as_deref() == Some("join") {
            if change.prev_membership.as_deref() != Some("join") {
                newly_joined_rooms.insert(change.room_id.clone());
                newly_left_rooms.remove(&change.room_id);
            }
        } else if change.prev_membership.as_deref() == Some("join") {
            newly_joined_rooms.remove(&change.room_id);
            newly_left_rooms.insert(change.room_id);
        }
    }

    let joined_room_list: Vec<String> = joined_rooms.iter().cloned().collect();
    let room_membership = state::get_current_state_membership_deltas_for_rooms(
        &ctx.database,
        &joined_room_list,
        Some(from_token.room_key.clone()),
        now_room_token,
    )
    .await
    .map_err(db_error)?;
    let mut newly_joined_or_invited_or_knocked_users: HashSet<OwnedUserId> = HashSet::new();
    let mut newly_left_users: HashSet<OwnedUserId> = HashSet::new();
    for change in membership_transitions(ctx, room_membership).await? {
        let Ok(user_id) = change.user_id.parse::<OwnedUserId>() else {
            continue;
        };
        let joined_invited_knocked = |membership: &Option<String>| {
            matches!(membership.as_deref(), Some("join" | "invite" | "knock"))
        };
        if joined_invited_knocked(&change.new_membership) {
            if !joined_invited_knocked(&change.prev_membership) {
                newly_joined_or_invited_or_knocked_users.insert(user_id.clone());
                newly_left_users.remove(&user_id);
            }
        } else if joined_invited_knocked(&change.prev_membership) {
            newly_joined_or_invited_or_knocked_users.remove(&user_id);
            newly_left_users.insert(user_id);
        }
    }

    // -- generate_sync_entry_for_device_list --------------------------------
    // Step 1a: device-list changes of users sharing a room with the caller
    // (and the caller's own devices).
    let mut changed = devices::get_user_ids_changed(
        &ctx.database,
        &session.user_id,
        from_stream_id,
        to_stream_id,
    )
    .await
    .map_err(db_error)?;

    // Step 1b: everyone in a room the caller newly joined, plus the users who
    // newly joined / were invited to / knocked on a room the caller is in.
    for room_id in &newly_joined_rooms {
        for user_id in rooms::get_users_in_room(&ctx.database, room_id)
            .await
            .map_err(db_error)?
        {
            if let Ok(user_id) = user_id.parse::<OwnedUserId>() {
                newly_joined_or_invited_or_knocked_users.insert(user_id);
            }
        }
    }
    changed.extend(newly_joined_or_invited_or_knocked_users);

    // Synapse `get_users_whose_signatures_changed(user_id, from_key)`:
    // users whose cross-signing key received (or dropped) our signatures,
    // plus ourselves when we signed someone else's key.
    changed.extend(
        keys_repo::get_users_whose_signatures_changed(
            &ctx.database,
            session.user_id.as_str(),
            from_stream_id,
            to_stream_id,
        )
        .await
        .map_err(db_error)?
        .into_iter()
        .filter_map(|user_id| user_id.parse::<OwnedUserId>().ok()),
    );

    // `left`: users we no longer track — everyone in a room the caller newly
    // left, plus users who left a shared room, minus anyone still shared.
    let mut left = newly_left_users;
    for room_id in &newly_left_rooms {
        for user_id in rooms::get_users_in_room(&ctx.database, room_id)
            .await
            .map_err(db_error)?
        {
            if let Ok(user_id) = user_id.parse::<OwnedUserId>() {
                left.insert(user_id);
            }
        }
    }
    let left_user_ids: Vec<String> = left.iter().map(|user_id| user_id.to_string()).collect();
    let shared_check = rooms::get_rooms_for_users(&ctx.database, &left_user_ids)
        .await
        .map_err(db_error)?;
    for (user_id, rooms_still_shared) in shared_check {
        if rooms_still_shared
            .iter()
            .any(|room_id| joined_rooms.contains(room_id))
            && let Ok(user_id) = user_id.parse::<OwnedUserId>()
        {
            left.remove(&user_id);
        }
    }

    let response = get_key_changes::v3::Response::new(
        changed.into_iter().collect(),
        left.into_iter().collect(),
    );
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// Synapse `CurrentStateDeltaMembership` distilled to what
/// `get_user_ids_changed` reads: each delta's membership transition.
struct MembershipTransition {
    room_id: String,
    user_id: String,
    new_membership: Option<String>,
    prev_membership: Option<String>,
}

/// Resolve `event_id` / `prev_event_id` into membership strings (Synapse's
/// `get_membership_from_event_ids` join). A delta with no `event_id` is a
/// server-wide leave: membership defaults to `"leave"`, and the row is
/// dropped when the previous membership already was `"leave"` (Synapse's
/// dedup of the follow-up delete-all rows).
async fn membership_transitions(
    ctx: &Ctx,
    deltas: Vec<shitpost_data::repo::state::MembershipDelta>,
) -> Result<Vec<MembershipTransition>> {
    let mut event_ids: Vec<String> = Vec::new();
    for delta in &deltas {
        if let Some(event_id) = &delta.event_id {
            event_ids.push(event_id.clone());
        }
        if let Some(prev_event_id) = &delta.prev_event_id {
            event_ids.push(prev_event_id.clone());
        }
    }
    let memberships = rooms::get_memberships_for_event_ids(&ctx.database, &event_ids)
        .await
        .map_err(db_error)?;
    let membership_of = |event_id: Option<&String>| -> Option<String> {
        event_id
            .and_then(|id| memberships.get(id))
            .map(|(_, membership)| membership.clone())
    };

    let mut out = Vec::with_capacity(deltas.len());
    for delta in deltas {
        let prev_membership = membership_of(delta.prev_event_id.as_ref());
        if delta.event_id.is_none() && prev_membership.as_deref() == Some("leave") {
            continue;
        }
        let new_membership = match &delta.event_id {
            None => Some("leave".to_owned()),
            Some(event_id) => Some(
                memberships
                    .get(event_id)
                    .map(|(_, membership)| membership.clone())
                    .unwrap_or_else(|| "leave".to_owned()),
            ),
        };
        out.push(MembershipTransition {
            room_id: delta.room_id,
            user_id: delta.state_key,
            new_membership,
            prev_membership,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// POST /keys/device_signing/upload — uploadCrossSigningKeys
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/v3/keys/device_signing/upload` — uploadCrossSigningKeys
///
/// Synapse: `rest/client/keys.py:SigningKeyUploadServlet` and
/// `handlers/e2e_keys.py:upload_signing_keys_for_user`, `has_different_keys`,
/// `check_cross_signing_setup`. First-time setup is allowed without UIA
/// (MSC3967); replacing existing keys requires UIA unless the master key
/// carries a live replacement grant (MSC4190) or the caller is an appservice.
pub async fn upload_cross_signing_keys(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_session(ctx, &request, false).await?;
    let original = request.clone();
    // The body is kept as free JSON — the handler stores canonical JSON and
    // UIAA reads the `auth` block out of the same object (Synapse hands the
    // raw request body to both). The ruma parse gates the request shape.
    let client_body: JsonValue = serde_json::from_slice(original.body())
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    let _request = parse_request::<upload_signing_keys::v3::Request>(request, 0)?;
    let body = json_dict(&client_body)?;

    let mut submitted: Vec<(&'static str, String, JsonDict)> = Vec::new();
    for (field, key_type) in [
        ("master_key", "master"),
        ("self_signing_key", "self_signing"),
        ("user_signing_key", "user_signing"),
    ] {
        if let Some(value) = body.get(field) {
            submitted.push((field, key_type.to_owned(), json_dict(value)?));
        }
    }

    // Resending exactly the stored keys is a 200 without a UIA prompt.
    if !has_different_keys(ctx, session.user_id.as_str(), &body).await? {
        let response = upload_signing_keys::v3::Response::new();
        return Ok(response
            .try_into_http_response::<Vec<u8>>()?
            .map(axum::body::Body::from));
    }

    // The keys differ. First-time setup needs no UIA; a replacement does.
    let (cross_signing_setup, master_replaceable_without_uia) =
        check_cross_signing_setup(ctx, session.user_id.as_str()).await?;
    if cross_signing_setup && session.appservice_id.is_none() && !master_replaceable_without_uia {
        // Synapse `validate_user_via_ui_auth(..., "reset the device signing key
        // on your account", can_skip_ui_auth=False)`: the flow is the password
        // reauth stage, and an uncovered stage is the UIAA 401.
        let has_password = shitpost_data::repo::accounts::get_user_password_hash(
            &ctx.database,
            session.user_id.as_str(),
        )
        .await?
        .is_some();
        let flows = crate::auth::login::reauth_flows(has_password);
        match crate::auth::uia::check_ui_auth(
            ctx,
            &original,
            &flows,
            &client_body,
            "reset the device signing key on your account",
            None,
            Some(session.user_id.as_str()),
        )
        .await?
        {
            crate::auth::uia::Checked::More { error, .. } => return Err(error),
            crate::auth::uia::Checked::Done(outcome) => {
                // Synapse's tail of `validate_user_via_ui_auth`: the stage
                // result is the user the stage authenticated, and it must be
                // the requester — a password that authenticated anyone else
                // is `403 M_FORBIDDEN` ("Invalid auth").
                let mut matched = false;
                for flow in &flows {
                    for stage in flow {
                        if let Some(value) = outcome.creds.get(stage) {
                            matched = true;
                            if value.as_str() != Some(session.user_id.as_str()) {
                                return Err(ApiError::forbidden("Invalid auth"));
                            }
                        }
                    }
                }
                if !matched {
                    return Err(ApiError::forbidden("Invalid auth"));
                }
            }
        }
    }

    upload_signing_keys_for_user(ctx, &session.user_id, &submitted).await?;

    let response = upload_signing_keys::v3::Response::new();
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// Synapse `E2eKeysHandler.check_cross_signing_setup`:
/// `(set up, master key replaceable without UIA)`.
async fn check_cross_signing_setup(ctx: &Ctx, user_id: &str) -> Result<(bool, bool)> {
    let (exists, updatable_before) =
        keys_repo::get_master_cross_signing_key_updatable_before(&ctx.database, user_id)
            .await
            .map_err(db_error)?;
    let replaceable = updatable_before.is_some_and(|deadline| now_ms() < deadline);
    Ok((exists, replaceable))
}

/// Synapse `E2eKeysHandler.has_different_keys`: true on the first submitted
/// key that differs from the stored one (inserts and replacements both count).
async fn has_different_keys(ctx: &Ctx, user_id: &str, body: &JsonDict) -> Result<bool> {
    for (field, db_key) in [
        ("master_key", "master"),
        ("self_signing_key", "self_signing"),
        ("user_signing_key", "user_signing"),
    ] {
        let Some(submitted) = body.get(field) else {
            continue;
        };
        let stored = keys_repo::get_e2e_cross_signing_key(&ctx.database, user_id, Some(db_key))
            .await
            .map_err(db_error)?;
        match stored.get(db_key) {
            Some(stored) if JsonValue::Object(stored.clone()) == *submitted => {}
            _ => return Ok(true),
        }
    }
    Ok(false)
}

/// Synapse `E2eKeysHandler.upload_signing_keys_for_user`: validate the master
/// key, require the other keys to be signed by it, then store.
async fn upload_signing_keys_for_user(
    ctx: &Ctx,
    user_id: &OwnedUserId,
    submitted: &[(&'static str, String, JsonDict)],
) -> Result<()> {
    let get = |key_type: &str| {
        submitted
            .iter()
            .find(|(_, submitted_type, _)| submitted_type == key_type)
            .map(|(_, _, key)| key)
    };

    // Master key: validated standalone when uploaded, loaded otherwise — the
    // other keys must carry its signature.
    let master_key = match get("master") {
        Some(master_key) => {
            check_cross_signing_key(master_key, user_id.as_str(), "master", None)?;
            master_key.clone()
        }
        None => {
            keys_repo::get_e2e_cross_signing_key(&ctx.database, user_id.as_str(), Some("master"))
                .await
                .map_err(db_error)?
                .remove("master")
                .ok_or_else(|| ApiError::missing_param("No master key available"))?
        }
    };
    let (master_key_id, master_public_key) = cross_signing_verify_key(&master_key)
        .map_err(|_| ApiError::invalid_param("Invalid master key"))?;
    if !master_key_id.contains(':') {
        return Err(ApiError::invalid_param("Invalid master key"));
    }

    if let Some(self_signing_key) = get("self_signing") {
        check_cross_signing_key(
            self_signing_key,
            user_id.as_str(),
            "self_signing",
            Some((master_key_id.as_str(), master_public_key.as_slice())),
        )?;
    }
    if let Some(user_signing_key) = get("user_signing") {
        check_cross_signing_key(
            user_signing_key,
            user_id.as_str(),
            "user_signing",
            Some((master_key_id.as_str(), master_public_key.as_slice())),
        )?;
    }

    // Store in one transaction: each key row allocates its stream id from the
    // **device-list** sequence inside that transaction (Synapse's
    // `user_signature_stream` and `device_lists_stream` share
    // `_device_list_id_gen`; `e2e_cross_signing_keys.stream_id` is that shared
    // id space, so `/keys/changes` windows these rows against `device_list_key`
    // tokens), and the pubkey is reserved in the `devices` namespace so a real
    // device can never take the name.
    let txn = ctx.database.begin().await.map_err(db_error)?;
    let mut notify: Vec<OwnedDeviceId> = Vec::new();
    let mut user_signing_uploaded = false;
    let mut max_stream_id = 0;
    for (field, key_type, key) in submitted {
        let stream_id =
            streams::stream_id_alloc::allocate_stream_ids(&txn, devices::DEVICE_LISTS_STREAM, 1)
                .await
                .map_err(db_error)?[0];
        max_stream_id = max_stream_id.max(stream_id);
        keys_repo::set_e2e_cross_signing_key(&txn, user_id.as_str(), key_type, key, stream_id)
            .await
            .map_err(db_error)?;
        // Master and self-signing key updates match device-list semantics:
        // everyone sharing an encrypted room is notified. User-signing key
        // updates notify only the user, through the user-signature stream
        // (Synapse `notify_user_signature_update(user_id, [user_id])`).
        if *field == "user_signing_key" {
            user_signing_uploaded = true;
        } else if let Ok((key_id, _)) = cross_signing_verify_key(key)
            && let Some((_, device_id)) = key_id.split_once(':')
        {
            notify.push(OwnedDeviceId::from(device_id));
        }
    }
    if max_stream_id > 0 {
        // The shared id generator's watermark: stream tokens read
        // `MAX(stream_positions.stream_id)`, so the allocation must move it
        // even when no device-list row is written (user-signing key upload).
        streams::stream_positions::advance_stream_position(
            &txn,
            devices::DEVICE_LISTS_STREAM,
            devices::DEFAULT_WRITER_INSTANCE,
            max_stream_id,
            true,
        )
        .await
        .map_err(db_error)?;
    }
    if user_signing_uploaded {
        notify_user_signature_update(&txn, user_id, &[user_id.to_string()]).await?;
    }
    notify_device_update(ctx, &txn, user_id, &notify).await?;
    txn.commit().await.map_err(db_error)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// POST /keys/signatures/upload — uploadCrossSigningSignatures
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/v3/keys/signatures/upload` — uploadCrossSigningSignatures
///
/// Synapse: `rest/client/keys.py:SignaturesUploadServlet` +
/// `handlers/e2e_keys.py:upload_signatures_for_device_keys` +
/// `_process_self_signatures` + `_process_other_signatures`. Per-key failures
/// are reported in the response; only malformed input fails the request.
pub async fn upload_cross_signing_signatures(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let session = authed_session(ctx, &request, true).await?;
    let request = parse_request::<upload_signatures::v3::Request>(request, 0)?;

    let mut failures: BTreeMap<OwnedUserId, BTreeMap<String, upload_signatures::v3::Failure>> =
        BTreeMap::new();
    let mut signature_list: Vec<SignatureListItem> = Vec::new();

    // Own keys: signatures of one's devices by the self-signing key, and of
    // one's master key by one's devices.
    if let Some(self_signatures) = request.signed_keys.get(&session.user_id) {
        let (items, self_failures) =
            process_self_signatures(ctx, &session.user_id, self_signatures).await?;
        signature_list.extend(items);
        for (device_id, failure) in self_failures {
            failures
                .entry(session.user_id.clone())
                .or_default()
                .insert(device_id, failure);
        }
    }

    // Other users' master keys, signed by one's user-signing key.
    for (target_user, devicemap) in &request.signed_keys {
        if *target_user == session.user_id {
            continue;
        }
        let (items, other_failures) =
            process_other_signatures(ctx, &session.user_id, target_user, devicemap).await?;
        signature_list.extend(items);
        for (device_id, failure) in other_failures {
            failures
                .entry(target_user.clone())
                .or_default()
                .insert(device_id, failure);
        }
    }

    if !signature_list.is_empty() {
        let self_device_ids: Vec<OwnedDeviceId> = signature_list
            .iter()
            .filter(|item| item.target_user_id == session.user_id.as_str())
            .map(|item| OwnedDeviceId::from(item.target_device_id.as_str()))
            .collect();
        let mut target_users: Vec<String> = Vec::new();
        for item in &signature_list {
            if item.target_user_id != session.user_id.as_str()
                && !target_users.contains(&item.target_user_id)
            {
                target_users.push(item.target_user_id.clone());
            }
        }
        let txn = ctx.database.begin().await.map_err(db_error)?;
        keys_repo::store_e2e_cross_signing_signatures(
            &txn,
            session.user_id.as_str(),
            signature_list,
        )
        .await
        .map_err(db_error)?;
        // Signature-of-device updates poke the device list (Synapse
        // `notify_device_update`); signature-of-user updates ride the
        // user-signature stream for each signed user.
        if !self_device_ids.is_empty() {
            notify_device_update(ctx, &txn, &session.user_id, &self_device_ids).await?;
        }
        notify_user_signature_update(&txn, &session.user_id, &target_users).await?;
        txn.commit().await.map_err(db_error)?;
    }

    let mut response = upload_signatures::v3::Response::new();
    response.failures = failures;
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// Synapse `_process_self_signatures` over one `SignedKeys` map. Returns the
/// signatures to store plus per-key failures.
async fn process_self_signatures(
    ctx: &Ctx,
    user_id: &OwnedUserId,
    signatures: &upload_signatures::v3::SignedKeys,
) -> Result<(
    Vec<SignatureListItem>,
    Vec<(String, upload_signatures::v3::Failure)>,
)> {
    let mut signature_list = Vec::new();
    let mut failures = Vec::new();

    let self_signing = match cross_signing_verify_key_for(ctx, user_id, "self_signing", None).await
    {
        Ok(key) => key,
        Err(_) => {
            for (device_id, _) in signatures.iter() {
                failures.push((
                    device_id.to_string(),
                    signature_failure("No self_signing key found"),
                ));
            }
            return Ok((signature_list, failures));
        }
    };
    let master = match cross_signing_verify_key_for(ctx, user_id, "master", None).await {
        Ok(key) => key,
        Err(_) => {
            for (device_id, _) in signatures.iter() {
                failures.push((
                    device_id.to_string(),
                    signature_failure("No master key found"),
                ));
            }
            return Ok((signature_list, failures));
        }
    };
    let devices = keys_repo::get_e2e_device_keys_for_cs_api(
        &ctx.database,
        std::iter::once((user_id.to_string(), None)),
    )
    .await
    .map_err(db_error)?;
    if devices.is_empty() {
        for (device_id, _) in signatures.iter() {
            failures.push((
                device_id.to_string(),
                signature_failure("No device keys found"),
            ));
        }
        return Ok((signature_list, failures));
    }

    for (device_id, signed) in signatures.iter() {
        let outcome = process_one_self_signature(
            user_id,
            device_id,
            signed,
            &self_signing,
            &master,
            &devices,
            &mut signature_list,
        );
        if let Err(message) = outcome {
            failures.push((device_id.to_string(), signature_failure(&message)));
        }
    }
    Ok((signature_list, failures))
}

/// One entry of [`process_self_signatures`]; `Err(message)` is the per-key
/// failure text Synapse records.
fn process_one_self_signature(
    user_id: &OwnedUserId,
    device_id: &str,
    signed: &serde_json::value::RawValue,
    self_signing: &(String, Vec<u8>, JsonDict),
    master: &(String, Vec<u8>, JsonDict),
    devices: &HashMap<(String, String), JsonDict>,
    signature_list: &mut Vec<SignatureListItem>,
) -> std::result::Result<(), String> {
    let signed: JsonValue =
        serde_json::from_str(signed.get()).map_err(|_| "Invalid parameter".to_owned())?;
    let signed = signed
        .as_object()
        .cloned()
        .ok_or_else(|| "Invalid parameter".to_owned())?;
    let signatures = signed
        .get("signatures")
        .and_then(JsonValue::as_object)
        .and_then(|map| map.get(user_id.as_str()))
        .and_then(JsonValue::as_object)
        .ok_or_else(|| "Invalid signature".to_owned())?;
    let (self_signing_key_id, self_signing_public_key, _) = self_signing;
    let (master_key_id, _, master_key) = master;

    // A signature of the master key is made by a device, not by the
    // self-signing key: recognised by the signed id being the master's.
    let master_device_id = master_key_id
        .split_once(':')
        .map(|(_, id)| id)
        .unwrap_or("");
    if device_id == master_device_id {
        return check_master_key_signature(
            user_id,
            device_id,
            &signed,
            master_key,
            devices,
            signature_list,
        );
    }

    if !signatures.contains_key(self_signing_key_id) {
        return Err("Invalid signature".to_owned());
    }
    let stored = devices
        .get(&(user_id.to_string(), device_id.to_owned()))
        .ok_or_else(|| "Unknown device".to_owned())?;
    let already_signed = stored
        .get("signatures")
        .and_then(JsonValue::as_object)
        .and_then(|map| map.get(user_id.as_str()))
        .and_then(JsonValue::as_object)
        .is_some_and(|map| map.contains_key(self_signing_key_id));
    if already_signed {
        return Ok(());
    }
    check_device_signature(
        user_id.as_str(),
        self_signing_key_id,
        self_signing_public_key,
        &signed,
        stored,
    )
    .map_err(|_| "Invalid signature".to_owned())?;
    let signature = signatures
        .get(self_signing_key_id)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "Invalid signature".to_owned())?;
    signature_list.push(SignatureListItem {
        user_id: user_id.to_string(),
        key_id: self_signing_key_id.clone(),
        target_user_id: user_id.to_string(),
        target_device_id: device_id.to_owned(),
        signature: signature.to_owned(),
    });
    Ok(())
}

/// Synapse `_check_master_key_signature`: every device signature over the
/// master key is checked against that device's stored identity key.
fn check_master_key_signature(
    user_id: &OwnedUserId,
    master_device_id: &str,
    signed_master_key: &JsonDict,
    stored_master_key: &JsonDict,
    devices: &HashMap<(String, String), JsonDict>,
    signature_list: &mut Vec<SignatureListItem>,
) -> std::result::Result<(), String> {
    let signatures = signed_master_key
        .get("signatures")
        .and_then(JsonValue::as_object)
        .and_then(|map| map.get(user_id.as_str()))
        .and_then(JsonValue::as_object)
        .ok_or_else(|| "Invalid signature".to_owned())?;
    for (signing_key_id, signature) in signatures {
        let signature = signature
            .as_str()
            .ok_or_else(|| "Invalid signature".to_owned())?;
        let signing_device_id = signing_key_id
            .split_once(':')
            .map(|(_, device)| device)
            .ok_or_else(|| "Invalid signature".to_owned())?;
        let stored = devices
            .get(&(user_id.to_string(), signing_device_id.to_owned()))
            .ok_or_else(|| "Invalid signature".to_owned())?;
        let public_key = stored
            .get("keys")
            .and_then(JsonValue::as_object)
            .and_then(|keys| keys.get(signing_key_id))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "Invalid signature".to_owned())?;
        let public_key: ruma::serde::Base64 =
            ruma::serde::Base64::parse(public_key).map_err(|_| "Invalid signature".to_owned())?;
        let public_key = public_key.into_inner();
        check_device_signature(
            user_id.as_str(),
            signing_key_id,
            &public_key,
            signed_master_key,
            stored_master_key,
        )
        .map_err(|_| "Invalid signature".to_owned())?;
        signature_list.push(SignatureListItem {
            user_id: user_id.to_string(),
            key_id: signing_key_id.clone(),
            target_user_id: user_id.to_string(),
            target_device_id: master_device_id.to_owned(),
            signature: signature.to_owned(),
        });
    }
    Ok(())
}

/// Synapse `_process_other_signatures` for one target user: the target's
/// master key, signed by the uploader's user-signing key. Remote targets are
/// a federation seam and fail per-key.
async fn process_other_signatures(
    ctx: &Ctx,
    user_id: &OwnedUserId,
    target_user: &OwnedUserId,
    devicemap: &upload_signatures::v3::SignedKeys,
) -> Result<(
    Vec<SignatureListItem>,
    Vec<(String, upload_signatures::v3::Failure)>,
)> {
    let mut signature_list = Vec::new();
    let mut failures = Vec::new();

    let user_signing = match cross_signing_verify_key_for(ctx, user_id, "user_signing", None).await
    {
        Ok(key) => key,
        Err(_) => {
            for (device_id, _) in devicemap.iter() {
                failures.push((
                    device_id.to_string(),
                    signature_failure("No user_signing key found"),
                ));
            }
            return Ok((signature_list, failures));
        }
    };

    if !is_local(ctx, target_user) {
        return process_remote_other_signatures(ctx, user_id, target_user, devicemap, user_signing)
            .await;
    }

    // Synapse `_get_e2e_cross_signing_verify_key(target_user, "master",
    // user_id)`: the target's master key with *our* signatures folded in, so
    // the already-signed short-circuit below sees what we have already stored.
    let master = match cross_signing_verify_key_for(
        ctx,
        target_user,
        "master",
        Some(user_id.as_str()),
    )
    .await
    {
        Ok(key) => key,
        Err(_) => {
            for (device_id, _) in devicemap.iter() {
                failures.push((
                    device_id.to_string(),
                    signature_failure("No master key found"),
                ));
            }
            return Ok((signature_list, failures));
        }
    };
    let (user_signing_key_id, user_signing_public_key, _) = &user_signing;
    let (master_key_id, _, master_key) = &master;
    let target_device_id = master_key_id
        .split_once(':')
        .map(|(_, device)| device.to_owned())
        .ok_or_else(|| ApiError::internal_error("invalid stored master key id"))?;

    // Only the master key may be signed here; anything else is a failure.
    for (device_id, _) in devicemap.iter() {
        if device_id != target_device_id.as_str() {
            failures.push((device_id.to_string(), signature_failure("Unknown device")));
        }
    }
    let signed = devicemap
        .iter()
        .find(|(device_id, _)| *device_id == target_device_id.as_str());
    let Some((_, signed)) = signed else {
        return Ok((signature_list, failures));
    };
    let signed: JsonValue = serde_json::from_str(signed.get())
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    let signed = json_dict(&signed)?;

    let already_signed = master_key
        .get("signatures")
        .and_then(JsonValue::as_object)
        .and_then(|map| map.get(user_id.as_str()))
        .and_then(JsonValue::as_object)
        .is_some_and(|map| map.contains_key(user_signing_key_id));
    if already_signed {
        return Ok((signature_list, failures));
    }

    let signature = signed
        .get("signatures")
        .and_then(JsonValue::as_object)
        .and_then(|map| map.get(user_id.as_str()))
        .and_then(JsonValue::as_object)
        .and_then(|map| map.get(user_signing_key_id))
        .and_then(JsonValue::as_str);
    let verify = check_device_signature(
        user_id.as_str(),
        user_signing_key_id,
        user_signing_public_key,
        &signed,
        master_key,
    );
    match signature {
        Some(signature) if verify.is_ok() => {
            signature_list.push(SignatureListItem {
                user_id: user_id.to_string(),
                key_id: user_signing_key_id.clone(),
                target_user_id: target_user.to_string(),
                target_device_id: target_device_id.clone(),
                signature: signature.to_owned(),
            });
        }
        _ => {
            failures.push((
                target_device_id.clone(),
                signature_failure("Invalid signature"),
            ));
        }
    }
    Ok((signature_list, failures))
}

/// Remote half of [`process_other_signatures`]: fetch the target's master key
/// from its own server with a signed user-key query, then verify the submitted
/// user-signing signature against it. The key object is never trusted for a
/// different user or key id.
async fn process_remote_other_signatures(
    ctx: &Ctx,
    user_id: &OwnedUserId,
    target_user: &OwnedUserId,
    devicemap: &upload_signatures::v3::SignedKeys,
    user_signing: (String, Vec<u8>, JsonDict),
) -> Result<(
    Vec<SignatureListItem>,
    Vec<(String, upload_signatures::v3::Failure)>,
)> {
    let mut failures = Vec::new();
    let fail_all = |failures: &mut Vec<(String, upload_signatures::v3::Failure)>, message: &str| {
        for (device_id, _) in devicemap.iter() {
            failures.push((device_id.to_string(), signature_failure(message)));
        }
    };

    let mut users: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    users.insert(target_user.to_string(), BTreeMap::new());
    let body = json!({"device_keys": users});
    let reply = match federated_keys_post(
        ctx,
        target_user.server_name().as_str(),
        FEDERATION_QUERY_KEYS,
        &body,
    )
    .await
    {
        Ok(reply) => reply,
        Err((_, message)) => {
            fail_all(&mut failures, &message);
            return Ok((Vec::new(), failures));
        }
    };
    let reply: RemoteKeyReply = serde_json::from_value(JsonValue::Object(reply))
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    let Some(master_key) = reply.master_keys.get(target_user) else {
        fail_all(&mut failures, "No master key found");
        return Ok((Vec::new(), failures));
    };
    if master_key.get("user_id").and_then(JsonValue::as_str) != Some(target_user.as_str()) {
        fail_all(&mut failures, "No master key found");
        return Ok((Vec::new(), failures));
    }
    let Some((master_key_id, _public)) = master_key
        .get("keys")
        .and_then(JsonValue::as_object)
        .and_then(|keys| {
            keys.iter().find_map(|(key_id, value)| {
                let key_id = key_id.strip_prefix("ed25519:")?;
                Some((format!("ed25519:{key_id}"), value.as_str()?.to_owned()))
            })
        })
    else {
        fail_all(&mut failures, "No master key found");
        return Ok((Vec::new(), failures));
    };
    let Some(target_device_id) = master_key_id.strip_prefix("ed25519:") else {
        fail_all(&mut failures, "No master key found");
        return Ok((Vec::new(), failures));
    };

    for (device_id, _) in devicemap.iter() {
        if device_id != target_device_id {
            failures.push((device_id.to_string(), signature_failure("Unknown device")));
        }
    }
    let Some((_, signed)) = devicemap
        .iter()
        .find(|(device_id, _)| *device_id == target_device_id)
    else {
        return Ok((Vec::new(), failures));
    };

    let (user_signing_key_id, user_signing_public_key, _) = user_signing;
    let existing = keys_repo::get_e2e_cross_signing_signatures_for_devices(
        &ctx.database,
        target_user.as_str(),
        [target_device_id],
    )
    .await
    .map_err(db_error)?;
    if existing
        .get(target_device_id)
        .and_then(|signers| signers.get(user_id.as_str()))
        .and_then(|signatures| signatures.get(&user_signing_key_id))
        .is_some()
    {
        return Ok((Vec::new(), failures));
    }

    let signed: JsonValue = serde_json::from_str(signed.get())
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    let signed = json_dict(&signed)?;
    let signature = signed
        .get("signatures")
        .and_then(JsonValue::as_object)
        .and_then(|map| map.get(user_id.as_str()))
        .and_then(JsonValue::as_object)
        .and_then(|map| map.get(&user_signing_key_id))
        .and_then(JsonValue::as_str);
    let verify = check_device_signature(
        user_id.as_str(),
        &user_signing_key_id,
        &user_signing_public_key,
        &signed,
        master_key,
    );
    match signature {
        Some(signature) if verify.is_ok() => Ok((
            vec![SignatureListItem {
                user_id: user_id.to_string(),
                key_id: user_signing_key_id.clone(),
                target_user_id: target_user.to_string(),
                target_device_id: target_device_id.to_owned(),
                signature: signature.to_owned(),
            }],
            failures,
        )),
        _ => {
            failures.push((
                target_device_id.to_owned(),
                signature_failure("Invalid signature"),
            ));
            Ok((Vec::new(), failures))
        }
    }
}

/// Load one cross-signing key and its verify key. `from_user_id`'s signatures
/// over the key are folded in (Synapse `_get_e2e_cross_signing_verify_key`'s
/// `from_user_id`), which is what makes the already-signed short-circuit in
/// [`process_other_signatures`] see signatures stored outside the keydata.
async fn cross_signing_verify_key_for(
    ctx: &Ctx,
    user_id: &OwnedUserId,
    key_type: &str,
    from_user_id: Option<&str>,
) -> Result<(String, Vec<u8>, JsonDict)> {
    let mut keys = match from_user_id {
        Some(from_user_id) => keys_repo::get_e2e_cross_signing_keys_bulk_with_signatures(
            &ctx.database,
            [user_id.as_str()],
            from_user_id,
        )
        .await
        .map_err(db_error)?,
        None => keys_repo::get_e2e_cross_signing_keys_bulk(&ctx.database, [user_id.as_str()])
            .await
            .map_err(db_error)?,
    };
    let mut user_keys = keys
        .remove(user_id.as_str())
        .ok_or_else(|| ApiError::not_found(format!("No {key_type} key found for {user_id}")))?;
    let key = user_keys
        .remove(key_type)
        .ok_or_else(|| ApiError::not_found(format!("No {key_type} key found for {user_id}")))?;
    let (key_id, public_key) = cross_signing_verify_key(&key)?;
    Ok((key_id, public_key, key))
}

// ---------------------------------------------------------------------------
// room-key backup: GET / PUT / DELETE /room_keys/keys[/{roomId}[/{sessionId}]]
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/room_keys/keys` — getRoomKeys
pub async fn get_room_keys(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_room_keys_session(ctx, &request).await?;
    let request = parse_request::<get_backup_keys::v3::Request>(request, 0)?;
    let version = parse_version(&request.version)?;
    require_backup_version(ctx, session.user_id.as_str(), version).await?;

    let rooms_json = keys_repo::get_e2e_room_keys_cs(
        &ctx.database,
        session.user_id.as_str(),
        version,
        None,
        None,
    )
    .await
    .map_err(db_error)?;
    let response = get_backup_keys::v3::Response::new(rooms_from_cs_json(&rooms_json)?);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `GET /_matrix/client/v3/room_keys/keys/{roomId}` — getRoomKeysByRoomId
pub async fn get_room_keys_by_room_id(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_room_keys_session(ctx, &request).await?;
    let request = parse_request::<get_backup_keys_for_room::v3::Request>(request, 1)?;
    let version = parse_version(&request.version)?;
    require_backup_version(ctx, session.user_id.as_str(), version).await?;

    let rooms_json = keys_repo::get_e2e_room_keys_cs(
        &ctx.database,
        session.user_id.as_str(),
        version,
        Some(request.room_id.as_str()),
        None,
    )
    .await
    .map_err(db_error)?;
    // Synapse answers a room with no sessions as `{"sessions": {}}` rather
    // than an error, so clients can treat "no keys" as valid.
    let sessions = rooms_from_cs_json(&rooms_json)?
        .into_iter()
        .next()
        .map(|(_, backup)| backup.sessions)
        .unwrap_or_default();
    let response = get_backup_keys_for_room::v3::Response::new(sessions);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `GET /_matrix/client/v3/room_keys/keys/{roomId}/{sessionId}` — getRoomKeyBySessionId
pub async fn get_room_key_by_session_id(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let session = authed_room_keys_session(ctx, &request).await?;
    let request = parse_request::<get_backup_keys_for_session::v3::Request>(request, 2)?;
    let version = parse_version(&request.version)?;
    require_backup_version(ctx, session.user_id.as_str(), version).await?;

    let rooms_json = keys_repo::get_e2e_room_keys_cs(
        &ctx.database,
        session.user_id.as_str(),
        version,
        Some(request.room_id.as_str()),
        Some(request.session_id.as_str()),
    )
    .await
    .map_err(db_error)?;
    let key_data = rooms_from_cs_json(&rooms_json)?
        .into_iter()
        .next()
        .and_then(|(_, backup)| backup.sessions.into_iter().next())
        .map(|(_, key_data)| key_data)
        .ok_or_else(|| ApiError::not_found("No room_keys found"))?;
    let response = get_backup_keys_for_session::v3::Response::new(key_data);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// Re-shape the repository's `{"rooms": ...}` body into ruma's maps.
fn rooms_from_cs_json(rooms_json: &JsonDict) -> Result<BTreeMap<OwnedRoomId, RoomKeyBackup>> {
    let mut rooms = BTreeMap::new();
    let Some(JsonValue::Object(rooms_object)) = rooms_json.get("rooms") else {
        return Ok(rooms);
    };
    for (room_id, room) in rooms_object {
        let mut sessions = BTreeMap::new();
        if let Some(JsonValue::Object(sessions_object)) = room.get("sessions") {
            for (session_id, key) in sessions_object {
                sessions.insert(session_id.clone(), raw_key_backup_data(key)?);
            }
        }
        let room_id = room_id
            .parse::<OwnedRoomId>()
            .map_err(|_| ApiError::internal_error("stored room id is not a room id"))?;
        rooms.insert(room_id, RoomKeyBackup::new(sessions));
    }
    Ok(rooms)
}

/// `PUT /_matrix/client/v3/room_keys/keys` — putRoomKeys
pub async fn put_room_keys(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_room_keys_session(ctx, &request).await?;
    let request = parse_request::<add_backup_keys::v3::Request>(request, 0)?;
    let mut entries = Vec::new();
    for (room_id, backup) in &request.rooms {
        for (session_id, raw) in &backup.sessions {
            entries.push((room_id.to_string(), session_id.clone(), session_json(raw)?));
        }
    }
    upload_room_keys(ctx, &session, &request.version, entries).await
}

/// `PUT /_matrix/client/v3/room_keys/keys/{roomId}` — putRoomKeysByRoomId
pub async fn put_room_keys_by_room_id(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_room_keys_session(ctx, &request).await?;
    let request = parse_request::<add_backup_keys_for_room::v3::Request>(request, 1)?;
    let mut entries = Vec::new();
    for (session_id, raw) in &request.sessions {
        entries.push((
            request.room_id.to_string(),
            session_id.clone(),
            session_json(raw)?,
        ));
    }
    upload_room_keys(ctx, &session, &request.version, entries).await
}

/// `PUT /_matrix/client/v3/room_keys/keys/{roomId}/{sessionId}` — putRoomKeyBySessionId
pub async fn put_room_key_by_session_id(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let session = authed_room_keys_session(ctx, &request).await?;
    let request = parse_request::<add_backup_keys_for_session::v3::Request>(request, 2)?;
    let entries = vec![(
        request.room_id.to_string(),
        request.session_id.clone(),
        session_json(&request.session_data)?,
    )];
    upload_room_keys(ctx, &session, &request.version, entries).await
}

/// The submitted `KeyBackupData` as free JSON.
fn session_json(raw: &Raw<KeyBackupData>) -> Result<JsonValue> {
    serde_json::from_str(raw.json().get()).map_err(|error| ApiError::bad_json(error.to_string()))
}

/// Synapse `E2eRoomKeysHandler.upload_room_keys`: the version must be the
/// current one, and each session is merged by `_should_replace_room_key`.
/// `entries` is `(room_id, session_id, KeyBackupData JSON)`.
async fn upload_room_keys(
    ctx: &Ctx,
    session: &Session,
    version: &str,
    entries: Vec<(String, String, JsonValue)>,
) -> Result<Response> {
    let user_id = session.user_id.to_string();
    let version_number = parse_version(version)?;
    let version = version.to_owned();

    let txn = ctx.database.begin().await.map_err(db_error)?;
    // The upload target must be the current version (Synapse compares the
    // stored version string with the query parameter).
    let current = keys_repo::get_e2e_room_keys_version_info(&txn, &user_id, None)
        .await
        .map_err(db_error)?;
    let current_version = current
        .get("version")
        .and_then(JsonValue::as_str)
        .unwrap_or_default()
        .to_owned();
    if current_version != version {
        // The requested version may still exist — then this is a stale
        // client, not a missing backup.
        keys_repo::get_e2e_room_keys_version_info(&txn, &user_id, Some(version_number))
            .await
            .map_err(db_error)?;
        return Err(wrong_room_keys_version(current_version));
    }

    let pairs: Vec<(String, String)> = entries
        .iter()
        .map(|(room_id, session_id, _)| (room_id.clone(), session_id.clone()))
        .collect();
    let existing = keys_repo::get_e2e_room_keys_multi(&txn, &user_id, version_number, pairs)
        .await
        .map_err(db_error)?;

    let mut changed = false;
    for (room_id, session_id, key_json) in &entries {
        let room_key = parse_room_key(key_json)?;
        let current_key = existing
            .get(room_id)
            .and_then(|room| room.get(session_id))
            .map(parse_room_key)
            .transpose()?;
        if current_key.is_some_and(|current| !should_replace_room_key(&current, &room_key)) {
            continue;
        }
        // Upsert, not Synapse's fetch-then-insert/update: that pair loses a
        // concurrent write, and the unique key is the real arbiter.
        keys_repo::put_e2e_room_key(
            &txn,
            &user_id,
            version_number,
            room_id,
            session_id,
            &room_key,
        )
        .await
        .map_err(db_error)?;
        changed = true;
    }

    // The etag is the backup's change token: bump it with an atomic SQL
    // increment, never a read-modify-write of a pre-write snapshot (two
    // processes uploading concurrently would collapse the etag and clients
    // would miss the second backup change).
    let etag = if changed {
        keys_repo::bump_e2e_room_keys_version_etag(&txn, &user_id, version_number)
            .await
            .map_err(db_error)?
    } else {
        current_etag(&current)
    };
    let count = keys_repo::count_e2e_room_keys(&txn, &user_id, version_number)
        .await
        .map_err(db_error)?;
    txn.commit().await.map_err(db_error)?;
    etag_count_response(etag, count)
}

/// 403 `M_WRONG_ROOM_KEYS_VERSION` with the current version attached.
fn wrong_room_keys_version(current_version: String) -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        ErrorKind::WrongRoomKeysVersion(WrongRoomKeysVersionErrorData::new(current_version)),
        "Wrong room_keys version",
    )
}

/// `{"etag": str, "count": n}` — Synapse's shape for the backup write paths.
fn etag_count_response(etag: i64, count: i64) -> Result<Response> {
    let response = add_backup_keys::v3::Response::new(etag.to_string(), count_uint(count));
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `DELETE /_matrix/client/v3/room_keys/keys` — deleteRoomKeys
pub async fn delete_room_keys(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_room_keys_session(ctx, &request).await?;
    let request = parse_request::<delete_backup_keys::v3::Request>(request, 0)?;
    let version = parse_version(&request.version)?;
    delete_room_keys_range(ctx, &session, version, None, None).await
}

/// `DELETE /_matrix/client/v3/room_keys/keys/{roomId}` — deleteRoomKeysByRoomId
pub async fn delete_room_keys_by_room_id(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let session = authed_room_keys_session(ctx, &request).await?;
    let request = parse_request::<delete_backup_keys_for_room::v3::Request>(request, 1)?;
    let version = parse_version(&request.version)?;
    delete_room_keys_range(ctx, &session, version, Some(request.room_id.as_str()), None).await
}

/// `DELETE /_matrix/client/v3/room_keys/keys/{roomId}/{sessionId}` — deleteRoomKeyBySessionId
pub async fn delete_room_key_by_session_id(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let session = authed_room_keys_session(ctx, &request).await?;
    let request = parse_request::<delete_backup_keys_for_session::v3::Request>(request, 2)?;
    let version = parse_version(&request.version)?;
    delete_room_keys_range(
        ctx,
        &session,
        version,
        Some(request.room_id.as_str()),
        Some(request.session_id.as_str()),
    )
    .await
}

/// Synapse `E2eRoomKeysHandler.delete_room_keys`: delete, then bump the etag
/// unconditionally and report the new count.
async fn delete_room_keys_range(
    ctx: &Ctx,
    session: &Session,
    version: i64,
    room_id: Option<&str>,
    session_id: Option<&str>,
) -> Result<Response> {
    let user_id = session.user_id.to_string();
    let txn = ctx.database.begin().await.map_err(db_error)?;
    // Synapse looks the version up first: a missing version is a 404.
    keys_repo::get_e2e_room_keys_version_info(&txn, &user_id, Some(version))
        .await
        .map_err(db_error)?;
    keys_repo::delete_e2e_room_keys(&txn, &user_id, version, room_id, session_id)
        .await
        .map_err(db_error)?;
    // Unconditional atomic bump — the delete is a backup change even when no
    // rows matched (Synapse bumps unconditionally).
    let etag = keys_repo::bump_e2e_room_keys_version_etag(&txn, &user_id, version)
        .await
        .map_err(db_error)?;
    let count = keys_repo::count_e2e_room_keys(&txn, &user_id, version)
        .await
        .map_err(db_error)?;
    txn.commit().await.map_err(db_error)?;
    etag_count_response(etag, count)
}

// ---------------------------------------------------------------------------
// room-key backup versions
// ---------------------------------------------------------------------------

/// The only backup algorithm the server can serve (Synapse
/// `E2eRoomKeysHandler.create_version`).
const SUPPORTED_BACKUP_ALGORITHM: &str = "m.megolm_backup.v1.curve25519-aes-sha2";

/// `GET /_matrix/client/v3/room_keys/version` — getRoomKeysVersionCurrent
pub async fn get_room_keys_version_current(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let session = authed_room_keys_session(ctx, &request).await?;
    let _request = parse_request::<get_latest_backup_info::v3::Request>(request, 0)?;
    version_info_response(ctx, &session, None).await
}

/// `GET /_matrix/client/v3/room_keys/version/{version}` — getRoomKeysVersion
///
/// An explicit version is read even after it was deleted (Synapse
/// `get_version_info` drops the `deleted` predicate when a version is
/// addressed); only the current-version lookup filters it.
pub async fn get_room_keys_version(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_room_keys_session(ctx, &request).await?;
    let request = parse_request::<get_backup_info::v3::Request>(request, 1)?;
    let version = parse_version(&request.version)?;
    version_info_response(ctx, &session, Some(version)).await
}

/// Synapse `E2eRoomKeysHandler.get_version_info`: version metadata plus the
/// key count, with `etag` stringified like Synapse does.
async fn version_info_response(
    ctx: &Ctx,
    session: &Session,
    version: Option<i64>,
) -> Result<Response> {
    let info =
        keys_repo::get_e2e_room_keys_version_info(&ctx.database, session.user_id.as_str(), version)
            .await
            .map_err(db_error)?;
    let version_number = match version {
        Some(version) => version,
        None => info
            .get("version")
            .and_then(JsonValue::as_str)
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| ApiError::internal_error("version row without a version"))?,
    };
    let count =
        keys_repo::count_e2e_room_keys(&ctx.database, session.user_id.as_str(), version_number)
            .await
            .map_err(db_error)?;
    let etag = current_etag(&info).to_string();
    let version = info
        .get("version")
        .and_then(JsonValue::as_str)
        .unwrap_or_default()
        .to_owned();
    let algorithm = info.get("algorithm").cloned().unwrap_or(JsonValue::Null);
    let auth_data = info.get("auth_data").cloned().unwrap_or(JsonValue::Null);
    let algorithm = raw_backup_algorithm(&algorithm, &auth_data)?;
    let response = get_backup_info::v3::Response::new(algorithm, count_uint(count), etag, version);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// The `Raw<BackupAlgorithm>` ruma stores `algorithm` + `auth_data` in.
fn raw_backup_algorithm(
    algorithm: &JsonValue,
    auth_data: &JsonValue,
) -> Result<Raw<BackupAlgorithm>> {
    let combined = json!({"algorithm": algorithm, "auth_data": auth_data});
    Ok(Raw::from_json(
        to_raw_value(&combined).map_err(|error| ApiError::bad_json(error.to_string()))?,
    ))
}

/// `POST /_matrix/client/v3/room_keys/version` — postRoomKeysVersion
pub async fn post_room_keys_version(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_room_keys_session(ctx, &request).await?;
    let request = parse_request::<create_backup_version::v3::Request>(request, 0)?;
    let info = backup_algorithm_json(&request.algorithm)?;
    // Synapse `E2eRoomKeysHandler.create_version`: the only algorithm it can
    // serve is the curve25519 one; anything else is a plain 400.
    if info.get("algorithm").and_then(JsonValue::as_str) != Some(SUPPORTED_BACKUP_ALGORITHM) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "Unsupported algorithm",
        ));
    }

    let user_id = session.user_id.to_string();
    // All clients of a user hit this endpoint at roughly the same time
    // (Synapse's `E2eRoomKeysHandler` docstring) and Synapse serializes them
    // with a process-local `ReadWriteLock`, which the stateless contract
    // forbids. The unique `(user_id, version)` constraint is the race
    // backstop; the loser retries against a fresh transaction.
    let new_version =
        keys_repo::create_e2e_room_keys_version_retrying(&ctx.database, &user_id, &info)
            .await
            .map_err(db_error)?;
    let response = create_backup_version::v3::Response::new(new_version.to_string());
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `PUT /_matrix/client/v3/room_keys/version/{version}` — putRoomKeysVersion
///
/// Synapse `E2eRoomKeysHandler.update_version`: the body's `version` (when
/// present) must match the path, and the algorithm is immutable. There is no
/// UIAA here — Synapse does not gate this endpoint.
pub async fn put_room_keys_version(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_room_keys_session(ctx, &request).await?;
    let request = parse_request::<update_backup_version::v3::Request>(request, 1)?;
    let version = request.version.clone();
    let info = backup_algorithm_json(&request.algorithm)?;
    if let Some(body_version) = info.get("version")
        && body_version.as_str() != Some(version.as_str())
    {
        return Err(ApiError::invalid_param("Version in body does not match"));
    }
    let version_number = parse_version(&version)?;
    let user_id = session.user_id.to_string();

    let txn = ctx.database.begin().await.map_err(db_error)?;
    // Synapse looks the addressed version up first: a missing version is a
    // 404, and its stored algorithm is what the immutability check compares.
    let old_info = keys_repo::get_e2e_room_keys_version_info(&txn, &user_id, Some(version_number))
        .await
        .map_err(db_error)?;
    let old_algorithm = old_info
        .get("algorithm")
        .cloned()
        .unwrap_or(JsonValue::Null);
    let new_algorithm = info.get("algorithm").cloned().unwrap_or(JsonValue::Null);
    if old_algorithm != new_algorithm {
        return Err(ApiError::invalid_param("Algorithm does not match"));
    }
    keys_repo::update_e2e_room_keys_version(&txn, &user_id, version_number, &info, None)
        .await
        .map_err(db_error)?;
    txn.commit().await.map_err(db_error)?;
    let response = update_backup_version::v3::Response::new();
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `DELETE /_matrix/client/v3/room_keys/version/{version}` — deleteRoomKeysVersion
pub async fn delete_room_keys_version(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_room_keys_session(ctx, &request).await?;
    let request = parse_request::<delete_backup_version::v3::Request>(request, 1)?;
    let version = parse_version(&request.version)?;

    let user_id = session.user_id.to_string();
    let txn = ctx.database.begin().await.map_err(db_error)?;
    keys_repo::delete_e2e_room_keys_version(&txn, &user_id, version)
        .await
        .map_err(db_error)?;
    txn.commit().await.map_err(db_error)?;
    let response = delete_backup_version::v3::Response::new();
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// The `{"algorithm", "auth_data"}` body of the version endpoints as free
/// JSON (`version` is tolerated and passed through so
/// [`put_room_keys_version`] can check it).
fn backup_algorithm_json(raw: &Raw<BackupAlgorithm>) -> Result<JsonDict> {
    let value: JsonValue = serde_json::from_str(raw.json().get())
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    let info = json_dict(&value)?;
    if !info.contains_key("algorithm") {
        return Err(ApiError::missing_param("algorithm"));
    }
    if !info.contains_key("auth_data") {
        return Err(ApiError::missing_param("auth_data"));
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    //! Handler-level tests against in-memory SQLite through the repository
    //! layer. They assert the wire shape and the error codes, including the
    //! auth failures, the way the integration tests will.

    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use ruma::signatures::{Ed25519KeyPair, sign_json};
    use shitpost_cluster::Cluster;
    use shitpost_cluster::directory::MemoryDirectory;
    use shitpost_cluster::signer::{FederationSigner, KeyMaterial, OldKey, Signature};
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::prelude::*;
    use shitpost_data::sea_orm::{ConnectOptions, Database, DatabaseConnection};

    use super::*;

    /// Strip `--` line comments and split on `;` (the repository tests' helper).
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

    /// In-memory SQLite, one connection (so every statement shares the same
    /// scratch database), with the migrations these operations touch applied.
    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        for migration in [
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
            include_str!("../../shitpost-data/src/migrations/1010_device_federation.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../shitpost-data/src/migrations/1100_keys.sql"),
            include_str!("../../shitpost-data/src/migrations/3300_user_signature_stream.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
        ] {
            for statement in split_sql(migration) {
                db.execute_unprepared(&statement).await.expect("migration");
            }
        }
        db
    }

    struct TestServer {
        ctx: Ctx,
        token: String,
        user_id: OwnedUserId,
        device_id: OwnedDeviceId,
    }

    impl TestServer {
        /// A request with the seeded token attached.
        fn request(&self, method: &str, path: &str, body: JsonValue) -> HttpRequest<Bytes> {
            self.authed_request(method, path, Some(&self.token), body)
        }

        fn authed_request(
            &self,
            method: &str,
            path: &str,
            token: Option<&str>,
            body: JsonValue,
        ) -> HttpRequest<Bytes> {
            let mut builder = HttpRequest::builder().method(method).uri(path);
            if let Some(token) = token {
                builder = builder.header("authorization", format!("Bearer {token}"));
            }
            let body = if body.is_null() {
                Bytes::new()
            } else {
                Bytes::from(serde_json::to_vec(&body).expect("serialize"))
            };
            builder.body(body).expect("request")
        }
    }

    /// A context with one local user on `example.org` and an access token for
    /// their device.
    async fn test_server() -> TestServer {
        let db = test_db().await;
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
        let ctx = Ctx::new(config, db.clone()).await.unwrap();

        let user_id: OwnedUserId = "@alice:example.org".try_into().unwrap();
        let device_id = OwnedDeviceId::from("DEVICE");
        db.execute_unprepared("INSERT INTO users (name) VALUES ('@alice:example.org')")
            .await
            .expect("seed user");
        let token = "test-token";
        shitpost_data::repo::auth::add_access_token_to_user(
            &db,
            user_id.as_str(),
            token,
            Some(device_id.as_str()),
            None,
            None,
            None,
        )
        .await
        .expect("seed token");
        TestServer {
            ctx,
            token: token.to_owned(),
            user_id,
            device_id,
        }
    }

    /// A deterministic federation signer for signed remote requests.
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
            Ok(Signature {
                key_id: self.key_id(),
                signature: b64(&self.0.sign(bytes).to_bytes()),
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

    /// The seeded server, wired for `http://` federation over an empty
    /// directory.
    async fn federated_server() -> TestServer {
        let mut server = test_server().await;
        server.ctx.config.cluster = shitpost_core::config::ClusterConfig {
            federation_insecure: true,
            ..Default::default()
        };
        server.ctx.cluster = Some(Cluster::from_directory(
            server.ctx.config.cluster.clone(),
            Arc::new(MemoryDirectory::default()),
        ));
        server.ctx.signer = Some(Arc::new(TestSigner::new()));
        server
    }

    /// The seeded server as a single-region process: no placement directory,
    /// but a signer and plain-HTTP federation.
    async fn standalone_server() -> TestServer {
        let mut server = test_server().await;
        server.ctx.config.cluster = shitpost_core::config::ClusterConfig {
            federation_insecure: true,
            ..Default::default()
        };
        server.ctx.signer = Some(Arc::new(TestSigner::new()));
        server
    }

    type SeenRequests = Arc<Mutex<Vec<(String, String, String)>>>;

    /// An ephemeral federation stub whose server name is its address. The
    /// responder gets `(server_name, method, path, body)`.
    async fn spawn_federation_stub(
        responder: impl Fn(&str, &str, &str, &str) -> (u16, String) + Send + Sync + Clone + 'static,
    ) -> (String, SeenRequests) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let seen: SeenRequests = Arc::new(Mutex::new(Vec::new()));
        let seen_server = seen.clone();
        let name = server_name.clone();
        let app = axum::Router::new().fallback(move |request: http::Request<axum::body::Body>| {
            let responder = responder.clone();
            let seen = seen_server.clone();
            let name = name.clone();
            async move {
                let method = request.method().to_string();
                let path = request.uri().path().to_owned();
                let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                    .await
                    .unwrap_or_default();
                let body = String::from_utf8_lossy(&body).into_owned();
                seen.lock()
                    .unwrap()
                    .push((method.clone(), path.clone(), body.clone()));
                let (status, response) = responder(&name, &method, &path, &body);
                http::Response::builder()
                    .status(status)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(response))
                    .unwrap()
            }
        });
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        tokio::task::yield_now().await;
        (server_name, seen)
    }

    async fn response_json(response: Response) -> JsonValue {
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// The error's `errcode` (and status), for the failure-path assertions.
    /// Custom errcodes (e.g. `M_INVALID_SIGNATURE`) live in a `Json` body and
    /// do not surface through `ApiError::errcode`.
    fn error_shape(error: &ApiError) -> (StatusCode, String) {
        let errcode = match &error.0.body {
            ruma::api::error::ErrorBody::Json(body) => body
                .get("errcode")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_owned(),
            _ => error.errcode().as_str().to_owned(),
        };
        (error.0.status_code, errcode)
    }

    /// A device-keys object for the seeded device.
    fn device_keys_json(server: &TestServer) -> JsonDict {
        json_dict(&json!({
            "user_id": server.user_id,
            "device_id": server.device_id,
            "algorithms": ["m.olm.curve25519-aes-sha2", "m.megolm.v1.aes-sha2"],
            "keys": {"ed25519:DEVICE": "base64key"},
            "signatures": {"@alice:example.org": {"ed25519:DEVICE": "base64sig"}},
        }))
        .unwrap()
    }

    /// An unpadded-base64 rendering of raw bytes.
    fn b64(bytes: &[u8]) -> String {
        let encoded: ruma::serde::Base64 = ruma::serde::Base64::new(bytes.to_vec());
        encoded.to_string()
    }

    /// A generated ed25519 key pair whose key-id suffix is its public key —
    /// the cross-signing convention.
    fn cross_signing_keypair() -> (Ed25519KeyPair, String) {
        let document = Ed25519KeyPair::generate();
        let public_key = {
            // `from_der` derives the public key; rebuild to read it back.
            let probe = Ed25519KeyPair::from_der(&document, "probe".to_owned()).unwrap();
            b64(&probe.public_key())
        };
        let keypair = Ed25519KeyPair::from_der(&document, public_key.clone()).unwrap();
        (keypair, public_key)
    }

    /// A cross-signing key object for `key_type`, signed by `signer` when one
    /// is given.
    fn cross_signing_key_json(
        user_id: &str,
        key_type: &str,
        public_key: &str,
        signer: Option<(&Ed25519KeyPair, &str)>,
    ) -> JsonDict {
        let mut key = json!({
            "user_id": user_id,
            "usage": [key_type],
            "keys": {format!("ed25519:{public_key}"): public_key},
        });
        if let Some((signer, signer_id)) = signer {
            let mut object: CanonicalJsonObject = serde_json::from_value(key.clone()).unwrap();
            sign_json(user_id, signer, &mut object).expect("sign");
            let signed: JsonValue = serde_json::from_value(JsonValue::Object(
                object
                    .into_iter()
                    .map(|(k, v)| (k, serde_json::to_value(v).unwrap()))
                    .collect(),
            ))
            .unwrap();
            key = signed;
            let _ = signer_id;
        }
        json_dict(&key).unwrap()
    }

    // -----------------------------------------------------------------------
    // uploadKeys
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn upload_keys_stores_keys_and_reports_counts() {
        let server = test_server().await;
        let device_keys = device_keys_json(&server);
        let body = json!({
            "device_keys": device_keys,
            "one_time_keys": {"signed_curve25519:AAAAHQ": {"key": "one", "signatures": {}}},
            "fallback_keys": {"signed_curve25519:AAAAHg": {"key": "fallback", "signatures": {}}},
        });
        let response = upload_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/upload", body.clone()),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["one_time_key_counts"]["signed_curve25519"], json!(1));

        // A second upload of the same one-time key with the same content is a
        // no-op; a different one is a 400.
        let response = upload_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/upload", body),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let conflicting = json!({
            "one_time_keys": {"signed_curve25519:AAAAHQ": {"key": "different"}},
        });
        let error = upload_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/upload", conflicting),
        )
        .await
        .unwrap_err();
        assert_eq!(error_shape(&error).0, StatusCode::BAD_REQUEST);
    }

    /// `algorithm:key_id -> key` names for one-time-key upload tests.
    fn otk_map(prefix: &str, range: std::ops::Range<usize>) -> serde_json::Map<String, JsonValue> {
        range
            .map(|i| {
                (
                    format!("signed_curve25519:{prefix}{i}"),
                    json!({"key": "one"}),
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn upload_keys_limits_new_one_time_keys_to_100() {
        let server = test_server().await;
        let upload = |body: JsonValue| {
            upload_keys(
                &server.ctx,
                server.request("POST", "/_matrix/client/v3/keys/upload", body),
            )
        };

        // Exactly 100 new keys is the boundary and fits.
        let response = upload(json!({
            "one_time_keys": JsonValue::Object(otk_map("K", 0..100)),
        }))
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // Re-uploading those 100 is free; one more new key still fits.
        let mut body = otk_map("K", 0..100);
        body.extend(otk_map("K", 100..101));
        let response = upload(json!({"one_time_keys": JsonValue::Object(body)}))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // 101 fresh keys exceed the limit.
        let error = upload(json!({
            "one_time_keys": JsonValue::Object(otk_map("F", 0..101)),
        }))
        .await
        .unwrap_err();
        assert_eq!(
            error_shape(&error),
            (StatusCode::BAD_REQUEST, "M_TOO_MANY_KEYS".to_owned())
        );
    }

    #[tokio::test]
    async fn upload_keys_splits_fallback_keys_on_the_flag() {
        let server = test_server().await;
        let body = json!({
            "one_time_keys": {
                "signed_curve25519:OTK": {"key": "otk"},
                "signed_curve25519:FALSE": {"key": "false", "fallback": false},
                "signed_curve25519:FB": {"key": "fallback", "fallback": true},
            },
        });
        let response = upload_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/upload", body),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        // Only the unflagged and the `fallback: false` keys are one-time keys.
        assert_eq!(json["one_time_key_counts"]["signed_curve25519"], json!(2));

        let device = server.device_id.as_str();
        let otks = keys_repo::get_e2e_one_time_keys(
            &server.ctx.database,
            server.user_id.as_str(),
            device,
            "signed_curve25519",
            ["OTK", "FALSE", "FB"],
        )
        .await
        .unwrap();
        assert!(otks.contains_key("OTK"));
        assert!(otks.contains_key("FALSE"));
        assert!(!otks.contains_key("FB"));

        assert_eq!(
            keys_repo::get_e2e_unused_fallback_key_types(
                &server.ctx.database,
                server.user_id.as_str(),
                device,
            )
            .await
            .unwrap(),
            vec!["signed_curve25519".to_owned()]
        );
        let claimed = keys_repo::claim_e2e_fallback_keys(
            &server.ctx.database,
            [(
                server.user_id.to_string(),
                device.to_owned(),
                "signed_curve25519".to_owned(),
                false,
            )],
        )
        .await
        .unwrap();
        assert_eq!(
            claimed[server.user_id.as_str()][device]
                .get("signed_curve25519:FB")
                .and_then(|key| key.get("key"))
                .and_then(JsonValue::as_str),
            Some("fallback")
        );
    }

    #[tokio::test]
    async fn upload_keys_rejects_a_foreign_device_and_a_missing_token() {
        let server = test_server().await;
        let body = json!({
            "device_keys": {
                "user_id": "@mallory:example.org",
                "device_id": "DEVICE",
                "algorithms": [],
                "keys": {},
                "signatures": {},
            },
        });
        let error = upload_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/upload", body),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error_shape(&error),
            (StatusCode::BAD_REQUEST, "M_BAD_JSON".to_owned())
        );

        let error = upload_keys(
            &server.ctx,
            server.authed_request("POST", "/_matrix/client/v3/keys/upload", None, json!({})),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error_shape(&error),
            (StatusCode::UNAUTHORIZED, "M_MISSING_TOKEN".to_owned())
        );

        let error = upload_keys(
            &server.ctx,
            server.authed_request(
                "POST",
                "/_matrix/client/v3/keys/upload",
                Some("nope"),
                json!({}),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error_shape(&error),
            (StatusCode::UNAUTHORIZED, "M_UNKNOWN_TOKEN".to_owned())
        );
    }

    // -----------------------------------------------------------------------
    // queryKeys
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn query_keys_returns_device_keys_and_cross_signing_keys() {
        let server = test_server().await;
        let body = json!({
            "device_keys": {
                "@alice:example.org": [],
                "@bob:example.org": [],
                "@carol:other.example": [],
            },
        });

        // Nothing uploaded yet: every queried user appears, remote ones land
        // in `failures`.
        let response = query_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/query", body.clone()),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert!(json["device_keys"]["@alice:example.org"].is_object());
        assert!(json["device_keys"]["@bob:example.org"].is_object());
        assert!(json["failures"]["other.example"]["status"].is_number());

        // Upload keys, then query again.
        let upload = json!({
            "device_keys": device_keys_json(&server),
            "one_time_keys": {"signed_curve25519:AAAAHQ": {"key": "one"}},
        });
        upload_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/upload", upload),
        )
        .await
        .unwrap();

        let response = query_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/query", body),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        let device = &json["device_keys"]["@alice:example.org"]["DEVICE"];
        assert_eq!(device["device_id"], json!("DEVICE"));
        assert_eq!(device["unsigned"]["device_display_name"], JsonValue::Null);
    }

    // -----------------------------------------------------------------------
    // claimKeys
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn query_keys_folds_the_requesters_signatures() {
        let server = test_server().await;
        db_execute(
            &server,
            "INSERT INTO users (name) VALUES ('@bob:example.org')",
        )
        .await;

        // Bob's master key, stored the way uploadCrossSigningKeys stores it.
        let (_master, master_public) = cross_signing_keypair();
        let bob = "@bob:example.org";
        let master_key = cross_signing_key_json(bob, "master", &master_public, None);
        keys_repo::set_e2e_cross_signing_key(&server.ctx.database, bob, "master", &master_key, 1)
            .await
            .unwrap();

        // Alice signed Bob's master key with her user-signing key.
        let (_user_signing, user_public) = cross_signing_keypair();
        keys_repo::store_e2e_cross_signing_signatures(
            &server.ctx.database,
            server.user_id.as_str(),
            [SignatureListItem {
                user_id: server.user_id.to_string(),
                key_id: format!("ed25519:{user_public}"),
                target_user_id: bob.to_owned(),
                target_device_id: master_public.clone(),
                signature: "alice-signature".to_owned(),
            }],
        )
        .await
        .unwrap();

        let response = query_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/query",
                json!({"device_keys": {"@bob:example.org": []}}),
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        let folded = &json["master_keys"]["@bob:example.org"]["signatures"]["@alice:example.org"];
        assert_eq!(
            folded.get(format!("ed25519:{user_public}")),
            Some(&json!("alice-signature")),
            "the requester's stored signatures are folded into the key: {json}"
        );
    }

    #[tokio::test]
    async fn claim_keys_returns_the_oldest_one_time_key() {
        let server = test_server().await;
        let upload = json!({
            "one_time_keys": {
                "signed_curve25519:AAAAAA": {"key": "first"},
                "signed_curve25519:AAAAAB": {"key": "second"},
            },
        });
        upload_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/upload", upload),
        )
        .await
        .unwrap();

        let body = json!({
            "one_time_keys": {"@alice:example.org": {"DEVICE": "signed_curve25519"}},
        });
        // Both keys landed in the same millisecond, so either may come back
        // first — the claim is FIFO by `ts_added_ms`, and the two share one.
        let mut claimed_ids = Vec::new();
        for _ in 0..2 {
            let response = claim_keys(
                &server.ctx,
                server.request("POST", "/_matrix/client/v3/keys/claim", body.clone()),
            )
            .await
            .unwrap();
            let json = response_json(response).await;
            let claimed = &json["one_time_keys"]["@alice:example.org"]["DEVICE"];
            let keys = claimed.as_object().expect("claimed keys object");
            assert_eq!(keys.len(), 1, "one key per claim: {claimed}");
            claimed_ids.extend(keys.keys().cloned());
        }
        claimed_ids.sort();
        assert_eq!(
            claimed_ids,
            vec![
                "signed_curve25519:AAAAAA".to_owned(),
                "signed_curve25519:AAAAAB".to_owned()
            ]
        );

        // A third claim finds nothing: no one-time keys remain and no
        // fallback key was uploaded. Synapse omits a device with no claimed
        // keys entirely rather than returning an empty map.
        let response = claim_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/claim", body),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert!(
            json["one_time_keys"]
                .get("@alice:example.org")
                .is_none_or(|user| user
                    .get("DEVICE")
                    .is_none_or(|device| device.as_object().is_some_and(|map| map.is_empty())))
        );
    }

    #[tokio::test]
    async fn claim_keys_falls_back_to_the_fallback_key() {
        let server = test_server().await;
        let upload = json!({
            "fallback_keys": {"signed_curve25519:AAAAHg": {"key": "fallback", "signatures": {}}},
        });
        upload_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/upload", upload),
        )
        .await
        .unwrap();
        let body = json!({
            "one_time_keys": {"@alice:example.org": {"DEVICE": "signed_curve25519"}},
        });
        let response = claim_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/claim", body),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert!(
            json["one_time_keys"]["@alice:example.org"]["DEVICE"]
                .get("signed_curve25519:AAAAHg")
                .is_some()
        );
    }

    #[tokio::test]
    async fn query_and_claim_reach_local_and_remote_servers() {
        let server = federated_server().await;
        let (remote, seen) = spawn_federation_stub(|name, _method, path, _body| match path {
            FEDERATION_QUERY_KEYS => {
                let bob = format!("@bob:{name}");
                (
                    200,
                    json!({
                        "device_keys": {
                            (bob.clone()): {
                                "BOBDEVICE": {
                                    "user_id": bob.clone(),
                                    "device_id": "BOBDEVICE",
                                    "algorithms": [],
                                    "keys": {},
                                    "signatures": {},
                                },
                            },
                        },
                        "master_keys": {
                            (bob.clone()): {
                                "user_id": bob.clone(),
                                "usage": ["master"],
                                "keys": {"ed25519:bobkey": "bobkey"},
                            },
                        },
                    })
                    .to_string(),
                )
            }
            FEDERATION_CLAIM_KEYS => {
                let bob = format!("@bob:{name}");
                (
                    200,
                    json!({
                        "one_time_keys": {
                            (bob): {
                                "BOBDEVICE": {
                                    "signed_curve25519:REMOTE": {
                                        "key": "remote", "signatures": {},
                                    },
                                },
                            },
                        },
                    })
                    .to_string(),
                )
            }
            _ => (404, "{}".to_owned()),
        })
        .await;

        // One local device key and one local one-time key.
        let upload = json!({
            "device_keys": device_keys_json(&server),
            "one_time_keys": {"signed_curve25519:AAAAHQ": {"key": "local"}},
        });
        upload_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/upload", upload),
        )
        .await
        .unwrap();
        let bob: OwnedUserId = format!("@bob:{remote}").try_into().unwrap();
        let bob = bob.to_string();

        let response = query_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/query",
                json!({"device_keys": {"@alice:example.org": [], (bob.clone()): []}}),
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert!(json["device_keys"]["@alice:example.org"]["DEVICE"].is_object());
        assert_eq!(
            json["device_keys"][&bob]["BOBDEVICE"]["device_id"],
            "BOBDEVICE"
        );
        assert!(json["master_keys"][&bob].is_object());
        assert!(
            json.get("failures")
                .is_none_or(|failures| failures.as_object().is_some_and(|map| map.is_empty()))
        );

        // Each remote request carried only that server's users.
        let query_body: JsonValue = seen
            .lock()
            .unwrap()
            .iter()
            .find(|(_, path, _)| path == FEDERATION_QUERY_KEYS)
            .map(|(_, _, body)| serde_json::from_str(body).unwrap())
            .expect("a remote query");
        assert_eq!(query_body["device_keys"].as_object().unwrap().len(), 1);
        assert!(query_body["device_keys"].get(&bob).is_some());
        assert!(
            query_body["device_keys"]
                .get("@alice:example.org")
                .is_none()
        );

        let response = claim_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/claim",
                json!({"one_time_keys": {
                    "@alice:example.org": {"DEVICE": "signed_curve25519"},
                    (bob.clone()): {"BOBDEVICE": "signed_curve25519"},
                }}),
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert!(
            json["one_time_keys"]["@alice:example.org"]["DEVICE"]
                .get("signed_curve25519:AAAAHQ")
                .is_some()
        );
        assert!(
            json["one_time_keys"][&bob]["BOBDEVICE"]
                .get("signed_curve25519:REMOTE")
                .is_some()
        );
        assert!(
            json.get("failures")
                .is_none_or(|failures| failures.as_object().is_some_and(|map| map.is_empty()))
        );
    }

    #[tokio::test]
    async fn remote_failure_lands_in_failures_while_local_keys_return() {
        let server = federated_server().await;
        let (remote, _seen) =
            spawn_federation_stub(|_name, _method, _path, _body| (500, "{}".to_owned())).await;

        let upload = json!({
            "device_keys": device_keys_json(&server),
            "one_time_keys": {"signed_curve25519:AAAAHQ": {"key": "local"}},
        });
        upload_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/upload", upload),
        )
        .await
        .unwrap();
        let bob = format!("@bob:{remote}");

        let response = query_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/query",
                json!({"device_keys": {"@alice:example.org": [], (bob.clone()): []}}),
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert!(json["device_keys"]["@alice:example.org"]["DEVICE"].is_object());
        assert_eq!(json["failures"][&remote]["status"], json!(500));
        assert!(json["failures"][&remote]["message"].is_string());

        let response = claim_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/claim",
                json!({"one_time_keys": {
                    "@alice:example.org": {"DEVICE": "signed_curve25519"},
                    (bob): {"BOBDEVICE": "signed_curve25519"},
                }}),
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert!(
            json["one_time_keys"]["@alice:example.org"]["DEVICE"]
                .get("signed_curve25519:AAAAHQ")
                .is_some()
        );
        assert_eq!(json["failures"][&remote]["status"], json!(500));
    }

    #[tokio::test]
    async fn standalone_query_reaches_a_remote_server_without_a_cluster() {
        let server = standalone_server().await;
        let (remote, seen) = spawn_federation_stub(|name, _method, _path, _body| {
            let bob = format!("@bob:{name}");
            (
                200,
                json!({
                    "device_keys": {
                        (bob.clone()): {
                            "BOBDEVICE": {
                                "user_id": bob,
                                "device_id": "BOBDEVICE",
                                "algorithms": [],
                                "keys": {},
                                "signatures": {},
                            },
                        },
                    },
                })
                .to_string(),
            )
        })
        .await;
        let bob = format!("@bob:{remote}");

        let response = query_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/query",
                json!({"device_keys": {(bob.clone()): []}}),
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(
            json["device_keys"][&bob]["BOBDEVICE"]["device_id"],
            "BOBDEVICE"
        );
        assert!(
            json.get("failures")
                .is_none_or(|failures| failures.as_object().is_some_and(|map| map.is_empty()))
        );
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .any(|(method, path, _)| method == "POST" && path == FEDERATION_QUERY_KEYS)
        );
    }

    #[tokio::test]
    async fn remote_query_resyncs_a_miss_and_serves_the_next_from_cache() {
        let server = standalone_server().await;
        let (remote, seen) = spawn_federation_stub(|name, _method, _path, _body| {
            let bob = format!("@bob:{name}");
            (
                200,
                json!({
                    "device_keys": {
                        (bob.clone()): {
                            "BOBDEVICE": {
                                "user_id": bob,
                                "device_id": "BOBDEVICE",
                                "algorithms": [],
                                "keys": {},
                                "signatures": {},
                            },
                        },
                    },
                })
                .to_string(),
            )
        })
        .await;
        let bob: OwnedUserId = format!("@bob:{remote}").try_into().unwrap();
        let query = json!({"device_keys": {(bob.to_string()): []}});

        let response = query_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/query", query.clone()),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(
            json["device_keys"][bob.as_str()]["BOBDEVICE"]["device_id"],
            "BOBDEVICE"
        );

        // The reply replaced the cache and cleared the resync mark.
        let stale = devices::get_user_ids_requiring_device_list_resync(&server.ctx.database, None)
            .await
            .unwrap();
        assert!(
            !stale.contains(&bob),
            "resync clears the stale marker: {stale:?}"
        );
        let cached = devices::get_cached_device_content_for_user(&server.ctx.database, &bob)
            .await
            .unwrap();
        assert!(cached.contains_key(&OwnedDeviceId::from("BOBDEVICE")));

        // The next query is answered from that cache, with no new federation
        // request.
        let before = seen.lock().unwrap().len();
        let response = query_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/query", query),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(
            json["device_keys"][bob.as_str()]["BOBDEVICE"]["device_id"],
            "BOBDEVICE"
        );
        assert_eq!(
            seen.lock().unwrap().len(),
            before,
            "cached query stays local"
        );
    }

    #[tokio::test]
    async fn remote_query_failure_leaves_the_device_cache_marked_stale() {
        let server = standalone_server().await;
        let (remote, _seen) =
            spawn_federation_stub(|_name, _method, _path, _body| (500, "{}".to_owned())).await;
        let bob: OwnedUserId = format!("@bob:{remote}").try_into().unwrap();

        let response = query_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/query",
                json!({"device_keys": {(bob.to_string()): []}}),
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["failures"][&remote]["status"], json!(500));

        let stale = devices::get_user_ids_requiring_device_list_resync(&server.ctx.database, None)
            .await
            .unwrap();
        assert!(stale.contains(&bob), "failed resync keeps the stale marker");
    }

    /// A federation stub that answers `{}` only after `delay`.
    async fn spawn_stalling_stub(delay: Duration) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let app = axum::Router::new().fallback(
            move |_request: http::Request<axum::body::Body>| async move {
                tokio::time::sleep(delay).await;
                http::Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from("{}"))
                    .unwrap()
            },
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        tokio::task::yield_now().await;
        server_name
    }

    /// `timeout=0` returns without an additional wait: the stalled domain is
    /// a `504` failure entry and the request does not hang.
    #[tokio::test]
    async fn query_keys_with_zero_timeout_does_not_wait_for_a_stalled_domain() {
        let server = standalone_server().await;
        let remote = spawn_stalling_stub(Duration::from_secs(5)).await;
        let bob = format!("@bob:{remote}");

        let started = std::time::Instant::now();
        let response = query_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/query",
                json!({"device_keys": {(bob.clone()): []}, "timeout": 0}),
            ),
        )
        .await
        .unwrap();
        let elapsed = started.elapsed();
        let json = response_json(response).await;
        assert_eq!(json["failures"][&remote]["status"], 504);
        assert!(json["device_keys"].get(&bob).is_some());
        assert!(elapsed < Duration::from_secs(2), "waited {elapsed:?}");
    }

    /// A nonzero timeout bounds the wait: the stalled domain still answers
    /// `504` after roughly the budget, not the full stall.
    #[tokio::test]
    async fn query_keys_with_a_timeout_caps_the_remote_wait() {
        let server = standalone_server().await;
        let remote = spawn_stalling_stub(Duration::from_secs(5)).await;
        let bob = format!("@bob:{remote}");

        let started = std::time::Instant::now();
        let response = query_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/query",
                json!({"device_keys": {(bob.clone()): []}, "timeout": 50}),
            ),
        )
        .await
        .unwrap();
        let elapsed = started.elapsed();
        let json = response_json(response).await;
        assert_eq!(json["failures"][&remote]["status"], 504);
        assert!(elapsed >= Duration::from_millis(50), "waited {elapsed:?}");
        assert!(elapsed < Duration::from_secs(2), "waited {elapsed:?}");
    }

    /// claimKeys applies the same per-domain budget.
    #[tokio::test]
    async fn claim_keys_with_zero_timeout_does_not_wait_for_a_stalled_domain() {
        let server = standalone_server().await;
        let remote = spawn_stalling_stub(Duration::from_secs(5)).await;
        let bob = format!("@bob:{remote}");

        let started = std::time::Instant::now();
        let response = claim_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/claim",
                json!({
                    "one_time_keys": {(bob.clone()): {"BOBDEVICE": "signed_curve25519"}},
                    "timeout": 0,
                }),
            ),
        )
        .await
        .unwrap();
        let elapsed = started.elapsed();
        let json = response_json(response).await;
        assert_eq!(json["failures"][&remote]["status"], 504);
        assert!(elapsed < Duration::from_secs(2), "waited {elapsed:?}");
    }

    /// A timeout large enough for the answer leaves the success path intact.
    #[tokio::test]
    async fn query_keys_with_a_generous_timeout_still_reads_the_reply() {
        let server = standalone_server().await;
        let (remote, _seen) = spawn_federation_stub(|name, _method, _path, _body| {
            let bob = format!("@bob:{name}");
            (
                200,
                json!({
                    "device_keys": {
                        (bob.clone()): {
                            "BOBDEVICE": {
                                "user_id": bob,
                                "device_id": "BOBDEVICE",
                                "algorithms": [],
                                "keys": {},
                                "signatures": {},
                            },
                        },
                    },
                })
                .to_string(),
            )
        })
        .await;
        let bob = format!("@bob:{remote}");
        let response = query_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/query",
                json!({"device_keys": {(bob.clone()): []}, "timeout": 2000}),
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(
            json["device_keys"][&bob]["BOBDEVICE"]["device_id"],
            "BOBDEVICE"
        );
        assert!(
            json.get("failures")
                .is_none_or(|failures| failures.as_object().is_some_and(|map| map.is_empty()))
        );
    }

    // -----------------------------------------------------------------------
    // getKeysChanges
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn get_keys_changes_reports_users_whose_keys_changed() {
        let server = test_server().await;
        let empty_token = shitpost_core::StreamToken::default()
            .encode(&shitpost_core::StreamInstances::default())
            .unwrap();

        let path = format!("/_matrix/client/v3/keys/changes?from={empty_token}&to={empty_token}");
        let response = get_keys_changes(&server.ctx, server.request("GET", &path, JsonValue::Null))
            .await
            .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["changed"], json!([]));
        assert_eq!(json["left"], json!([]));

        let upload = json!({
            "device_keys": device_keys_json(&server),
        });
        upload_keys(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/upload", upload),
        )
        .await
        .unwrap();

        let response = get_keys_changes(&server.ctx, server.request("GET", &path, JsonValue::Null))
            .await
            .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["changed"], json!(["@alice:example.org"]));
    }

    /// A `/keys/changes` `from` token whose device-list position is `at`.
    fn device_list_token(at: i64) -> String {
        shitpost_core::StreamToken {
            device_list_key: shitpost_core::MultiWriterStreamToken {
                stream: at,
                instance_map: Default::default(),
            },
            ..Default::default()
        }
        .encode(&shitpost_core::StreamInstances::default())
        .unwrap()
    }

    #[tokio::test]
    async fn get_keys_changes_reports_a_user_signing_key_upload() {
        let server = test_server().await;
        let before = shitpost_data::repo::streams::stream_positions::get_current_token(
            &server.ctx.database,
            devices::DEVICE_LISTS_STREAM,
        )
        .await
        .unwrap();

        // Alice sets up cross-signing (master + self-signing + user-signing).
        // Synapse notifies only Alice of her own user-signing key update
        // (`notify_user_signature_update(user_id, [user_id])`); the shared
        // device-list id space is what makes the window catch it.
        let (master, master_public) = cross_signing_keypair();
        let (_self_signing, self_public) = cross_signing_keypair();
        let (_user_signing, user_public) = cross_signing_keypair();
        let body = json!({
            "master_key": cross_signing_key_json(server.user_id.as_str(), "master", &master_public, None),
            "self_signing_key": cross_signing_key_json(
                server.user_id.as_str(), "self_signing", &self_public,
                Some((&master, &master_public)),
            ),
            "user_signing_key": cross_signing_key_json(
                server.user_id.as_str(), "user_signing", &user_public,
                Some((&master, &master_public)),
            ),
        });
        upload_cross_signing_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/device_signing/upload",
                body,
            ),
        )
        .await
        .unwrap();

        let path = format!(
            "/_matrix/client/v3/keys/changes?from={}&to={}",
            device_list_token(before),
            device_list_token(before)
        );
        let response = get_keys_changes(&server.ctx, server.request("GET", &path, JsonValue::Null))
            .await
            .unwrap();
        let json = response_json(response).await;
        assert!(
            json["changed"]
                .as_array()
                .is_some_and(|changed| changed.iter().any(|u| u == "@alice:example.org")),
            "user-signing key update is reported to its owner: {json}"
        );
    }

    #[tokio::test]
    async fn get_keys_changes_reports_signature_changes() {
        let server = test_server().await;
        let bob_token = add_user(&server).await;
        let bob: OwnedUserId = "@bob:example.org".try_into().unwrap();

        // Alice gets a master key and a user-signing key; Bob gets a master
        // key for Alice to sign.
        let (alice_master, alice_master_public) = cross_signing_keypair();
        let (alice_user_signing, alice_user_signing_public) = cross_signing_keypair();
        upload_cross_signing_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/device_signing/upload",
                json!({
                    "master_key": cross_signing_key_json(
                        server.user_id.as_str(), "master", &alice_master_public, None,
                    ),
                    "user_signing_key": cross_signing_key_json(
                        server.user_id.as_str(), "user_signing", &alice_user_signing_public,
                        Some((&alice_master, &alice_master_public)),
                    ),
                }),
            ),
        )
        .await
        .unwrap();

        let (_bob_master, bob_master_public) = cross_signing_keypair();
        let bob_master_key =
            cross_signing_key_json(bob.as_str(), "master", &bob_master_public, None);
        upload_cross_signing_keys(
            &server.ctx,
            server.authed_request(
                "POST",
                "/_matrix/client/v3/keys/device_signing/upload",
                Some(&bob_token),
                json!({"master_key": bob_master_key.clone()}),
            ),
        )
        .await
        .unwrap();

        let before = shitpost_data::repo::streams::stream_positions::get_current_token(
            &server.ctx.database,
            devices::DEVICE_LISTS_STREAM,
        )
        .await
        .unwrap();

        // Alice signs Bob's master key with her user-signing key.
        let mut signed: CanonicalJsonObject =
            serde_json::from_value(JsonValue::Object(bob_master_key.clone())).unwrap();
        sign_json(server.user_id.as_str(), &alice_user_signing, &mut signed).expect("sign");
        let signed: JsonValue = serde_json::from_value(JsonValue::Object(
            signed
                .into_iter()
                .map(|(k, v)| (k, serde_json::to_value(v).unwrap()))
                .collect(),
        ))
        .unwrap();
        let response = upload_cross_signing_signatures(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/signatures/upload",
                json!({(bob.to_string()): {bob_master_public.clone(): signed}}),
            ),
        )
        .await
        .unwrap();
        let failures = response_json(response).await;
        assert!(
            failures
                .get("failures")
                .is_none_or(|value| value.as_object().is_some_and(|map| map.is_empty()))
        );

        let path = format!(
            "/_matrix/client/v3/keys/changes?from={}&to={}",
            device_list_token(before),
            device_list_token(before)
        );
        // The signed user sees the change...
        let response = get_keys_changes(
            &server.ctx,
            server.authed_request("GET", &path, Some(&bob_token), JsonValue::Null),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert!(
            json["changed"]
                .as_array()
                .is_some_and(|changed| changed.contains(&json!(bob.as_str()))),
            "a signed user is told their key changed: {json}"
        );

        // ...and so does the signer, whose own signed set changed.
        let response = get_keys_changes(&server.ctx, server.request("GET", &path, JsonValue::Null))
            .await
            .unwrap();
        let json = response_json(response).await;
        assert!(
            json["changed"]
                .as_array()
                .is_some_and(|changed| changed.contains(&json!(bob.as_str()))),
            "the signer is told about the signature they made: {json}"
        );
    }

    // -----------------------------------------------------------------------
    // uploadCrossSigningKeys
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn upload_cross_signing_keys_accepts_first_time_setup() {
        let server = test_server().await;
        let (master, master_public) = cross_signing_keypair();
        let (_self_signing, self_public) = cross_signing_keypair();
        let (_user_signing, user_public) = cross_signing_keypair();

        let master_key =
            cross_signing_key_json(server.user_id.as_str(), "master", &master_public, None);
        let self_signing_key = cross_signing_key_json(
            server.user_id.as_str(),
            "self_signing",
            &self_public,
            Some((&master, &master_public)),
        );
        let user_signing_key = cross_signing_key_json(
            server.user_id.as_str(),
            "user_signing",
            &user_public,
            Some((&master, &master_public)),
        );

        let body = json!({
            "master_key": master_key,
            "self_signing_key": self_signing_key,
            "user_signing_key": user_signing_key,
        });
        let response = upload_cross_signing_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/device_signing/upload",
                body.clone(),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // Re-uploading exactly the same keys is a 200 with no UIA prompt.
        let response = upload_cross_signing_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/device_signing/upload",
                body,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn upload_cross_signing_keys_rejects_an_unsigned_sub_key() {
        let server = test_server().await;
        let (_master, master_public) = cross_signing_keypair();
        let (_self_signing, self_public) = cross_signing_keypair();
        let master_key =
            cross_signing_key_json(server.user_id.as_str(), "master", &master_public, None);
        // Self-signing key presented without the master's signature.
        let self_signing_key =
            cross_signing_key_json(server.user_id.as_str(), "self_signing", &self_public, None);
        let body = json!({"master_key": master_key, "self_signing_key": self_signing_key});
        let error = upload_cross_signing_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/device_signing/upload",
                body,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error_shape(&error),
            (StatusCode::BAD_REQUEST, "M_INVALID_SIGNATURE".to_owned())
        );
    }

    // -----------------------------------------------------------------------
    // uploadCrossSigningSignatures
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn upload_cross_signing_signatures_stores_valid_signatures() {
        let server = test_server().await;
        let (_master, master_public) = cross_signing_keypair();
        let (self_signing, self_public) = cross_signing_keypair();

        // A self-signing key, plus a device to sign.
        let master_key =
            cross_signing_key_json(server.user_id.as_str(), "master", &master_public, None);
        let self_signing_key = cross_signing_key_json(
            server.user_id.as_str(),
            "self_signing",
            &self_public,
            Some((&_master, &master_public)),
        );
        upload_cross_signing_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/device_signing/upload",
                json!({"master_key": master_key, "self_signing_key": self_signing_key}),
            ),
        )
        .await
        .unwrap();

        let device_keys = device_keys_json(&server);
        upload_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/upload",
                json!({"device_keys": device_keys}),
            ),
        )
        .await
        .unwrap();

        // Sign the device with the self-signing key and upload the signature.
        let mut signed: CanonicalJsonObject =
            serde_json::from_value(JsonValue::Object(device_keys.clone())).unwrap();
        sign_json(server.user_id.as_str(), &self_signing, &mut signed).expect("sign");
        let signed: JsonValue = serde_json::from_value(JsonValue::Object(
            signed
                .into_iter()
                .map(|(k, v)| (k, serde_json::to_value(v).unwrap()))
                .collect(),
        ))
        .unwrap();
        let body = json!({
            "@alice:example.org": {"DEVICE": signed},
        });
        let response = upload_cross_signing_signatures(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/signatures/upload", body),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        // An empty `failures` map is omitted from the wire body.
        assert!(
            json.get("failures")
                .is_none_or(|failures| failures.as_object().is_some_and(|map| map.is_empty()))
        );

        // The folded device-keys response now carries the signature.
        let response = query_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/query",
                json!({"device_keys": {"@alice:example.org": []}}),
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        let signatures = &json["device_keys"]["@alice:example.org"]["DEVICE"]["signatures"];
        assert!(signatures["@alice:example.org"][format!("ed25519:{self_public}")].is_string());
    }

    #[tokio::test]
    async fn upload_cross_signing_signatures_verifies_a_remote_master_key() {
        let server = federated_server().await;
        let (local_master, local_master_public) = cross_signing_keypair();
        let (_self_signing, self_public) = cross_signing_keypair();
        let (user_signing, user_public) = cross_signing_keypair();
        upload_cross_signing_keys(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/device_signing/upload",
                json!({
                    "master_key": cross_signing_key_json(
                        server.user_id.as_str(), "master", &local_master_public, None),
                    "self_signing_key": cross_signing_key_json(
                        server.user_id.as_str(), "self_signing", &self_public,
                        Some((&local_master, &local_master_public))),
                    "user_signing_key": cross_signing_key_json(
                        server.user_id.as_str(), "user_signing", &user_public,
                        Some((&local_master, &local_master_public))),
                }),
            ),
        )
        .await
        .unwrap();

        let (remote, seen) = spawn_federation_stub(|_name, _method, path, body| {
            assert_eq!(path, FEDERATION_QUERY_KEYS);
            let value: JsonValue = serde_json::from_str(body).unwrap();
            let bob = value["device_keys"]
                .as_object()
                .unwrap()
                .keys()
                .next()
                .unwrap()
                .clone();
            (
                200,
                json!({
                    "master_keys": {
                        (bob.clone()): {
                            "user_id": bob,
                            "usage": ["master"],
                            "keys": {"ed25519:REMOTE": "REMOTE"},
                        },
                    },
                })
                .to_string(),
            )
        })
        .await;

        let bob = format!("@bob:{remote}");
        let remote_master_public = "REMOTE".to_owned();
        let (remote_device, remote_device_public) = cross_signing_keypair();
        let master = cross_signing_key_json(
            &bob,
            "master",
            &remote_master_public,
            Some((&remote_device, &remote_device_public)),
        );
        let mut object: CanonicalJsonObject =
            serde_json::from_value(JsonValue::Object(master)).unwrap();
        sign_json(server.user_id.as_str(), &user_signing, &mut object).unwrap();
        let signed: JsonValue = serde_json::from_value(JsonValue::Object(
            object
                .into_iter()
                .map(|(key, value)| (key, serde_json::to_value(value).unwrap()))
                .collect(),
        ))
        .unwrap();

        let response = upload_cross_signing_signatures(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/keys/signatures/upload",
                json!({(&bob): {(remote_master_public.clone()): signed}}),
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert!(
            json.get("failures")
                .is_none_or(|failures| failures.as_object().is_some_and(|map| map.is_empty())),
        );
        assert_eq!(seen.lock().unwrap().len(), 1);

        let stored = keys_repo::get_e2e_cross_signing_signatures_for_devices(
            &server.ctx.database,
            &bob,
            [remote_master_public.as_str()],
        )
        .await
        .unwrap();
        assert!(
            stored
                .get(&remote_master_public)
                .and_then(|signers| signers.get(server.user_id.as_str()))
                .and_then(|signatures| signatures.get(&format!("ed25519:{user_public}")))
                .is_some()
        );
    }

    #[tokio::test]
    async fn upload_cross_signing_signatures_reports_bad_signatures_per_key() {
        let server = test_server().await;
        let body = json!({
            "@alice:example.org": {"DEVICE": {"user_id": "@alice:example.org", "keys": {}}},
        });
        let response = upload_cross_signing_signatures(
            &server.ctx,
            server.request("POST", "/_matrix/client/v3/keys/signatures/upload", body),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(
            json["failures"]["@alice:example.org"]["DEVICE"]["errcode"],
            json!("M_INVALID_SIGNATURE")
        );
    }

    // -----------------------------------------------------------------------
    // room-key backup
    // -----------------------------------------------------------------------

    /// Create version 1 for the seeded user and return its number as a string.
    async fn create_backup(server: &TestServer) -> String {
        let response = post_room_keys_version(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/room_keys/version",
                json!({
                    "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                    "auth_data": {"public_key": "abcdef", "signatures": {}},
                }),
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        json["version"].as_str().unwrap().to_owned()
    }

    /// Seed a second user with a token, so a limiter test keeps its own bucket
    /// instead of sharing the default user's with parallel tests.
    async fn add_user(server: &TestServer) -> String {
        let user_id: OwnedUserId = "@bob:example.org".try_into().unwrap();
        let token = "bob-token";
        server
            .ctx
            .database
            .execute_unprepared("INSERT INTO users (name) VALUES ('@bob:example.org')")
            .await
            .expect("seed user");
        shitpost_data::repo::auth::add_access_token_to_user(
            &server.ctx.database,
            user_id.as_str(),
            token,
            Some("BOBDEVICE"),
            None,
            None,
            None,
        )
        .await
        .expect("seed token");
        token.to_owned()
    }

    fn session_key_json(first_message_index: i32) -> JsonValue {
        json!({
            "first_message_index": first_message_index,
            "forwarded_count": 0,
            "is_verified": false,
            "session_data": {"ciphertext": "SSBBTSBBIEZJU0gK", "ephemeral": "e", "mac": "m"},
        })
    }

    #[tokio::test]
    async fn post_room_keys_version_allocates_monotonic_versions() {
        let server = test_server().await;
        assert_eq!(create_backup(&server).await, "1");
        assert_eq!(create_backup(&server).await, "2");
    }

    #[tokio::test]
    async fn post_room_keys_version_rejects_an_unsupported_algorithm() {
        let server = test_server().await;
        let error = post_room_keys_version(
            &server.ctx,
            server.request(
                "POST",
                "/_matrix/client/v3/room_keys/version",
                json!({
                    "algorithm": "m.megolm_backup.v1.aes-sha2",
                    "auth_data": {"public_key": "abcdef"},
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error_shape(&error).0, StatusCode::BAD_REQUEST);

        // Nothing was created.
        let error = get_room_keys_version_current(
            &server.ctx,
            server.request(
                "GET",
                "/_matrix/client/v3/room_keys/version",
                JsonValue::Null,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error_shape(&error).0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn room_keys_endpoints_are_rate_limited_per_user() {
        let server = test_server().await;
        let token = add_user(&server).await;
        let path = "/_matrix/client/v3/room_keys/version";

        let mut limited = None;
        // The bucket leaks while the loop runs, so allow some slack before the
        // refused call.
        for _ in 0..RC_ROOM_KEYS.burst_count * 2 {
            match get_room_keys_version_current(
                &server.ctx,
                server.authed_request("GET", path, Some(&token), JsonValue::Null),
            )
            .await
            {
                // No version exists yet, so every allowed call is the usual 404.
                Err(error) if error.0.status_code == StatusCode::NOT_FOUND => {}
                Err(error) if error.0.status_code == StatusCode::TOO_MANY_REQUESTS => {
                    limited = Some(error);
                    break;
                }
                other => panic!("unexpected {:?}", other.map(|_| ())),
            }
        }
        let error = limited.expect("the bucket runs out");
        assert_eq!(error_shape(&error).1, "M_LIMIT_EXCEEDED");
        let response = error.0.try_into_http_response::<Vec<u8>>().unwrap();
        assert!(response.headers().contains_key(http::header::RETRY_AFTER));

        // Another user's bucket is independent.
        let error = get_room_keys_version_current(
            &server.ctx,
            server.request("GET", path, JsonValue::Null),
        )
        .await
        .unwrap_err();
        assert_eq!(error_shape(&error).0, StatusCode::NOT_FOUND);

        // A non-room-key route is not limited by this bucket.
        let response = upload_keys(
            &server.ctx,
            server.authed_request(
                "POST",
                "/_matrix/client/v3/keys/upload",
                Some(&token),
                json!({}),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn get_room_keys_version_current_reports_metadata() {
        let server = test_server().await;
        let version = create_backup(&server).await;
        let response = get_room_keys_version_current(
            &server.ctx,
            server.request(
                "GET",
                "/_matrix/client/v3/room_keys/version",
                JsonValue::Null,
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["version"], json!(version));
        assert_eq!(json["etag"], json!("0"));
        assert_eq!(json["count"], json!(0));
        assert_eq!(
            json["algorithm"],
            json!("m.megolm_backup.v1.curve25519-aes-sha2")
        );
    }

    #[tokio::test]
    async fn get_room_keys_version_is_404_for_a_missing_version() {
        let server = test_server().await;
        let error = get_room_keys_version(
            &server.ctx,
            server.request(
                "GET",
                "/_matrix/client/v3/room_keys/version/1",
                JsonValue::Null,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error_shape(&error).0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn put_and_get_room_keys_round_trip() {
        let server = test_server().await;
        let version = create_backup(&server).await;

        let body = json!({
            "rooms": {
                "!room:example.org": {
                    "sessions": {"c0ff33": session_key_json(1)},
                },
            },
        });
        let path = format!("/_matrix/client/v3/room_keys/keys?version={version}");
        let response = put_room_keys(&server.ctx, server.request("PUT", &path, body))
            .await
            .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["etag"], json!("1"));
        assert_eq!(json["count"], json!(1));

        let response = get_room_keys(&server.ctx, server.request("GET", &path, JsonValue::Null))
            .await
            .unwrap();
        let json = response_json(response).await;
        let session = &json["rooms"]["!room:example.org"]["sessions"]["c0ff33"];
        assert_eq!(session["first_message_index"], json!(1));
        assert_eq!(session["is_verified"], json!(false));

        // The session-scoped GET returns the bare session object.
        let session_path = format!(
            "/_matrix/client/v3/room_keys/keys/!room%3Aexample.org/c0ff33?version={version}"
        );
        let response = get_room_key_by_session_id(
            &server.ctx,
            server.request("GET", &session_path, JsonValue::Null),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["first_message_index"], json!(1));
        assert_eq!(
            json["session_data"]["ciphertext"],
            json!("SSBBTSBBIEZJU0gK")
        );
    }

    #[tokio::test]
    async fn room_key_session_ids_keep_literal_plus() {
        // Megolm session ids are base64 and routinely contain '+'; the path
        // segment must reach the store verbatim (no form-decoding).
        let server = test_server().await;
        let version = create_backup(&server).await;
        let path = format!(
            "/_matrix/client/v3/room_keys/keys/!room%3Aexample.org/ab+cd?version={version}"
        );
        put_room_key_by_session_id(
            &server.ctx,
            server.request("PUT", &path, session_key_json(1)),
        )
        .await
        .unwrap();
        let response =
            get_room_key_by_session_id(&server.ctx, server.request("GET", &path, JsonValue::Null))
                .await
                .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["first_message_index"], json!(1));

        let response = get_room_keys(
            &server.ctx,
            server.request(
                "GET",
                &format!("/_matrix/client/v3/room_keys/keys?version={version}"),
                JsonValue::Null,
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        let sessions = &json["rooms"]["!room:example.org"]["sessions"];
        assert!(
            sessions.get("ab+cd").is_some(),
            "literal '+' survives the path: {sessions}"
        );
        assert!(sessions.get("ab cd").is_none(), "'+' is not form-decoded");
    }

    #[tokio::test]
    async fn get_room_keys_is_404_for_a_deleted_version() {
        let server = test_server().await;
        let version = create_backup(&server).await;
        delete_room_keys_version(
            &server.ctx,
            server.request(
                "DELETE",
                &format!("/_matrix/client/v3/room_keys/version/{version}"),
                JsonValue::Null,
            ),
        )
        .await
        .unwrap();

        // A deleted backup version is 404 on every read path, never an empty
        // 200 that a client would mistake for a valid empty backup.
        let error = get_room_keys(
            &server.ctx,
            server.request(
                "GET",
                &format!("/_matrix/client/v3/room_keys/keys?version={version}"),
                JsonValue::Null,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error_shape(&error).0, StatusCode::NOT_FOUND);

        let error = get_room_keys_by_room_id(
            &server.ctx,
            server.request(
                "GET",
                &format!("/_matrix/client/v3/room_keys/keys/!room%3Aexample.org?version={version}"),
                JsonValue::Null,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error_shape(&error).0, StatusCode::NOT_FOUND);

        let error = get_room_key_by_session_id(
            &server.ctx,
            server.request(
                "GET",
                &format!(
                    "/_matrix/client/v3/room_keys/keys/!room%3Aexample.org/c0ff33?version={version}"
                ),
                JsonValue::Null,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error_shape(&error).0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn put_room_keys_merges_by_the_documented_rules() {
        let server = test_server().await;
        let version = create_backup(&server).await;
        let path = format!("/_matrix/client/v3/room_keys/keys?version={version}");

        let body = json!({
            "rooms": {"!room:example.org": {"sessions": {"c0ff33": session_key_json(5)}}},
        });
        put_room_keys(&server.ctx, server.request("PUT", &path, body))
            .await
            .unwrap();

        // A newer first_message_index does not replace; an older one does.
        let body = json!({
            "rooms": {"!room:example.org": {"sessions": {"c0ff33": session_key_json(9)}}},
        });
        let response = put_room_keys(&server.ctx, server.request("PUT", &path, body))
            .await
            .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["etag"], json!("1"));

        let body = json!({
            "rooms": {"!room:example.org": {"sessions": {"c0ff33": session_key_json(1)}}},
        });
        let response = put_room_keys(&server.ctx, server.request("PUT", &path, body))
            .await
            .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["etag"], json!("2"));

        let response = get_room_keys(&server.ctx, server.request("GET", &path, JsonValue::Null))
            .await
            .unwrap();
        let json = response_json(response).await;
        assert_eq!(
            json["rooms"]["!room:example.org"]["sessions"]["c0ff33"]["first_message_index"],
            json!(1)
        );
    }

    #[tokio::test]
    async fn put_room_keys_rejects_a_stale_version() {
        let server = test_server().await;
        let stale = create_backup(&server).await;
        let _current = create_backup(&server).await;
        let path = format!("/_matrix/client/v3/room_keys/keys?version={stale}");
        let body = json!({
            "rooms": {"!room:example.org": {"sessions": {"c0ff33": session_key_json(1)}}},
        });
        let error = put_room_keys(&server.ctx, server.request("PUT", &path, body))
            .await
            .unwrap_err();
        let (status, errcode) = error_shape(&error);
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(errcode, "M_WRONG_ROOM_KEYS_VERSION");
    }

    #[tokio::test]
    async fn put_room_key_by_session_id_rejects_a_non_boolean_is_verified() {
        let server = test_server().await;
        let version = create_backup(&server).await;
        let path = format!(
            "/_matrix/client/v3/room_keys/keys/!room%3Aexample.org/c0ff33?version={version}"
        );
        let body = json!({
            "first_message_index": 1,
            "forwarded_count": 0,
            "is_verified": "yes",
            "session_data": {"ciphertext": "x", "ephemeral": "e", "mac": "m"},
        });
        let error = put_room_key_by_session_id(&server.ctx, server.request("PUT", &path, body))
            .await
            .unwrap_err();
        assert_eq!(
            error_shape(&error),
            (StatusCode::BAD_REQUEST, "M_INVALID_PARAM".to_owned())
        );
    }

    #[tokio::test]
    async fn delete_room_keys_bumps_the_etag() {
        let server = test_server().await;
        let version = create_backup(&server).await;
        let path = format!("/_matrix/client/v3/room_keys/keys?version={version}");
        let body = json!({
            "rooms": {"!room:example.org": {"sessions": {"c0ff33": session_key_json(1)}}},
        });
        put_room_keys(&server.ctx, server.request("PUT", &path, body))
            .await
            .unwrap();

        let response = delete_room_keys(
            &server.ctx,
            server.request("DELETE", &path, JsonValue::Null),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["etag"], json!("2"));
        assert_eq!(json["count"], json!(0));
    }

    #[tokio::test]
    async fn room_and_session_scoped_backup_paths_work() {
        let server = test_server().await;
        let version = create_backup(&server).await;

        // PUT /room_keys/keys/{roomId} — the body is `{"sessions": ...}`.
        let room_path =
            format!("/_matrix/client/v3/room_keys/keys/!room%3Aexample.org?version={version}");
        let response = put_room_keys_by_room_id(
            &server.ctx,
            server.request(
                "PUT",
                &room_path,
                json!({"sessions": {"c0ff33": session_key_json(3)}}),
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["count"], json!(1));

        // GET /room_keys/keys/{roomId} — the body is `{"sessions": ...}`; an
        // empty room is `{}`, not an error.
        let response = get_room_keys_by_room_id(
            &server.ctx,
            server.request("GET", &room_path, JsonValue::Null),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["sessions"]["c0ff33"]["first_message_index"], json!(3));
        let empty_room =
            format!("/_matrix/client/v3/room_keys/keys/!other%3Aexample.org?version={version}");
        let response = get_room_keys_by_room_id(
            &server.ctx,
            server.request("GET", &empty_room, JsonValue::Null),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(json, json!({"sessions": {}}));

        // DELETE /room_keys/keys/{roomId}/{sessionId}.
        let session_path = format!(
            "/_matrix/client/v3/room_keys/keys/!room%3Aexample.org/c0ff33?version={version}"
        );
        let response = delete_room_key_by_session_id(
            &server.ctx,
            server.request("DELETE", &session_path, JsonValue::Null),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["count"], json!(0));

        // GET of the deleted session is 404 (Synapse "No room_keys found").
        let error = get_room_key_by_session_id(
            &server.ctx,
            server.request("GET", &session_path, JsonValue::Null),
        )
        .await
        .unwrap_err();
        assert_eq!(error_shape(&error).0, StatusCode::NOT_FOUND);

        // DELETE /room_keys/keys/{roomId} on an empty room is still an etag
        // bump (Synapse bumps unconditionally).
        put_room_keys_by_room_id(
            &server.ctx,
            server.request(
                "PUT",
                &room_path,
                json!({"sessions": {"c0ff33": session_key_json(4)}}),
            ),
        )
        .await
        .unwrap();
        let response = delete_room_keys_by_room_id(
            &server.ctx,
            server.request("DELETE", &room_path, JsonValue::Null),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["count"], json!(0));
    }

    #[tokio::test]
    async fn room_key_endpoints_refuse_guests() {
        let server = test_server().await;
        db_execute(
            &server,
            "INSERT INTO users (name, is_guest) VALUES ('@guest:example.org', 1)",
        )
        .await;
        shitpost_data::repo::auth::add_access_token_to_user(
            &server.ctx.database,
            "@guest:example.org",
            "guest-token",
            Some("GUEST"),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let error = get_room_keys(
            &server.ctx,
            server.authed_request(
                "GET",
                "/_matrix/client/v3/room_keys/keys?version=1",
                Some("guest-token"),
                JsonValue::Null,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error_shape(&error),
            (StatusCode::FORBIDDEN, "M_GUEST_ACCESS_FORBIDDEN".to_owned())
        );
    }

    async fn db_execute(server: &TestServer, sql: &str) {
        server
            .ctx
            .database
            .execute_unprepared(sql)
            .await
            .expect("sql");
    }

    // -----------------------------------------------------------------------
    // room-key backup versions
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn put_room_keys_version_rejects_an_algorithm_change() {
        let server = test_server().await;
        let version = create_backup(&server).await;
        let error = put_room_keys_version(
            &server.ctx,
            server.request(
                "PUT",
                &format!("/_matrix/client/v3/room_keys/version/{version}"),
                json!({
                    "algorithm": "m.megolm_backup.v0.curve25519-aes-sha2",
                    "auth_data": {"public_key": "other", "signatures": {}},
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error_shape(&error),
            (StatusCode::BAD_REQUEST, "M_INVALID_PARAM".to_owned())
        );
    }

    #[tokio::test]
    async fn put_room_keys_version_updates_auth_data() {
        let server = test_server().await;
        let version = create_backup(&server).await;
        let response = put_room_keys_version(
            &server.ctx,
            server.request(
                "PUT",
                &format!("/_matrix/client/v3/room_keys/version/{version}"),
                json!({
                    "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                    "auth_data": {"public_key": "rotated", "signatures": {}},
                }),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = get_room_keys_version(
            &server.ctx,
            server.request(
                "GET",
                &format!("/_matrix/client/v3/room_keys/version/{version}"),
                JsonValue::Null,
            ),
        )
        .await
        .unwrap();
        let json = response_json(response).await;
        assert_eq!(json["auth_data"]["public_key"], json!("rotated"));
    }

    #[tokio::test]
    async fn delete_room_keys_version_removes_the_backup() {
        let server = test_server().await;
        let version = create_backup(&server).await;
        let response = delete_room_keys_version(
            &server.ctx,
            server.request(
                "DELETE",
                &format!("/_matrix/client/v3/room_keys/version/{version}"),
                JsonValue::Null,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // The read paths need a live version...
        let error = get_room_keys(
            &server.ctx,
            server.request(
                "GET",
                &format!("/_matrix/client/v3/room_keys/keys?version={version}"),
                JsonValue::Null,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error_shape(&error).0, StatusCode::NOT_FOUND);

        // ...but the explicit version GET still answers with the (now
        // deleted) version's metadata instead of a 404.
        let response = get_room_keys_version(
            &server.ctx,
            server.request(
                "GET",
                &format!("/_matrix/client/v3/room_keys/version/{version}"),
                JsonValue::Null,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = response_json(response).await;
        assert_eq!(json["version"], json!(version));
        assert_eq!(json["count"], json!(0));

        // Deleting the same version again still succeeds; only a version that
        // never existed is a 404.
        let response = delete_room_keys_version(
            &server.ctx,
            server.request(
                "DELETE",
                &format!("/_matrix/client/v3/room_keys/version/{version}"),
                JsonValue::Null,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let error = delete_room_keys_version(
            &server.ctx,
            server.request(
                "DELETE",
                "/_matrix/client/v3/room_keys/version/99",
                JsonValue::Null,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error_shape(&error).0, StatusCode::NOT_FOUND);
    }
}
