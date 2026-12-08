//! `profile` service group: `GET/PUT/DELETE /profile/{userId}` and
//! `/profile/{userId}/{keyName}`.
//!
//! Synapse's cut, ported here:
//!
//! * `rest/client/profile.py` — `ProfileRestServlet` (the whole profile) and
//!   `ProfileFieldRestServlet` (one field). The generated route table folds
//!   every `keyName` into one `{keyName}` route, which is exactly the
//!   servlet's generic pattern: `displayname` and `avatar_url` are two key
//!   names among the MSC4133 custom fields, and one function per operation
//!   dispatches on the key the way the servlet does.
//! * `handlers/profile.py` — `ProfileHandler`: local-profile reads and
//!   writes, `is_mine` / self-or-admin authorisation, and the side effects of
//!   a write (`user_directory` write-through, the profile stream).
//!
//! The handler shape is the stateless contract from `docs/ARCHITECTURE.md`:
//! one function per operationId, a pure function of `(Ctx, request)`. Path
//! arguments are recovered from the request URI (percent-decoded) because
//! `ServiceState::handle` logs and drops the route table's bag of strings;
//! ruma's request types then re-parse them into `OwnedUserId` and
//! `ProfileFieldName`.
//!
//! Seams, not fakes:
//!
//! * **Federation**: remote profile and profile-field reads are signed GETs to
//!   the target's `/_matrix/federation/v1/query/profile`, whose 200 body is
//!   served (404/403 map through). Writes to a remote user's profile are
//!   refused exactly as Synapse refuses them — no fetch is involved.
//! * **Join-state propagation**: Synapse's `set_displayname` / `set_avatar_url`
//!   end in `_update_join_states`, which rewrites the `m.room.member` event of
//!   every room the target has joined (task-scheduler task
//!   `UPDATE_JOIN_STATES_ACTION_NAME`). That rewrite lives here — it runs
//!   inline after the profile transaction commits, through the shared event
//!   pipeline (`crate::message::create_and_send_member_event`), guarded by the
//!   `update_join_states_lock` DB worker lock so two processes rewriting the
//!   same target serialise. Synapse runs the same work asynchronously via its
//!   task scheduler; a room whose rewrite fails is logged and skipped exactly
//!   as Synapse's task loop skips it, and the endpoint's response is unchanged.
//!   Custom fields do **not** propagate into rooms or the user directory
//!   (Synapse `set_profile_field` / `delete_profile_field` say so explicitly).
//! * **Module callbacks**: Synapse notifies `third_party_event_rules` modules
//!   via `on_profile_update`. There is no module API in this server, so there
//!   is nothing to notify.
//! * **MSC4069 / MSC4466 propagation flags**: experimental in Synapse and
//!   config-gated there; with no such knobs here every write propagates, the
//!   Synapse default.
//!
//! Request bookkeeping that belongs to the shared auth edge (per-request
//! `user_ips` recording, `mark_access_token_as_used`, appservice-token
//! impersonation) is deliberately not duplicated here; the write path
//! resolves the opaque access token through `repo::auth`, which is the auth
//! authority.

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode, header};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use ruma::UserId;
use ruma::api::client::profile::{
    delete_profile_field, get_profile, get_profile_field, set_profile_field,
};
use ruma::api::error::{Error as RumaError, ErrorBody, ErrorKind, UnknownTokenErrorData};
use ruma::api::{IncomingRequestExt, OutgoingResponseExt};
use serde_json::{Map, Value};
use shitpost_core::{ApiError, Result, Session};
use shitpost_data::repo::{accounts, appservice, auth, directory, rooms, streams};
use shitpost_data::sea_orm::{self, DatabaseTransaction, TransactionTrait};

use crate::Ctx;
use crate::message::{self, ClientEventRequest};

/// Synapse `handlers/profile.py` `MAX_DISPLAYNAME_LEN` (chars).
const MAX_DISPLAYNAME_LEN: usize = 256;

/// Synapse `handlers/profile.py` `MAX_AVATAR_URL_LEN` (chars).
const MAX_AVATAR_URL_LEN: usize = 1000;

/// Synapse `handlers/profile.py` `MAX_CUSTOM_FIELD_LEN` — the spec's 255-byte
/// key cap, checked on UTF-8 bytes.
const MAX_CUSTOM_FIELD_LEN: usize = 255;

/// The IANA timezone database directory (`m.tz` validation). `TZDIR` is the
/// tzdata override the zoneinfo database itself honours.
fn zoneinfo_dir() -> std::path::PathBuf {
    std::env::var_os("TZDIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/usr/share/zoneinfo"))
}

/// `m.tz` must name a zone in the IANA database. The structural check runs
/// first (so a path traversal never reaches the filesystem) and the zone file
/// must exist under the zoneinfo directory.
fn check_timezone(value: &str) -> Result<()> {
    let invalid = || ApiError::invalid_param("'m.tz' must be a valid IANA timezone");
    if value.is_empty() || value.starts_with('/') {
        return Err(invalid());
    }
    let segments: Vec<&str> = value.split('/').collect();
    for segment in &segments {
        if segment.is_empty()
            || *segment == "."
            || *segment == ".."
            || !segment
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+'))
        {
            return Err(invalid());
        }
    }
    let mut path = zoneinfo_dir();
    for segment in segments {
        path.push(segment);
    }
    if !path.is_file() {
        return Err(invalid());
    }
    Ok(())
}

/// An avatar is an `mxc://<server>/<media id>` URI; `""` clears the field and
/// is handled by the caller. Anything else is `400 M_INVALID_PARAM`.
fn check_avatar_url(value: &str) -> Result<()> {
    let Some(rest) = value.strip_prefix("mxc://") else {
        return Err(ApiError::invalid_param(
            "'avatar_url' must be an mxc:// URI",
        ));
    };
    let Some((server, media)) = rest.split_once('/') else {
        return Err(ApiError::invalid_param(
            "'avatar_url' must be an mxc:// URI",
        ));
    };
    if server.is_empty() || media.is_empty() || rest.chars().any(char::is_whitespace) {
        return Err(ApiError::invalid_param(
            "'avatar_url' must be an mxc:// URI",
        ));
    }
    Ok(())
}

/// Synapse `storage/databases/main/profile.py` `MAX_PROFILE_SIZE`: the whole
/// profile must stay within 64 KiB of canonical JSON.
const MAX_PROFILE_SIZE: usize = 65536;

/// Per-entry JSON overhead Synapse's `_check_profile_size` adds for the two
/// quotes per key and value plus the colon and comma.
const PER_VALUE_EXTRA: usize = 6;

/// The `profile_updates` stream (`docs/design/RESOLVED.md`
/// `streamtoken-out-of-scope-slots`, "profile writes bump it"): a write
/// allocates one id and advances the writer watermark so the
/// `profile_updates_key` slot of a sync token moves whenever any profile
/// changes. Synapse has no such slot; the crate does.
pub(crate) const PROFILE_UPDATES_STREAM: &str = "profile_updates";

/// The profile service group's writer name in `stream_positions`. Every
/// replica of this binary shares one logical writer: ids allocate from
/// `stream_sequences` in commit order, so a shared watermark is still exact.
const PROFILE_WRITER: &str = "profile";

/// Synapse `handlers/profile.py:UPDATE_JOIN_STATES_LOCK_NAME`: the worker lock
/// held while one target's `m.room.member` events are rewritten from the
/// profile. Taken as a `worker_locks` row (`repo::streams::worker_locks`), not
/// process memory.
const UPDATE_JOIN_STATES_LOCK_NAME: &str = "update_join_states_lock";

/// Synapse `api/constants.py:UserTypes.SUPPORT` — support users are never
/// listed in the user directory.
const USER_TYPE_SUPPORT: &str = "support";

// ---------------------------------------------------------------------------
// Request plumbing: path arguments, access tokens, error shapes
// ---------------------------------------------------------------------------

/// Percent-decode one path segment. Only `%XX` is decoded — `+` is a literal
/// plus in a path, unlike form encoding. An invalid escape is left alone
/// (the subsequent user-id / field-name validation reports it).
fn percent_decode(segment: &str) -> String {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = &segment[i + 1..i + 3];
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The `/profile/` path arguments in ruma's order: `[user_id]` or
/// `[user_id, key_name]`, percent-decoded. A missing segment comes back as an
/// empty string so the caller can fail with Synapse's own "Invalid user id" /
/// "Field name too short" errors.
fn profile_path_args(path: &str) -> (String, Option<String>) {
    let segments: Vec<&str> = path.split('/').collect();
    let Some(at) = segments.iter().position(|s| *s == "profile") else {
        return (String::new(), None);
    };
    let user = segments.get(at + 1).copied().unwrap_or_default();
    let key = segments.get(at + 2).map(|s| percent_decode(s));
    (percent_decode(user), key)
}

/// Synapse `api/auth/base.py:get_access_token_from_request` — the
/// `Authorization: Bearer` header or the `access_token` query parameter,
/// never both. Every failure is `M_MISSING_TOKEN`, as in Synapse
/// (`MissingClientTokenError`).
fn access_token(request: &HttpRequest<Bytes>) -> Result<String> {
    let headers: Vec<&str> = request
        .headers()
        .get_all(header::AUTHORIZATION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    let query_token = request.uri().query().and_then(|query| {
        query.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key == "access_token").then(|| percent_decode(value))
        })
    });
    if !headers.is_empty() {
        if query_token.is_some() {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                ErrorKind::MissingToken,
                "Mixing Authorization headers and access_token query parameters.",
            ));
        }
        if headers.len() > 1 {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                ErrorKind::MissingToken,
                "Too many Authorization headers.",
            ));
        }
        let mut parts = headers[0].split(' ');
        match (parts.next(), parts.next(), parts.next()) {
            (Some("Bearer"), Some(token), None) => return Ok(token.to_owned()),
            _ => {
                return Err(ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    ErrorKind::MissingToken,
                    "Invalid Authorization header.",
                ));
            }
        }
    }
    query_token.ok_or_else(ApiError::missing_token)
}

/// Whether the request carries credentials at all (either form
/// [`access_token`] accepts). An optional profile read treats absence as an
/// anonymous request; a malformed credential is still an error.
fn has_credentials(request: &HttpRequest<Bytes>) -> bool {
    request.headers().contains_key(header::AUTHORIZATION)
        || request.uri().query().is_some_and(|query| {
            query.split('&').any(|pair| {
                pair.split_once('=')
                    .is_some_and(|(key, _)| key == "access_token")
            })
        })
}

/// Synapse `rest/client/profile.py:_auth_and_ratelimit_profile_lookup`:
/// authentication is optional unless `require_auth_for_profile_requests`,
/// and a supplied credential is always resolved (and its guest / lock gates
/// applied).
async fn profile_requester(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Option<Session>> {
    if !has_credentials(request) {
        return if ctx.config.require_auth_for_profile_requests {
            Err(ApiError::missing_token())
        } else {
            Ok(None)
        };
    }
    let token = access_token(request)?;
    requester(ctx, &token, true).await.map(Some)
}

/// Synapse `handlers/profile.py:check_profile_query_allowed` (MSC1301): with
/// `limit_profile_requests_to_users_who_share_rooms` a requester may only read
/// profiles of users they share a joined room with (and their own).
async fn check_profile_query_allowed(
    ctx: &Ctx,
    target: &ruma::OwnedUserId,
    requester: Option<&ruma::OwnedUserId>,
) -> Result<()> {
    if !ctx.config.limit_profile_requests_to_users_who_share_rooms {
        return Ok(());
    }
    let Some(requester) = requester else {
        return Ok(());
    };
    if requester == target {
        return Ok(());
    }
    let shared =
        rooms::does_pair_of_users_share_a_room(&ctx.database, requester.as_str(), target.as_str())
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if !shared {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            ErrorKind::Forbidden,
            "Profile isn't available",
        ));
    }
    Ok(())
}

/// A Matrix error whose body ruma's `StandardErrorBody` cannot express: an
/// `errcode` outside `ErrorKind` (`M_KEY_TOO_LARGE`, `M_PROFILE_TOO_LARGE`)
/// or an extra field (`soft_logout` on `M_USER_LOCKED`). `ErrorBody::Json` is
/// still ruma's own error type on the wire — there is no second error type.
fn raw_error(status: StatusCode, body: Value) -> ApiError {
    ApiError(RumaError::new(status, ErrorBody::Json(body)))
}

fn matrix_error(status: StatusCode, errcode: &str, message: &str) -> ApiError {
    raw_error(
        status,
        serde_json::json!({ "errcode": errcode, "error": message }),
    )
}

/// Synapse `UserLockedError`: 401 `M_USER_LOCKED` with `soft_logout: true`.
fn user_locked_error() -> ApiError {
    raw_error(
        StatusCode::UNAUTHORIZED,
        serde_json::json!({
            "errcode": "M_USER_LOCKED",
            "error": "User account has been locked",
            "soft_logout": true,
        }),
    )
}

/// Synapse `AuthError`: the http status is positional, the errcode is always
/// `M_FORBIDDEN`. Profile writes use both of Synapse's two shapes.
fn auth_error(status: StatusCode, message: &str) -> ApiError {
    ApiError::new(status, ErrorKind::Forbidden, message)
}

/// Synapse `ProfileRestServlet.on_GET` / `ProfileFieldRestServlet`: a path
/// user id that does not parse is `400 M_INVALID_PARAM "Invalid user id"`
/// (checked before ruma's request parse, which would answer `M_BAD_JSON`).
fn check_user_id(user_id: &str) -> Result<ruma::OwnedUserId> {
    UserId::parse(user_id).map_err(|_| ApiError::invalid_param("Invalid user id"))
}

/// Synapse `ProfileFieldRestServlet` field-name checks (`on_GET`, `on_PUT`,
/// `on_DELETE` all run them): empty, longer than `MAX_CUSTOM_FIELD_LEN`
/// UTF-8 bytes, or outside the spec's exact `keyName` pattern.
///
/// The pattern is the spec's (profile.yaml, `keyName`):
/// `^(avatar_url|displayname|m\.tz|[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+)$`.
/// Custom keys must be namespaced (at least one dot) and use only lowercase
/// alphanumerics and `_` inside each dot-separated segment.
fn check_field_name(field: &str) -> Result<()> {
    if field.is_empty() {
        return Err(ApiError::invalid_param("Field name too short"));
    }
    if field.len() > MAX_CUSTOM_FIELD_LEN {
        return Err(matrix_error(
            StatusCode::BAD_REQUEST,
            "M_KEY_TOO_LARGE",
            "Field name too long",
        ));
    }
    if !is_valid_key_name(field) {
        return Err(ApiError::invalid_param(
            "Field name does not match the keyName grammar",
        ));
    }
    Ok(())
}

/// The spec's `keyName` pattern (see [`check_field_name`]).
fn is_valid_key_name(field: &str) -> bool {
    if matches!(field, "avatar_url" | "displayname" | "m.tz") {
        return true;
    }
    let mut segments = field.split('.');
    let Some(first) = segments.next() else {
        return false;
    };
    let segment_ok = |segment: &str| {
        let mut chars = segment.chars();
        matches!(chars.next(), Some(c) if c.is_ascii_lowercase())
            && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    // Custom keys are namespaced: at least one dot.
    segment_ok(first) && segments.clone().next().is_some() && segments.all(segment_ok)
}

/// Synapse `parse_json_object_from_request`: the body must be a JSON object.
fn parse_json_object(body: &[u8]) -> Result<Map<String, Value>> {
    let value: Value =
        serde_json::from_slice(body).map_err(|error| ApiError::bad_json(error.to_string()))?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| ApiError::bad_json("Content must be a JSON object."))
}

/// Synapse `api/auth/internal.py:get_user_by_req` for the profile servlets:
/// resolve the opaque access token through the auth authority, then apply the
/// guest / locked gates. Account-expiry (`account_validity`) is config-gated
/// in Synapse and has no knob here, so it is not consulted.
async fn requester(ctx: &Ctx, token: &str, allow_guest: bool) -> Result<Session> {
    let lookup = auth::get_user_by_access_token(&ctx.database, token)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let Some(lookup) = lookup else {
        return Err(ApiError::unknown_token(false));
    };
    if let Some(valid_until_ms) = lookup.valid_until_ms
        && valid_until_ms < auth::now_ms()
    {
        // Synapse `InvalidClientTokenError`: 401 M_UNKNOWN_TOKEN with a
        // soft logout, "Access token has expired".
        let mut data = UnknownTokenErrorData::new();
        data.soft_logout = true;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            ErrorKind::UnknownToken(data),
            "Access token has expired",
        ));
    }
    let user_id = UserId::parse(&lookup.user_id)
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if lookup.is_guest && !allow_guest {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            ErrorKind::GuestAccessForbidden,
            "Guest access not allowed",
        ));
    }
    if accounts::get_user_locked_status(&ctx.database, user_id.as_str())
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
    {
        return Err(user_locked_error());
    }
    Ok(Session {
        user_id,
        device_id: lookup.device_id.map(Into::into),
        appservice_id: lookup.appservice_id,
        is_guest: lookup.is_guest,
    })
}

/// The profile write authorisation Synapse keeps in `set_displayname` /
/// `set_avatar_url` / `set_profile_field` / `delete_profile_field`. The
/// displayname and avatar setters refuse with **400** `M_FORBIDDEN`; the
/// custom-key refusals differ by operation — PUT `set_profile_field` is
/// `AuthError(403, ...)` (handlers/profile.py:560), DELETE
/// `delete_profile_field` is `AuthError(400, ...)` (handlers/profile.py:595),
/// both with the same message. `custom_status` is that operation-specific
/// status.
fn authorize_target(
    session: &Session,
    is_admin: bool,
    target: &ruma::OwnedUserId,
    field: &str,
    custom_status: StatusCode,
) -> Result<()> {
    if is_admin || session.user_id == *target {
        return Ok(());
    }
    match field {
        "displayname" => Err(auth_error(
            StatusCode::BAD_REQUEST,
            "Cannot set another user's displayname",
        )),
        "avatar_url" => Err(auth_error(
            StatusCode::BAD_REQUEST,
            "Cannot set another user's avatar_url",
        )),
        _ => Err(auth_error(
            custom_status,
            "Cannot set another user's profile",
        )),
    }
}

/// Synapse `set_displayname` / `set_avatar_url` start with the config gate and
/// raise `400 M_FORBIDDEN` when the static field is disabled. Custom keys are
/// not covered (Synapse's `enable_set_displayname` is theirs alone).
fn ensure_profile_write_enabled(ctx: &Ctx, field: &str) -> Result<()> {
    if field == "displayname" && !ctx.config.registration.enable_set_displayname {
        return Err(auth_error(
            StatusCode::BAD_REQUEST,
            "Changing display names is disabled",
        ));
    }
    if field == "avatar_url" && !ctx.config.registration.enable_set_avatar_url {
        return Err(auth_error(
            StatusCode::BAD_REQUEST,
            "Changing avatar URLs is disabled",
        ));
    }
    Ok(())
}

fn is_local(ctx: &Ctx, user_id: &ruma::OwnedUserId) -> bool {
    user_id.server_name() == ctx.config.server_name
}

/// Synapse `handlers/user_directory.py:handle_local_profile_change` gate —
/// the full `should_include_local_user_in_dir`
/// (`storage/databases/main/user_directory.py:446`): appservice senders,
/// appservice-namespace users, support users, deactivated users, and user ids
/// with no `users` row are all omitted from the directory, so a profile write
/// for one of them must not touch `user_directory`.
async fn should_include_in_user_dir(
    db: &impl sea_orm::ConnectionTrait,
    user_id: &str,
) -> Result<bool> {
    // Takes the caller's connection (the write transaction), not the pool:
    // every read of a write composition must see the same snapshot, and a
    // second pooled connection would deadlock a single-connection database.
    let by_sender = appservice::get_app_service_by_sender(db, user_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if by_sender.is_some() {
        return Ok(false);
    }
    let services = appservice::list_app_services(db)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if services
        .iter()
        .any(|service| appservice::is_user_in_namespace(service, user_id))
    {
        return Ok(false);
    }
    // Support users are for diagnostics and never listed (Synapse
    // `is_support_user`).
    if accounts::get_user_type(db, user_id).await?.as_deref() == Some(USER_TYPE_SUPPORT) {
        return Ok(false);
    }
    // Deactivated users are not contactable; a user id with no `users` row is
    // the same "do not include" Synapse gets from its `except StoreError`.
    match accounts::get_user_deactivated_status(db, user_id).await {
        Ok(deactivated) => Ok(!deactivated),
        Err(error) if error.0.status_code == StatusCode::NOT_FOUND => Ok(false),
        Err(error) => Err(error),
    }
}

// ---------------------------------------------------------------------------
// The write composition
// ---------------------------------------------------------------------------

/// What one request does to the profile row. Synapse's three setters differ
/// only in which column / `fields` key they touch and whether an empty value
/// stores NULL (`""` clears `displayname` and `avatar_url`); the repository's
/// per-column writers plus `set_profile_field` / `delete_profile_field` model
/// that split.
struct FieldWrite {
    /// `displayname`, `avatar_url`, or a custom key.
    field: String,
    /// The value to store, in its JSON form (custom keys keep their JSON
    /// type); `None` clears the field (Synapse stores NULL / removes the key).
    stored: Option<Value>,
    /// The value as sent, for the 64 KiB whole-profile accounting.
    sized: Value,
    /// Synapse size-checks a write that sets a value, never a clear.
    check_size: bool,
}

impl FieldWrite {
    /// Custom fields do not propagate into the user directory or room
    /// membership events (Synapse `set_profile_field` / `delete_profile_field`,
    /// handlers/profile.py:562 and :597 — "Custom fields do not propagate into
    /// the user directory *or* rooms").
    fn propagates_to_rooms(&self) -> bool {
        matches!(self.field.as_str(), "displayname" | "avatar_url")
    }
}

/// One profile write, composed the way Synapse's setters compose their side
/// effects:
///
/// 1. the 64 KiB whole-profile check (Synapse `_check_profile_size`, storage);
/// 2. the durable field write (`repo::accounts`) — one column / one `fields`
///    key, never a stale snapshot of the whole row;
/// 3. the `user_directory` write-through (`handle_local_profile_change`),
///    displayname / avatar writes only;
/// 4. the `profile_updates` stream bump.
///
/// After the transaction commits, and only for the static setters, the
/// `m.room.member` rewrite runs (`_update_join_states`).
///
/// One transaction for 1-4 because a crash must not leave the directory stale
/// against the profile row; the join-state rewrite runs outside it exactly as
/// Synapse runs it outside the store write (async task there, inline here),
/// and never fails the endpoint.
async fn persist_profile_change(ctx: &Ctx, user_id: &str, write: &FieldWrite) -> Result<()> {
    let txn = ctx
        .database
        .begin()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;

    if write.check_size {
        check_profile_size(&txn, user_id, write).await?;
    }

    match write.field.as_str() {
        "displayname" => {
            accounts::set_profile_displayname(
                &txn,
                user_id,
                write.stored.as_ref().and_then(Value::as_str),
            )
            .await?;
        }
        "avatar_url" => {
            accounts::set_profile_avatar_url(
                &txn,
                user_id,
                write.stored.as_ref().and_then(Value::as_str),
            )
            .await?;
        }
        _ => match &write.stored {
            Some(value) => accounts::set_profile_field(&txn, user_id, &write.field, value).await?,
            None => accounts::delete_profile_field(&txn, user_id, &write.field).await?,
        },
    }

    if write.propagates_to_rooms() && should_include_in_user_dir(&txn, user_id).await? {
        let profile = accounts::get_profileinfo(&txn, user_id).await?;
        directory::update_profile_in_user_dir(
            &txn,
            user_id,
            profile.display_name.as_deref(),
            profile.avatar_url.as_deref(),
        )
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    }

    let ids = streams::stream_id_alloc::allocate_stream_ids(&txn, PROFILE_UPDATES_STREAM, 1)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    record_profile_update(&txn, ids[0], user_id, &write.field).await?;
    streams::stream_positions::advance_stream_position(
        &txn,
        PROFILE_UPDATES_STREAM,
        PROFILE_WRITER,
        ids[0],
        true,
    )
    .await
    .map_err(|error| ApiError::internal_error(error.to_string()))?;

    txn.commit()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;

    if write.propagates_to_rooms()
        && let Err(error) = update_join_states(ctx, user_id).await
    {
        // Synapse's `_update_join_states_task` logs per-room failures and
        // carries on; the profile write itself has already committed.
        tracing::warn!(%user_id, ?error, "update_join_states failed");
    }
    Ok(())
}

/// The readable half of the `profile_updates` stream: which user's field one
/// allocated id changed. Deletions record the field as well, so a reader can
/// resolve it to `null`. Kept beside the stream bump it belongs to.
async fn record_profile_update(
    txn: &impl sea_orm::ConnectionTrait,
    stream_id: i64,
    user_id: &str,
    field: &str,
) -> Result<()> {
    txn.execute_raw(shitpost_data::repo::sql_stmt(
        txn.get_database_backend(),
        "INSERT INTO profile_updates (stream_id, user_id, field) VALUES (?, ?, ?)",
        [
            stream_id.into(),
            user_id.to_owned().into(),
            field.to_owned().into(),
        ],
    ))
    .await
    .map_err(|error| ApiError::internal_error(error.to_string()))?;
    Ok(())
}

/// The `(from, to]` window of the profile-updates log as `(user_id, field)`
/// pairs in stream order, for MSC4429 `/sync`.
pub(crate) async fn profile_updates_between(
    db: &impl sea_orm::ConnectionTrait,
    from: i64,
    to: i64,
) -> Result<Vec<(String, String)>> {
    let rows = db
        .query_all_raw(shitpost_data::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT user_id, field FROM profile_updates WHERE stream_id > ? AND stream_id <= ? \
             ORDER BY stream_id",
            [from.into(), to.into()],
        ))
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    rows.iter()
        .map(|row| {
            let user: String = row
                .try_get("", "user_id")
                .map_err(|error| ApiError::internal_error(error.to_string()))?;
            let field: String = row
                .try_get("", "field")
                .map_err(|error| ApiError::internal_error(error.to_string()))?;
            Ok((user, field))
        })
        .collect()
}

/// Synapse `ProfileWorkerStore._check_profile_size` (storage ported here
/// through the repository's reads until it lands in `repo::accounts` with the
/// write): the canonical-JSON size of the whole profile — the existing custom
/// fields minus the key being overwritten, plus the `displayname` and
/// `avatar_url` entries when they are not the key being written, plus the
/// incoming entry — must stay within `MAX_PROFILE_SIZE`.
///
/// The byte count is the compact-JSON count, which is what SQLite measures;
/// Synapse's own tests already allow a byte of backend slack here.
async fn check_profile_size(
    txn: &impl sea_orm::ConnectionTrait,
    user_id: &str,
    write: &FieldWrite,
) -> Result<()> {
    let mut fields = accounts::get_profile_fields(txn, user_id).await?;
    fields.remove(&write.field);
    let fields_len = Value::Object(fields).to_string().len();
    // Synapse discounts the braces of the fields object and adds one for a
    // comma: `-2 + 1`. An empty object contributes 1, an absent one 0.
    let mut total_bytes = fields_len.saturating_sub(1);

    let profile = accounts::get_profileinfo(txn, user_id).await?;
    if write.field != "displayname"
        && let Some(display_name) = &profile.display_name
    {
        total_bytes += display_name.len() + "displayname".len() + PER_VALUE_EXTRA;
    }
    if write.field != "avatar_url"
        && let Some(avatar_url) = &profile.avatar_url
    {
        total_bytes += avatar_url.len() + "avatar_url".len() + PER_VALUE_EXTRA;
    }

    total_bytes += serde_json::to_string(&serde_json::json!({ write.field.clone(): write.sized }))
        .map(|entry| entry.len())
        .unwrap_or(0);

    if total_bytes > MAX_PROFILE_SIZE {
        return Err(matrix_error(
            StatusCode::BAD_REQUEST,
            "M_PROFILE_TOO_LARGE",
            "Profile too large",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Join-state propagation (Synapse _update_join_states)
// ---------------------------------------------------------------------------

/// Synapse `handlers/profile.py:_update_join_states` (the bookkeeping) and
/// `_update_join_states_task` (the rewrite): re-send a `join` membership for
/// every room the target is joined to, carrying the current global profile in
/// the member content.
///
/// Synapse runs this as a task-scheduler task, cancelling any in-flight one
/// for the same target under a worker lock and rescheduling; there is no task
/// queue here, so the rewrite runs inline after the profile commit — strictly
/// earlier than Synapse's "within seconds" — under the same
/// [`UPDATE_JOIN_STATES_LOCK_NAME`] row lock. Holding the lock across the
/// per-room reads and writes is what makes the last rewrite to run read the
/// latest profile row: without it, a slower rewrite could persist older
/// profile content over a newer one.
async fn update_join_states(ctx: &Ctx, target_user: &str) -> Result<()> {
    // Synapse does not rewrite the room state of shadow-banned requesters
    // ("Do not actually update the room state for shadow-banned users").
    let shadow_banned = accounts::get_user_by_id(&ctx.database, target_user)
        .await?
        .map(|user| user.shadow_banned)
        .unwrap_or(false);
    if shadow_banned {
        return Ok(());
    }

    let mut room_ids: Vec<String> = rooms::get_rooms_for_user(&ctx.database, target_user)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .into_iter()
        .collect();
    // Synapse walks the sorted room list and resumes at `last_room_id` after a
    // task restart; the total order keeps two rewrites from fanning out in
    // different orders.
    room_ids.sort();

    let lock = JoinStatesLock::acquire(ctx, target_user).await?;
    for room_id in &room_ids {
        if let Some(lock) = &lock {
            // A long rewrite must not let its lease expire mid-loop.
            lock.renew(ctx).await?;
        }
        if let Err(error) = rewrite_join_state_for_room(ctx, target_user, room_id).await {
            // Synapse logs "Failed to update join event for room %s" and
            // carries on with the remaining rooms.
            tracing::warn!(%target_user, %room_id, ?error, "failed to update join event");
        }
    }
    if let Some(lock) = &lock {
        lock.release(ctx).await?;
    }
    Ok(())
}

/// One room's half of [`update_join_states`]: Synapse
/// `RoomMemberHandler.update_membership(requester, target, room_id, "join")`
/// as `_update_join_states_task` calls it. The content is rebuilt from the
/// target's **current** global profile — the rewrite deliberately stomps any
/// per-room displayname / avatar the member event carried (Synapse's own note
/// on `_update_join_states`) — and the event is sent as the target user
/// (Synapse remints the requester as the target: "the requesting user cannot
/// send the join event to update the display name in the rooms").
async fn rewrite_join_state_for_room(ctx: &Ctx, target_user: &str, room_id: &str) -> Result<()> {
    let profile = accounts::get_profileinfo(&ctx.database, target_user).await?;
    let mut content = Map::new();
    content.insert("membership".to_owned(), Value::String("join".to_owned()));
    if let Some(display_name) = profile.display_name {
        content.insert("displayname".to_owned(), Value::String(display_name));
    }
    if let Some(avatar_url) = profile.avatar_url {
        content.insert("avatar_url".to_owned(), Value::String(avatar_url));
    }
    message::create_and_send_member_event(
        ctx,
        &ClientEventRequest {
            room_id: room_id.to_owned(),
            sender: target_user.to_owned(),
            device_id: None,
            event_type: "m.room.member".to_owned(),
            state_key: Some(target_user.to_owned()),
            content: Value::Object(content),
            txn_id: None,
            origin_server_ts: None,
            redacts: None,
            sticky_duration_ms: None,
        },
    )
    .await?;
    Ok(())
}

/// How long [`JoinStatesLock::acquire`] polls before giving up and letting the
/// rewrite run unguarded. Contention here is two profile writes to the same
/// user within milliseconds; a live holder is expected to release in well
/// under this, and a dead one's row expires after
/// `streams::LOCK_TIMEOUT_MS` (2 min).
const JOIN_STATES_LOCK_WAIT_MS: i64 = 30_000;

/// A `worker_locks` lease for one target's join-state rewrite — the durable
/// form of Synapse's `UPDATE_JOIN_STATES_LOCK_NAME` acquire
/// (`repo::streams::worker_locks`; rows expire [`streams::LOCK_TIMEOUT_MS`]
/// after the holder stops renewing, so a killed process cannot wedge the
/// rewrite forever).
///
/// `instance_name` and `token` are fresh per acquisition. Synapse's stable
/// instance id lets a restarted worker steal its own dead lock immediately;
/// a stable per-process id is exactly the ambient state the stateless contract
/// forbids, so a restart waits the timeout out instead. On wait exhaustion
/// [`JoinStatesLock::acquire`] returns `None` and the rewrite proceeds
/// unguarded (logged): the residual race is one slow rewrite persisting stale
/// profile content over a faster one's, which the next profile write repairs.
struct JoinStatesLock {
    /// The `worker_locks.lock_key` — the target user id.
    lock_key: String,
    token: String,
}

impl JoinStatesLock {
    async fn acquire(ctx: &Ctx, target_user: &str) -> Result<Option<Self>> {
        let token = random_token();
        let deadline = auth::now_ms() + JOIN_STATES_LOCK_WAIT_MS;
        loop {
            let taken = {
                let txn: DatabaseTransaction = ctx
                    .database
                    .begin()
                    .await
                    .map_err(|error| ApiError::internal_error(error.to_string()))?;
                let taken = streams::worker_locks::try_acquire_lock(
                    &txn,
                    UPDATE_JOIN_STATES_LOCK_NAME,
                    target_user,
                    &token,
                    &token,
                    auth::now_ms(),
                )
                .await
                .map_err(|error| ApiError::internal_error(error.to_string()))?;
                txn.commit()
                    .await
                    .map_err(|error| ApiError::internal_error(error.to_string()))?;
                taken
            };
            if taken {
                return Ok(Some(Self {
                    lock_key: target_user.to_owned(),
                    token,
                }));
            }
            if auth::now_ms() >= deadline {
                tracing::warn!(
                    %target_user,
                    "update_join_states_lock unavailable; rewriting unguarded"
                );
                return Ok(None);
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// Bump `last_renewed_ts` so a long rewrite is not stolen mid-loop. A
    /// `false` back means the lease was already taken (timeout); the rewrite
    /// continues — the row lock is advisory (see `worker_locks` docs).
    async fn renew(&self, ctx: &Ctx) -> Result<()> {
        let txn: DatabaseTransaction = ctx
            .database
            .begin()
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        let _held = streams::worker_locks::renew_lock(
            &txn,
            UPDATE_JOIN_STATES_LOCK_NAME,
            &self.lock_key,
            &self.token,
            auth::now_ms(),
        )
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
        txn.commit()
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        Ok(())
    }

    async fn release(&self, ctx: &Ctx) -> Result<()> {
        let txn: DatabaseTransaction = ctx
            .database
            .begin()
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        streams::worker_locks::release_lock(
            &txn,
            UPDATE_JOIN_STATES_LOCK_NAME,
            &self.lock_key,
            &self.token,
        )
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
        txn.commit()
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        Ok(())
    }
}

/// A random hex token (Synapse's lock `token`); process identity is not kept
/// anywhere, so two replicas never look like "the same instance".
fn random_token() -> String {
    let mut bytes = [0u8; 16];
    // getrandom can only fail if the OS entropy source is broken.
    getrandom::fill(&mut bytes).expect("operating system entropy source failed");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// `GET /_matrix/federation/v1/query/profile` for a remote user. The body is
/// the server's JSON object, either whole or restricted to `field`.
async fn remote_profile(ctx: &Ctx, user: &UserId, field: Option<&str>) -> Result<Value> {
    let mut uri = format!(
        "/_matrix/federation/v1/query/profile?user_id={}",
        utf8_percent_encode(user.as_str(), NON_ALPHANUMERIC)
    );
    if let Some(field) = field {
        uri.push_str("&field=");
        uri.push_str(&utf8_percent_encode(field, NON_ALPHANUMERIC).to_string());
    }
    let (status, body) = crate::federation_media::verifier(ctx)?
        .signed_get(
            crate::federation_media::signer(ctx)?,
            user.server_name().as_str(),
            &uri,
            Some("application/json"),
        )
        .await
        .map_err(|error| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                ErrorKind::Unknown,
                error.to_string(),
            )
        })?;
    match status {
        200 => serde_json::from_slice(&body).map_err(|error| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                ErrorKind::Unknown,
                error.to_string(),
            )
        }),
        403 => Err(ApiError::forbidden(
            "Remote server denied the profile request",
        )),
        404 => Err(ApiError::not_found("Profile was not found")),
        _ => Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            ErrorKind::Unknown,
            format!("Remote server returned {status}"),
        )),
    }
}

fn json_body(status: StatusCode, value: Value) -> Result<Response> {
    let body =
        serde_json::to_vec(&value).map_err(|error| ApiError::internal_error(error.to_string()))?;
    http::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .map_err(|error| ApiError::internal_error(error.to_string()))
}

/// `GET /_matrix/client/v3/profile/{userId}` — getUserProfile
///
/// Synapse: `rest/client/profile.py:ProfileRestServlet` +
/// `handlers/profile.py:get_profile`. A profile that is entirely unset — no
/// displayname, no avatar, no custom fields — is `404 M_NOT_FOUND "Profile
/// was not found"`, and set fields are the only keys in the response.
///
/// Unauthenticated by default; `require_auth_for_profile_requests` and
/// `limit_profile_requests_to_users_who_share_rooms` gate it when configured
/// (Synapse `check_profile_query_allowed`).
pub async fn get_user_profile(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let requester = profile_requester(ctx, &request).await?;
    let (parts, body) = request.into_parts();
    let (user_arg, _) = profile_path_args(parts.uri.path());
    check_user_id(&user_arg)?;
    let request = get_profile::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[user_arg.as_str()],
    )?;
    let target = request.user_id;
    check_profile_query_allowed(ctx, &target, requester.as_ref().map(|s| &s.user_id)).await?;

    if !is_local(ctx, &target) {
        let profile = remote_profile(ctx, &target, None).await?;
        return json_body(StatusCode::OK, profile);
    }

    let profile = accounts::get_profileinfo(&ctx.database, target.as_str()).await?;
    let extra_fields = accounts::get_profile_fields(&ctx.database, target.as_str()).await?;
    if accounts::get_user_by_id(&ctx.database, target.as_str())
        .await?
        .is_none()
        || (profile.display_name.is_none()
            && profile.avatar_url.is_none()
            && extra_fields.is_empty())
    {
        return Err(ApiError::not_found("Profile was not found"));
    }

    // Synapse omits unset displayname/avatar_url and then folds the custom
    // fields in (`ret.update(extra_fields)`), which win on a key collision.
    let mut response = get_profile::v3::Response::new();
    if let Some(display_name) = profile.display_name {
        response
            .data
            .set("displayname".to_owned(), Value::String(display_name));
    }
    if let Some(avatar_url) = profile.avatar_url {
        response
            .data
            .set("avatar_url".to_owned(), Value::String(avatar_url));
    }
    for (name, value) in extra_fields {
        response.data.set(name, value);
    }
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(Body::from))
}

/// `GET /_matrix/client/v3/profile/{userId}/{keyName}` — getProfileField
///
/// Synapse: `ProfileFieldRestServlet.on_GET`. The body is
/// `{keyName: value}`; an unset field — static or custom — is
/// `404 M_NOT_FOUND "Profile was not found"`, the contract the spec's 404
/// describes. The remote profile is the same contract: a field the remote
/// omits from its body is a 404.
pub async fn get_profile_field(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let requester = profile_requester(ctx, &request).await?;
    let (parts, body) = request.into_parts();
    let (user_arg, key_arg) = profile_path_args(parts.uri.path());
    check_user_id(&user_arg)?;
    let field = key_arg.unwrap_or_default();
    check_field_name(&field)?;
    let request = get_profile_field::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[user_arg.as_str(), field.as_str()],
    )?;
    let target = request.user_id;
    check_profile_query_allowed(ctx, &target, requester.as_ref().map(|s| &s.user_id)).await?;

    if !is_local(ctx, &target) {
        let profile = remote_profile(ctx, &target, Some(&field)).await?;
        let Some(value) = profile.get(&field).cloned() else {
            // The remote omits absent keys; an unset field is a 404.
            return Err(ApiError::not_found("Profile was not found"));
        };
        let mut object = Map::new();
        object.insert(field, value);
        return json_body(StatusCode::OK, Value::Object(object));
    }

    let value = match field.as_str() {
        "displayname" => accounts::get_profile_displayname(&ctx.database, target.as_str())
            .await?
            .map(Value::String),
        "avatar_url" => accounts::get_profile_avatar_url(&ctx.database, target.as_str())
            .await?
            .map(Value::String),
        _ => {
            let found = accounts::get_profile_field(&ctx.database, target.as_str(), &field).await?;
            // A stored JSON null is present and comes back as a JSON null
            // (Synapse `test_non_string`); only a missing key is a 404.
            found
        }
    };
    let Some(value) = value else {
        return Err(ApiError::not_found("Profile was not found"));
    };

    let mut object = Map::new();
    object.insert(field, value);
    let body = serde_json::to_vec(&Value::Object(object))
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    http::Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .map_err(|error| ApiError::internal_error(error.to_string()))
}

/// `PUT /_matrix/client/v3/profile/{userId}/{keyName}` — setProfileField
///
/// Synapse: `ProfileFieldRestServlet.on_PUT` → `set_displayname` /
/// `set_avatar_url` / `set_profile_field`. The body is `{keyName: value}`;
/// `value` is a string for `displayname` (trimmed; `""` clears) and
/// `avatar_url` (`""` clears), and any JSON value for a custom key.
///
/// The body is read as the servlet reads it (`content[field_name]`) rather
/// than through ruma's `set_profile_field::v3::Request`: ruma types
/// `avatar_url` as an `MxcUri` and would refuse the plain-string avatars
/// Synapse accepts, and it answers `M_BAD_JSON` where Synapse answers
/// `M_INVALID_PARAM "'displayname' must be a string"`.
pub async fn set_profile_field(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let token = access_token(&request)?;
    let (parts, body) = request.into_parts();
    let (user_arg, key_arg) = profile_path_args(parts.uri.path());
    let target = check_user_id(&user_arg)?;
    let field = key_arg.unwrap_or_default();

    // Guests may set their own displayname and nothing else (Synapse
    // `allow_guest=field_name == ProfileFields.DISPLAYNAME`).
    let session = requester(ctx, &token, field == "displayname").await?;
    let is_admin = accounts::is_server_admin(&ctx.database, session.user_id.as_str()).await?;
    check_field_name(&field)?;
    ensure_profile_write_enabled(ctx, &field)?;

    let content = parse_json_object(&body)?;
    if content.len() != 1 || !content.contains_key(&field) {
        return Err(ApiError::bad_json(format!(
            "Expected exactly one property named '{field}'"
        )));
    }
    let value = content.get(&field).cloned().expect("checked present");

    if accounts::get_user_suspended_status(&ctx.database, session.user_id.as_str()).await? {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            ErrorKind::UserSuspended,
            "Updating profile while account is suspended is not allowed.",
        ));
    }

    if !is_local(ctx, &target) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "User is not hosted on this homeserver",
        ));
    }
    // PUT: the custom-key refusal is 403 (handlers/profile.py:560).
    authorize_target(&session, is_admin, &target, &field, StatusCode::FORBIDDEN)?;

    let write = build_write(&field, value, true)?;
    persist_profile_change(ctx, target.as_str(), &write).await?;

    Ok(set_profile_field::v3::Response::new()
        .try_into_http_response::<Vec<u8>>()?
        .map(Body::from))
}

/// `DELETE /_matrix/client/v3/profile/{userId}/{keyName}` — deleteProfileField
///
/// Synapse: `ProfileFieldRestServlet.on_DELETE` — `displayname` and
/// `avatar_url` go through their setters with `""` (so the same 400-authorisation
/// shape applies), custom keys through `delete_profile_field` (403). Deleting
/// a key that was never set is still `200 {}`.
pub async fn delete_profile_field(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let token = access_token(&request)?;
    let (parts, body) = request.into_parts();
    let (user_arg, key_arg) = profile_path_args(parts.uri.path());
    let target = check_user_id(&user_arg)?;
    let field = key_arg.unwrap_or_default();
    let request = delete_profile_field::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[user_arg.as_str(), field.as_str()],
    )?;

    let session = requester(ctx, &token, field == "displayname").await?;
    let is_admin = accounts::is_server_admin(&ctx.database, session.user_id.as_str()).await?;
    check_field_name(&field)?;
    ensure_profile_write_enabled(ctx, &field)?;
    let _ = request;

    if accounts::get_user_suspended_status(&ctx.database, session.user_id.as_str()).await? {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            ErrorKind::UserSuspended,
            "Updating profile while account is suspended is not allowed.",
        ));
    }

    if !is_local(ctx, &target) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "User is not hosted on this homeserver",
        ));
    }

    // Synapse routes the static fields through their setters with `""`, which
    // both clears the column and keeps the setter's authorisation shape; the
    // custom-key DELETE arm refuses with **400** `M_FORBIDDEN`
    // (`delete_profile_field`, handlers/profile.py:595 — not the 403 its PUT
    // sibling uses).
    let write = if field == "displayname" || field == "avatar_url" {
        authorize_target(&session, is_admin, &target, &field, StatusCode::FORBIDDEN)?;
        build_write(&field, Value::String(String::new()), false)?
    } else {
        authorize_target(&session, is_admin, &target, &field, StatusCode::BAD_REQUEST)?;
        FieldWrite {
            field: field.clone(),
            stored: None,
            sized: Value::Null,
            check_size: false,
        }
    };
    persist_profile_change(ctx, target.as_str(), &write).await?;

    Ok(delete_profile_field::v3::Response::new()
        .try_into_http_response::<Vec<u8>>()?
        .map(Body::from))
}

/// Narrow a request's `{keyName: value}` into what the repository stores.
///
/// Synapse `set_displayname`: the value is trimmed and only a literally empty
/// request clears the column (a whitespace-only displayname is stored as an
/// empty string). Synapse `set_avatar_url`: no trim, `""` clears. Custom keys
/// store the **original JSON value** — a number stays a number, `null` stays a
/// JSON null (`tests/rest/client/test_profile.py::test_non_string` pins the
/// round trip) — and `repo::accounts::set_profile_field` persists it as JSON.
fn build_write(field: &str, value: Value, check_size: bool) -> Result<FieldWrite> {
    if value.is_null() {
        return Err(ApiError::invalid_param(
            "Profile field values must not be null",
        ));
    }
    match field {
        "displayname" => {
            let Value::String(raw) = value else {
                return Err(ApiError::invalid_param("'displayname' must be a string"));
            };
            if raw.chars().count() > MAX_DISPLAYNAME_LEN {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorKind::Unknown,
                    format!("Displayname is too long (max {MAX_DISPLAYNAME_LEN})"),
                ));
            }
            let stored = if raw.is_empty() {
                None
            } else {
                Some(Value::String(raw.trim().to_owned()))
            };
            // Synapse size-checks only a write that actually sets a value.
            let sets_a_value = stored.is_some();
            let sized = Value::String(
                stored
                    .as_ref()
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            );
            Ok(FieldWrite {
                field: field.to_owned(),
                stored,
                sized,
                check_size: check_size && sets_a_value,
            })
        }
        "avatar_url" => {
            let Value::String(raw) = value else {
                return Err(ApiError::invalid_param("'avatar_url' must be a string"));
            };
            if raw.chars().count() > MAX_AVATAR_URL_LEN {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorKind::Unknown,
                    format!("Avatar URL is too long (max {MAX_AVATAR_URL_LEN})"),
                ));
            }
            if !raw.is_empty() {
                check_avatar_url(&raw)?;
            }
            let stored = if raw.is_empty() {
                None
            } else {
                Some(Value::String(raw))
            };
            let sets_a_value = stored.is_some();
            let sized = Value::String(
                stored
                    .as_ref()
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            );
            Ok(FieldWrite {
                field: field.to_owned(),
                stored,
                sized,
                check_size: check_size && sets_a_value,
            })
        }
        _ => {
            if field == "m.tz" {
                let Value::String(raw) = &value else {
                    return Err(ApiError::invalid_param("'m.tz' must be a string"));
                };
                check_timezone(raw)?;
            }
            Ok(FieldWrite {
                field: field.to_owned(),
                sized: value.clone(),
                stored: Some(value),
                check_size,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use axum::Json;
    use axum::Router;
    use axum::extract::Request as AxumRequest;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use serde_json::json;
    use shitpost_cluster::Cluster;
    use shitpost_cluster::directory::MemoryDirectory;
    use shitpost_cluster::signer::{FederationSigner, KeyMaterial, OldKey, Signature};
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::repo::{accounts, auth, streams};
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};
    use tokio::net::TcpListener;

    use super::*;

    /// Strip `--` line comments and split on `;` — the migration application
    /// pattern the data crate's own tests use.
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

    /// In-memory SQLite through the real migration DDL for every table these
    /// operations touch. One connection: each pooled `sqlite::memory:`
    /// connection would get its own empty database.
    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:".to_owned());
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        for migration in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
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
            include_str!("../../shitpost-data/src/migrations/1300_push.sql"),
            include_str!("../../shitpost-data/src/migrations/1400_directory.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
            include_str!("../../shitpost-data/src/migrations/1700_threads.sql"),
            include_str!("../../shitpost-data/src/migrations/3350_profile_updates.sql"),
        ] {
            for statement in split_sql(migration) {
                db.execute_unprepared(&statement)
                    .await
                    .unwrap_or_else(|error| panic!("migration statement failed: {error}"));
            }
        }
        db
    }

    async fn test_ctx() -> Ctx {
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
        Ctx::new(config, test_db().await).await.unwrap()
    }

    /// A local account with a profile row and an access token.
    async fn user_with_token(ctx: &Ctx, user_id: &str, token: &str) {
        accounts::register_user(&ctx.database, user_id, None, true, false, None, None, false)
            .await
            .unwrap();
        auth::add_access_token_to_user(
            &ctx.database,
            user_id,
            token,
            Some("DEV"),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    }

    fn request(
        method: http::Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> HttpRequest<Bytes> {
        let mut builder = HttpRequest::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match body {
            Some(body) => Bytes::from(serde_json::to_vec(&body).unwrap()),
            None => Bytes::new(),
        };
        builder.body(body).unwrap()
    }

    async fn json_body(response: Response) -> Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// Render an error the way `shitpost_http::error_response` does, so the
    /// tests can assert the wire `errcode` (including the ones outside ruma's
    /// `ErrorKind`).
    fn error_json(error: &ApiError) -> Value {
        let response = error.0.clone().try_into_http_response::<Vec<u8>>().unwrap();
        serde_json::from_slice(response.body()).unwrap()
    }

    struct TestSigner(ed25519_dalek::SigningKey);

    impl TestSigner {
        fn new() -> Self {
            Self(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]))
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
                signature: base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD_NO_PAD,
                    self.0.sign(bytes).to_bytes(),
                ),
            })
        }
        async fn public_key(&self) -> anyhow::Result<Vec<u8>> {
            Ok(self.0.verifying_key().to_bytes().to_vec())
        }
        fn verify_keys(&self) -> Vec<KeyMaterial> {
            vec![KeyMaterial {
                key_id: self.key_id(),
                public_key: self.0.verifying_key().to_bytes().to_vec(),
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

    async fn federation_ctx() -> Ctx {
        let mut ctx = test_ctx().await;
        let directory = Arc::new(MemoryDirectory::default());
        let cluster = shitpost_core::config::ClusterConfig {
            federation_insecure: true,
            ..Default::default()
        };
        ctx.cluster = Some(Cluster::from_directory(cluster, directory));
        ctx.signer = Some(Arc::new(TestSigner::new()));
        ctx
    }

    struct Mock {
        addr: String,
        queries: Arc<Mutex<Vec<String>>>,
        hits: Arc<AtomicUsize>,
    }

    async fn spawn_profile(status: u16, body: Value) -> Mock {
        let hits = Arc::new(AtomicUsize::new(0));
        let queries = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new().route(
            "/_matrix/federation/v1/query/profile",
            get({
                let hits = hits.clone();
                let queries = queries.clone();
                move |request: AxumRequest| {
                    let hits = hits.clone();
                    let queries = queries.clone();
                    let body = body.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        assert!(
                            request.headers().contains_key(http::header::AUTHORIZATION),
                            "signed GET must carry X-Matrix"
                        );
                        queries
                            .lock()
                            .unwrap()
                            .push(request.uri().query().unwrap_or_default().to_owned());
                        if status == 200 {
                            Json(body).into_response()
                        } else {
                            (
                                StatusCode::from_u16(status).unwrap(),
                                Json(json!({"errcode": "M_FORBIDDEN", "error": "no"})),
                            )
                                .into_response()
                        }
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Mock {
            addr: format!("127.0.0.1:{}", addr.port()),
            queries,
            hits,
        }
    }

    #[tokio::test]
    async fn get_user_profile_returns_only_the_set_fields() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;

        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/displayname",
                Some("tok"),
                Some(json!({ "displayname": "Alice" })),
            ),
        )
        .await
        .unwrap();
        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/avatar_url",
                Some("tok"),
                Some(json!({ "avatar_url": "mxc://example.org/abc" })),
            ),
        )
        .await
        .unwrap();
        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/com.example.custom",
                Some("tok"),
                Some(json!({ "com.example.custom": "value" })),
            ),
        )
        .await
        .unwrap();

        let response = get_user_profile(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/profile/@alice:example.org",
                None,
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            json_body(response).await,
            json!({
                "displayname": "Alice",
                "avatar_url": "mxc://example.org/abc",
                "com.example.custom": "value",
            })
        );
    }

    #[tokio::test]
    async fn get_user_profile_is_404_when_nothing_is_set() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;

        let error = get_user_profile(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/profile/@alice:example.org",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
        assert_eq!(error_json(&error)["errcode"], "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn get_user_profile_rejects_a_bad_user_id() {
        let ctx = test_ctx().await;
        let error = get_user_profile(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/profile/%40alice%3A",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(error_json(&error)["errcode"], "M_INVALID_PARAM");
    }

    #[tokio::test]
    async fn get_user_profile_reads_a_remote_profile_over_federation() {
        let mock = spawn_profile(
            200,
            json!({"displayname": "Bob", "avatar_url": "mxc://remote.example/x"}),
        )
        .await;
        let ctx = federation_ctx().await;
        let uri = format!("/_matrix/client/v3/profile/@bob:{}", mock.addr);
        let response = get_user_profile(&ctx, request(http::Method::GET, &uri, None, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            json_body(response).await,
            json!({"displayname": "Bob", "avatar_url": "mxc://remote.example/x"})
        );
        assert_eq!(mock.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn get_user_profile_maps_a_remote_404() {
        let mock = spawn_profile(404, json!({})).await;
        let ctx = federation_ctx().await;
        let uri = format!("/_matrix/client/v3/profile/@bob:{}", mock.addr);
        let error = get_user_profile(&ctx, request(http::Method::GET, &uri, None, None))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
        assert_eq!(error_json(&error)["errcode"], "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn get_user_profile_maps_a_remote_403() {
        let mock = spawn_profile(403, json!({})).await;
        let ctx = federation_ctx().await;
        let uri = format!("/_matrix/client/v3/profile/@bob:{}", mock.addr);
        let error = get_user_profile(&ctx, request(http::Method::GET, &uri, None, None))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        assert_eq!(error_json(&error)["errcode"], "M_FORBIDDEN");
    }

    #[tokio::test]
    async fn get_profile_field_asks_the_remote_for_only_that_field() {
        let mock = spawn_profile(200, json!({"displayname": "Bob"})).await;
        let ctx = federation_ctx().await;
        let uri = format!("/_matrix/client/v3/profile/@bob:{}/displayname", mock.addr);
        let response = get_profile_field(&ctx, request(http::Method::GET, &uri, None, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json_body(response).await, json!({"displayname": "Bob"}));
        let query = &mock.queries.lock().unwrap()[0];
        assert!(query.contains("field=displayname"));
    }

    #[tokio::test]
    async fn get_profile_field_404s_for_an_absent_remote_field() {
        let mock = spawn_profile(200, json!({})).await;
        let ctx = federation_ctx().await;
        let uri = format!("/_matrix/client/v3/profile/@bob:{}/displayname", mock.addr);
        let error = get_profile_field(&ctx, request(http::Method::GET, &uri, None, None))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
        assert_eq!(error_json(&error)["errcode"], "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn get_profile_field_returns_a_remote_custom_key_when_present() {
        let mock = spawn_profile(200, json!({"com.example.custom": "value"})).await;
        let ctx = federation_ctx().await;
        let uri = format!(
            "/_matrix/client/v3/profile/@bob:{}/com.example.custom",
            mock.addr
        );
        let response = get_profile_field(&ctx, request(http::Method::GET, &uri, None, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            json_body(response).await,
            json!({"com.example.custom": "value"})
        );
        let query = &mock.queries.lock().unwrap()[0];
        // The field name is percent-encoded on the wire (dots too).
        assert!(query.contains("field=com%2Eexample%2Ecustom"), "{query}");
    }

    #[tokio::test]
    async fn get_profile_field_404s_for_an_absent_remote_custom_key() {
        let mock = spawn_profile(200, json!({})).await;
        let ctx = federation_ctx().await;
        let uri = format!(
            "/_matrix/client/v3/profile/@bob:{}/com.example.custom",
            mock.addr
        );
        let error = get_profile_field(&ctx, request(http::Method::GET, &uri, None, None))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
        assert_eq!(error_json(&error)["errcode"], "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn get_profile_field_404s_for_an_absent_local_custom_key() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;
        let error = get_profile_field(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/profile/@alice:example.org/com.example.custom",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
        assert_eq!(error_json(&error)["errcode"], "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn get_profile_field_404s_for_an_unset_static_field() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;

        for field in ["displayname", "avatar_url"] {
            let error = get_profile_field(
                &ctx,
                request(
                    http::Method::GET,
                    &format!("/_matrix/client/v3/profile/@alice:example.org/{field}"),
                    None,
                    None,
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
            assert_eq!(error_json(&error)["errcode"], "M_NOT_FOUND");
        }
    }

    #[tokio::test]
    async fn get_profile_field_returns_the_value_and_404s_when_absent() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;
        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/com.example.custom",
                Some("tok"),
                Some(json!({ "com.example.custom": "test" })),
            ),
        )
        .await
        .unwrap();

        let response = get_profile_field(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/profile/@alice:example.org/com.example.custom",
                None,
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(
            json_body(response).await,
            json!({ "com.example.custom": "test" })
        );

        let error = get_profile_field(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/profile/@alice:example.org/never.set",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
        assert_eq!(error_json(&error)["errcode"], "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn get_profile_field_validates_the_field_name() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;

        let error = get_profile_field(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/profile/@alice:example.org/[com.example.custom]",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(error_json(&error)["errcode"], "M_INVALID_PARAM");

        let long = "c".repeat(500);
        let error = get_profile_field(
            &ctx,
            request(
                http::Method::GET,
                &format!("/_matrix/client/v3/profile/@alice:example.org/{long}"),
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        let body = error_json(&error);
        assert_eq!(body["errcode"], "M_KEY_TOO_LARGE");
    }

    #[tokio::test]
    async fn set_profile_field_round_trips_and_deletes() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;
        let uri = "/_matrix/client/v3/profile/@alice:example.org/com.example.custom";

        let response = set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                uri,
                Some("tok"),
                Some(json!({ "com.example.custom": "test" })),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json_body(response).await, json!({}));

        let response = get_profile_field(&ctx, request(http::Method::GET, uri, None, None))
            .await
            .unwrap();
        assert_eq!(
            json_body(response).await,
            json!({ "com.example.custom": "test" })
        );

        let response = set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                uri,
                Some("tok"),
                Some(json!({ "com.example.custom": "new_Value" })),
            ),
        )
        .await
        .unwrap();
        assert_eq!(json_body(response).await, json!({}));
        let response = get_profile_field(&ctx, request(http::Method::GET, uri, None, None))
            .await
            .unwrap();
        assert_eq!(
            json_body(response).await,
            json!({ "com.example.custom": "new_Value" })
        );

        let response =
            delete_profile_field(&ctx, request(http::Method::DELETE, uri, Some("tok"), None))
                .await
                .unwrap();
        assert_eq!(json_body(response).await, json!({}));
        let error = get_profile_field(&ctx, request(http::Method::GET, uri, None, None))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn set_profile_field_trims_and_clears_the_static_fields() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;

        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/displayname",
                Some("tok"),
                Some(json!({ "displayname": "  test  " })),
            ),
        )
        .await
        .unwrap();
        let response = get_profile_field(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/profile/@alice:example.org/displayname",
                None,
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(json_body(response).await, json!({ "displayname": "test" }));

        // `""` clears; a whitespace-only value does not (Synapse strips but
        // only an originally empty request maps to NULL).
        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/displayname",
                Some("tok"),
                Some(json!({ "displayname": "" })),
            ),
        )
        .await
        .unwrap();
        let error = get_profile_field(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/profile/@alice:example.org/displayname",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn set_avatar_url_rejects_non_mxc_values() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;
        let uri = "/_matrix/client/v3/profile/@alice:example.org/avatar_url";

        for bad in [
            "https://example.org/a.png",
            "mxc://",
            "mxc://example.org",
            "mxc:///id",
        ] {
            let error = set_profile_field(
                &ctx,
                request(
                    http::Method::PUT,
                    uri,
                    Some("tok"),
                    Some(json!({ "avatar_url": bad })),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(error_json(&error)["errcode"], "M_INVALID_PARAM");
        }

        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                uri,
                Some("tok"),
                Some(json!({ "avatar_url": "mxc://example.org/abc" })),
            ),
        )
        .await
        .unwrap();
        let profile = accounts::get_profileinfo(&ctx.database, "@alice:example.org")
            .await
            .unwrap();
        assert_eq!(profile.avatar_url.as_deref(), Some("mxc://example.org/abc"));

        // Empty still clears.
        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                uri,
                Some("tok"),
                Some(json!({ "avatar_url": "" })),
            ),
        )
        .await
        .unwrap();
        let profile = accounts::get_profileinfo(&ctx.database, "@alice:example.org")
            .await
            .unwrap();
        assert!(profile.avatar_url.is_none());
    }

    #[tokio::test]
    async fn set_profile_field_rejects_json_null() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;
        for field in ["displayname", "avatar_url", "com.example.custom"] {
            let uri = format!("/_matrix/client/v3/profile/@alice:example.org/{field}");
            let error = set_profile_field(
                &ctx,
                request(
                    http::Method::PUT,
                    &uri,
                    Some("tok"),
                    Some(json!({ field: null })),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST, "{field}");
            assert_eq!(error_json(&error)["errcode"], "M_INVALID_PARAM");
        }
    }

    #[tokio::test]
    async fn set_m_tz_validates_the_iana_database() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;
        let uri = "/_matrix/client/v3/profile/@alice:example.org/m.tz";

        for bad in ["Mars/Olympus", "Europe/Paris/", "/UTC", "Europe/../../etc"] {
            let error = set_profile_field(
                &ctx,
                request(
                    http::Method::PUT,
                    uri,
                    Some("tok"),
                    Some(json!({ "m.tz": bad })),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST, "{bad}");
        }

        let error = set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                uri,
                Some("tok"),
                Some(json!({ "m.tz": 42 })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);

        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                uri,
                Some("tok"),
                Some(json!({ "m.tz": "Europe/Paris" })),
            ),
        )
        .await
        .unwrap();
        assert_eq!(
            accounts::get_profile_field(&ctx.database, "@alice:example.org", "m.tz")
                .await
                .unwrap(),
            Some(json!("Europe/Paris"))
        );
    }

    #[tokio::test]
    async fn profile_reads_require_a_token_when_configured() {
        let mut ctx = test_ctx().await;
        ctx.config.require_auth_for_profile_requests = true;
        user_with_token(&ctx, "@alice:example.org", "tok").await;
        accounts::set_profile_displayname(&ctx.database, "@alice:example.org", Some("Alice"))
            .await
            .unwrap();
        let uri = "/_matrix/client/v3/profile/@alice:example.org";

        let error = get_user_profile(&ctx, request(http::Method::GET, uri, None, None))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        assert_eq!(error_json(&error)["errcode"], "M_MISSING_TOKEN");

        let error = get_profile_field(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/profile/@alice:example.org/displayname",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);

        // With a token the same reads succeed.
        get_user_profile(&ctx, request(http::Method::GET, uri, Some("tok"), None))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn profile_reads_can_be_limited_to_shared_rooms() {
        let mut ctx = test_ctx().await;
        ctx.config.limit_profile_requests_to_users_who_share_rooms = true;
        user_with_token(&ctx, "@alice:example.org", "alice-tok").await;
        user_with_token(&ctx, "@bob:example.org", "bob-tok").await;
        accounts::set_profile_displayname(&ctx.database, "@alice:example.org", Some("Alice"))
            .await
            .unwrap();
        accounts::set_profile_displayname(&ctx.database, "@bob:example.org", Some("Bob"))
            .await
            .unwrap();
        let uri = "/_matrix/client/v3/profile/@bob:example.org";

        let error = get_user_profile(
            &ctx,
            request(http::Method::GET, uri, Some("alice-tok"), None),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);

        // Own profile is always readable.
        get_user_profile(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/profile/@alice:example.org",
                Some("alice-tok"),
                None,
            ),
        )
        .await
        .unwrap();

        // One joined room in common is enough.
        ctx.database
            .execute_unprepared(
                "INSERT INTO local_current_membership \
                 (room_id, user_id, event_id, membership) VALUES \
                 ('!r:example.org', '@alice:example.org', '$a', 'join'), \
                 ('!r:example.org', '@bob:example.org', '$b', 'join')",
            )
            .await
            .unwrap();
        let response = get_user_profile(
            &ctx,
            request(http::Method::GET, uri, Some("alice-tok"), None),
        )
        .await
        .unwrap();
        assert_eq!(json_body(response).await, json!({"displayname": "Bob"}));
    }

    #[tokio::test]
    async fn set_profile_field_requires_a_token() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;
        let uri = "/_matrix/client/v3/profile/@alice:example.org/com.example.custom";

        let error = set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                uri,
                None,
                Some(json!({ "com.example.custom": "x" })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        assert_eq!(error_json(&error)["errcode"], "M_MISSING_TOKEN");

        let error = set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                uri,
                Some("wrong-token"),
                Some(json!({ "com.example.custom": "x" })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        assert_eq!(error_json(&error)["errcode"], "M_UNKNOWN_TOKEN");
    }

    #[tokio::test]
    async fn set_profile_field_rejects_another_users_profile() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "alice-tok").await;
        user_with_token(&ctx, "@bob:example.org", "bob-tok").await;

        // The static setters refuse with 400 M_FORBIDDEN; the custom PUT with
        // 403 M_FORBIDDEN. Both are Synapse's shapes.
        let error = set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@bob:example.org/displayname",
                Some("alice-tok"),
                Some(json!({ "displayname": "test" })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(error_json(&error)["errcode"], "M_FORBIDDEN");

        let error = set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@bob:example.org/com.example.custom",
                Some("alice-tok"),
                Some(json!({ "com.example.custom": "test" })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        assert_eq!(error_json(&error)["errcode"], "M_FORBIDDEN");

        // A server admin may edit anyone.
        accounts::set_server_admin(&ctx.database, "@alice:example.org", true)
            .await
            .unwrap();
        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@bob:example.org/displayname",
                Some("alice-tok"),
                Some(json!({ "displayname": "test" })),
            ),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn set_profile_field_requires_exactly_the_matching_body_key() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;

        for body in [
            json!({ "diff_key": "test" }),
            json!({}),
            json!({ "com.example.custom": "test", "extra": "x" }),
        ] {
            let error = set_profile_field(
                &ctx,
                request(
                    http::Method::PUT,
                    "/_matrix/client/v3/profile/@alice:example.org/com.example.custom",
                    Some("tok"),
                    Some(body),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
            assert_eq!(error_json(&error)["errcode"], "M_BAD_JSON");
        }

        let error = set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/displayname",
                Some("tok"),
                Some(json!({ "displayname": 123 })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(error_json(&error)["errcode"], "M_INVALID_PARAM");
    }

    #[tokio::test]
    async fn suspended_users_cannot_write_their_profile() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;
        accounts::set_user_suspended_status(&ctx.database, "@alice:example.org", true)
            .await
            .unwrap();

        let error = set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/displayname",
                Some("tok"),
                Some(json!({ "displayname": "test" })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        assert_eq!(error_json(&error)["errcode"], "M_USER_SUSPENDED");
    }

    #[tokio::test]
    async fn static_profile_setters_follow_their_switches() {
        let mut ctx = test_ctx().await;
        ctx.config.registration.enable_set_displayname = false;
        ctx.config.registration.enable_set_avatar_url = false;
        user_with_token(&ctx, "@alice:example.org", "tok").await;

        let error = set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/displayname",
                Some("tok"),
                Some(json!({ "displayname": "test" })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(
            error_json(&error)["error"],
            "Changing display names is disabled"
        );

        let error = set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/avatar_url",
                Some("tok"),
                Some(json!({ "avatar_url": "mxc://example.org/a" })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(
            error_json(&error)["error"],
            "Changing avatar URLs is disabled"
        );

        // Custom keys are not covered by the switches.
        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/com.example.custom",
                Some("tok"),
                Some(json!({ "com.example.custom": "v" })),
            ),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn guests_may_only_set_displayname() {
        let ctx = test_ctx().await;
        accounts::register_user(
            &ctx.database,
            "@guest:example.org",
            None,
            true,
            true,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        auth::add_access_token_to_user(
            &ctx.database,
            "@guest:example.org",
            "guest-tok",
            Some("DEV"),
            None,
            None,
            None,
        )
        .await
        .unwrap();

        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@guest:example.org/displayname",
                Some("guest-tok"),
                Some(json!({ "displayname": "Guest" })),
            ),
        )
        .await
        .unwrap();

        for field in ["avatar_url", "com.example.custom"] {
            let error = set_profile_field(
                &ctx,
                request(
                    http::Method::PUT,
                    &format!("/_matrix/client/v3/profile/@guest:example.org/{field}"),
                    Some("guest-tok"),
                    Some(json!({ field: "x" })),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
            assert_eq!(error_json(&error)["errcode"], "M_GUEST_ACCESS_FORBIDDEN");
        }
    }

    #[tokio::test]
    async fn delete_profile_field_matches_synapses_authorisation_shapes() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "alice-tok").await;
        user_with_token(&ctx, "@bob:example.org", "bob-tok").await;

        // The static fields go through their setters and refuse with 400
        // M_FORBIDDEN ("Cannot set another user's displayname").
        let error = delete_profile_field(
            &ctx,
            request(
                http::Method::DELETE,
                "/_matrix/client/v3/profile/@bob:example.org/displayname",
                Some("alice-tok"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(error_json(&error)["errcode"], "M_FORBIDDEN");

        // The custom-key DELETE arm is Synapse `delete_profile_field`'s
        // `AuthError(400, "Cannot set another user's profile")` — 400, not
        // the 403 its PUT sibling answers with (handlers/profile.py:595 vs
        // :560).
        let error = delete_profile_field(
            &ctx,
            request(
                http::Method::DELETE,
                "/_matrix/client/v3/profile/@bob:example.org/com.example.custom",
                Some("alice-tok"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(error_json(&error)["errcode"], "M_FORBIDDEN");
        assert_eq!(
            error_json(&error)["error"],
            "Cannot set another user's profile"
        );

        // Deleting one's own displayname clears it.
        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/displayname",
                Some("alice-tok"),
                Some(json!({ "displayname": "Alice" })),
            ),
        )
        .await
        .unwrap();
        let response = delete_profile_field(
            &ctx,
            request(
                http::Method::DELETE,
                "/_matrix/client/v3/profile/@alice:example.org/displayname",
                Some("alice-tok"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(json_body(response).await, json!({}));
        let error = get_profile_field(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/profile/@alice:example.org/displayname",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn writes_reach_the_user_directory_and_bump_the_profile_stream() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;

        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/displayname",
                Some("tok"),
                Some(json!({ "displayname": "Alice" })),
            ),
        )
        .await
        .unwrap();

        let row = shitpost_data::repo::directory::get_user_in_directory(
            &ctx.database,
            "@alice:example.org",
        )
        .await
        .unwrap();
        assert_eq!(row, Some((Some("Alice".to_owned()), None)));

        assert_eq!(
            streams::stream_positions::get_current_token(&ctx.database, PROFILE_UPDATES_STREAM)
                .await
                .unwrap(),
            1
        );

        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/avatar_url",
                Some("tok"),
                Some(json!({ "avatar_url": "mxc://example.org/abc" })),
            ),
        )
        .await
        .unwrap();
        assert_eq!(
            streams::stream_positions::get_current_token(&ctx.database, PROFILE_UPDATES_STREAM)
                .await
                .unwrap(),
            2
        );
    }

    #[tokio::test]
    async fn an_over_large_profile_is_refused() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;

        let error = set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/big.field",
                Some("tok"),
                Some(json!({ "big.field": "a".repeat(MAX_PROFILE_SIZE) })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(error_json(&error)["errcode"], "M_PROFILE_TOO_LARGE");
    }

    /// Synapse `tests/rest/client/test_profile.py::test_non_string`: custom
    /// field values keep their JSON type across PUT / GET — including JSON
    /// null, which is present-with-null rather than absent.
    #[tokio::test]
    async fn custom_fields_round_trip_their_json_type() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;

        let cases = [
            ("test.bool_field", json!(true)),
            ("test.array_field", json!(["test"])),
            ("test.object_field", json!({"test": "test"})),
            ("test.numeric_field", json!(1)),
        ];
        for (key, value) in cases {
            let response = set_profile_field(
                &ctx,
                request(
                    http::Method::PUT,
                    &format!("/_matrix/client/v3/profile/@alice:example.org/{key}"),
                    Some("tok"),
                    Some(json!({ key: value.clone() })),
                ),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::OK);

            let response = get_profile_field(
                &ctx,
                request(
                    http::Method::GET,
                    &format!("/_matrix/client/v3/profile/@alice:example.org/{key}"),
                    None,
                    None,
                ),
            )
            .await
            .unwrap();
            assert_eq!(
                json_body(response).await,
                json!({ key: value.clone() }),
                "field {key} must round-trip its JSON type"
            );
        }

        let response = get_user_profile(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/profile/@alice:example.org",
                None,
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(
            json_body(response).await,
            json!({
                "test.bool_field": true,
                "test.array_field": ["test"],
                "test.object_field": {"test": "test"},
                "test.numeric_field": 1,
            })
        );
    }

    /// Fixture: a room in which `user_id` is joined with `display_name`,
    /// written straight through `repo::persist::persist_events_txn` (fixture
    /// data — the auth rules are not the thing under test). The rewrite under
    /// test then goes through the full `message` pipeline.
    async fn joined_room(ctx: &Ctx, user_id: &str, display_name: &str) -> String {
        use shitpost_core::types::{EventBase, UnpersistedEventContext};
        use shitpost_data::repo::persist::EventToPersist;

        let room_id = "!room:example.org".to_owned();
        rooms::store_room(&ctx.database, &room_id, user_id, true, "10")
            .await
            .unwrap();
        let create_id = "$create".to_owned();
        let pl_id = "$powerlevels".to_owned();
        let jr_id = "$joinrules".to_owned();
        let join_id = "$join".to_owned();
        let create_pdu = json!({
            "type": "m.room.create", "room_id": room_id, "sender": user_id,
            "origin_server_ts": 1, "depth": 1,
            "prev_events": [], "auth_events": [],
            "state_key": "",
            "content": { "creator": user_id, "room_version": "10" },
        });
        let pl_pdu = json!({
            "type": "m.room.power_levels", "room_id": room_id, "sender": user_id,
            "origin_server_ts": 2, "depth": 2,
            "prev_events": [create_id], "auth_events": [create_id],
            "state_key": "",
            "content": {
                "users": { user_id: 100 }, "users_default": 0,
                "state_default": 50, "events_default": 0,
            },
        });
        let jr_pdu = json!({
            "type": "m.room.join_rules", "room_id": room_id, "sender": user_id,
            "origin_server_ts": 3, "depth": 3,
            "prev_events": [pl_id], "auth_events": [create_id, pl_id],
            "state_key": "",
            "content": { "join_rule": "public" },
        });
        let join_pdu = json!({
            "type": "m.room.member", "room_id": room_id, "sender": user_id,
            "origin_server_ts": 4, "depth": 4,
            "prev_events": [jr_id], "auth_events": [create_id, pl_id, jr_id],
            "state_key": user_id,
            "content": { "membership": "join", "displayname": display_name },
        });
        let mut state_after_create = std::collections::BTreeMap::new();
        state_after_create.insert(
            ("m.room.create".to_owned(), String::new()),
            create_id.clone(),
        );
        let mut state_after_pl = state_after_create.clone();
        state_after_pl.insert(
            ("m.room.power_levels".to_owned(), String::new()),
            pl_id.clone(),
        );
        let mut state_after_jr = state_after_pl.clone();
        state_after_jr.insert(
            ("m.room.join_rules".to_owned(), String::new()),
            jr_id.clone(),
        );
        let txn = ctx.database.begin().await.unwrap();
        shitpost_data::repo::persist::persist_events_txn(
            &txn,
            &[
                EventToPersist {
                    event: EventBase {
                        event_id: create_id.clone(),
                        room_id: room_id.clone(),
                        sender: user_id.to_owned(),
                        event_type: "m.room.create".to_owned(),
                        state_key: Some(String::new()),
                        content: create_pdu["content"].clone(),
                        origin_server_ts: 1,
                    },
                    context: UnpersistedEventContext {
                        state_group: None,
                        state_before: Default::default(),
                        app_service_requests: Vec::new(),
                    },
                    prev_events: Vec::new(),
                    prev_state_events: None,
                    auth_events: Vec::new(),
                    depth: 1,
                    redacts: None,
                    sticky_duration_ms: None,
                    pdu_json: create_pdu,
                    soft_failed: false,
                },
                EventToPersist {
                    event: EventBase {
                        event_id: pl_id.clone(),
                        room_id: room_id.clone(),
                        sender: user_id.to_owned(),
                        event_type: "m.room.power_levels".to_owned(),
                        state_key: Some(String::new()),
                        content: pl_pdu["content"].clone(),
                        origin_server_ts: 2,
                    },
                    context: UnpersistedEventContext {
                        state_group: None,
                        state_before: state_after_create,
                        app_service_requests: Vec::new(),
                    },
                    prev_events: vec![create_id.clone()],
                    prev_state_events: None,
                    auth_events: vec![create_id.clone()],
                    depth: 2,
                    redacts: None,
                    sticky_duration_ms: None,
                    pdu_json: pl_pdu,
                    soft_failed: false,
                },
                EventToPersist {
                    event: EventBase {
                        event_id: jr_id.clone(),
                        room_id: room_id.clone(),
                        sender: user_id.to_owned(),
                        event_type: "m.room.join_rules".to_owned(),
                        state_key: Some(String::new()),
                        content: jr_pdu["content"].clone(),
                        origin_server_ts: 3,
                    },
                    context: UnpersistedEventContext {
                        state_group: None,
                        state_before: state_after_pl,
                        app_service_requests: Vec::new(),
                    },
                    prev_events: vec![pl_id.clone()],
                    prev_state_events: None,
                    auth_events: vec![create_id.clone(), pl_id.clone()],
                    depth: 3,
                    redacts: None,
                    sticky_duration_ms: None,
                    pdu_json: jr_pdu,
                    soft_failed: false,
                },
                EventToPersist {
                    event: EventBase {
                        event_id: join_id.clone(),
                        room_id: room_id.clone(),
                        sender: user_id.to_owned(),
                        event_type: "m.room.member".to_owned(),
                        state_key: Some(user_id.to_owned()),
                        content: join_pdu["content"].clone(),
                        origin_server_ts: 4,
                    },
                    context: UnpersistedEventContext {
                        state_group: None,
                        state_before: state_after_jr,
                        app_service_requests: Vec::new(),
                    },
                    prev_events: vec![jr_id.clone()],
                    prev_state_events: None,
                    auth_events: vec![create_id, pl_id, jr_id],
                    depth: 4,
                    redacts: None,
                    sticky_duration_ms: None,
                    pdu_json: join_pdu,
                    soft_failed: false,
                },
            ],
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
        // The fixture is only useful if the state landed: the rewrite's auth
        // check reads these out of current state.
        for (event_type, state_key) in [
            ("m.room.create", ""),
            ("m.room.power_levels", ""),
            ("m.room.join_rules", ""),
            ("m.room.member", user_id),
        ] {
            let found = shitpost_data::repo::state::get_current_state_event_id(
                &ctx.database,
                &room_id,
                event_type,
                state_key,
            )
            .await
            .unwrap();
            assert!(
                found.is_some(),
                "fixture state {event_type}/{state_key} missing from current state"
            );
        }
        room_id
    }

    /// Synapse `handlers/profile.py:_update_join_states` — the member events
    /// of every room the target is joined to carry the new profile
    /// (`tests/rest/client/test_profile.py::test_msc4069_inhibit_propagation_default`).
    #[tokio::test]
    async fn profile_writes_rewrite_the_joined_member_events() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "tok").await;
        let room_id = joined_room(&ctx, "@alice:example.org", "Alice").await;

        // The fixture member event carries the old profile.
        let profile =
            rooms::get_user_in_room_with_profile(&ctx.database, &room_id, "@alice:example.org")
                .await
                .unwrap()
                .unwrap();
        assert_eq!(profile.display_name.as_deref(), Some("Alice"));

        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/displayname",
                Some("tok"),
                Some(json!({ "displayname": "Alicia" })),
            ),
        )
        .await
        .unwrap();

        // The join event was rewritten (join->join) to carry "Alicia".
        let profile =
            rooms::get_user_in_room_with_profile(&ctx.database, &room_id, "@alice:example.org")
                .await
                .unwrap()
                .unwrap();
        assert_eq!(profile.display_name.as_deref(), Some("Alicia"));

        // Same for avatar_url: the rewrite rebuilds the whole content from
        // the current profile.
        set_profile_field(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/profile/@alice:example.org/avatar_url",
                Some("tok"),
                Some(json!({ "avatar_url": "mxc://example.org/abc" })),
            ),
        )
        .await
        .unwrap();
        let profile =
            rooms::get_user_in_room_with_profile(&ctx.database, &room_id, "@alice:example.org")
                .await
                .unwrap()
                .unwrap();
        assert_eq!(profile.display_name.as_deref(), Some("Alicia"));
        assert_eq!(profile.avatar_url.as_deref(), Some("mxc://example.org/abc"));

        // And the current member event itself carries the new content.
        let event_id = shitpost_data::repo::state::get_current_state_event_id(
            &ctx.database,
            &room_id,
            "m.room.member",
            "@alice:example.org",
        )
        .await
        .unwrap()
        .unwrap();
        assert_ne!(
            event_id.as_str(),
            "$join",
            "a fresh join event must be persisted"
        );
        let stored = shitpost_data::repo::events::get_event(&ctx.database, event_id.as_str())
            .await
            .unwrap()
            .unwrap();
        let content = match &*stored.event {
            ruma::events::AnyTimelineEvent::State(inner) => {
                serde_json::to_value(inner.content()).unwrap()
            }
            other => panic!("member event must deserialize as a state event: {other:?}"),
        };
        assert_eq!(content["displayname"], "Alicia");
        assert_eq!(content["avatar_url"], "mxc://example.org/abc");
        assert_eq!(content["membership"], "join");
    }

    /// Synapse `should_include_local_user_in_dir`
    /// (`storage/databases/main/user_directory.py:446`): support users,
    /// deactivated users, and user ids with no `users` row never reach
    /// `user_directory` — a profile write must not re-add them.
    #[tokio::test]
    async fn deactivated_and_support_users_stay_out_of_the_user_directory() {
        let ctx = test_ctx().await;
        user_with_token(&ctx, "@alice:example.org", "alice-tok").await;
        user_with_token(&ctx, "@bob:example.org", "bob-tok").await;
        user_with_token(&ctx, "@carol:example.org", "carol-tok").await;
        accounts::set_user_type(&ctx.database, "@bob:example.org", Some(USER_TYPE_SUPPORT))
            .await
            .unwrap();
        accounts::set_user_deactivated_status(&ctx.database, "@carol:example.org", true)
            .await
            .unwrap();

        for (user, token) in [
            ("@alice:example.org", "alice-tok"),
            ("@bob:example.org", "bob-tok"),
            ("@carol:example.org", "carol-tok"),
        ] {
            set_profile_field(
                &ctx,
                request(
                    http::Method::PUT,
                    &format!("/_matrix/client/v3/profile/{user}/displayname"),
                    Some(token),
                    Some(json!({ "displayname": "Name" })),
                ),
            )
            .await
            .unwrap();
        }

        // A real, active user is in the directory…
        assert_eq!(
            shitpost_data::repo::directory::get_user_in_directory(
                &ctx.database,
                "@alice:example.org"
            )
            .await
            .unwrap(),
            Some((Some("Name".to_owned()), None))
        );
        // …the support user and the deactivated user are not.
        assert_eq!(
            shitpost_data::repo::directory::get_user_in_directory(
                &ctx.database,
                "@bob:example.org"
            )
            .await
            .unwrap(),
            None
        );
        assert_eq!(
            shitpost_data::repo::directory::get_user_in_directory(
                &ctx.database,
                "@carol:example.org"
            )
            .await
            .unwrap(),
            None
        );
    }
}
