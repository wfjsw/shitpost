//! `push` service group. One function per operationId.
//!
//! Synapse's cut: `rest/client/push_rule.py` (`PushRuleRestServlet`) with
//! `handlers/push_rules.py` (`PushRulesHandler`), and `rest/client/pusher.py`
//! with `push/pusherpool.py` (`add_or_update_pusher` / `remove_pusher`).
//!
//! The Linearizer around PUT/DELETE push rules is gone: `repo::push` writes
//! take a transaction and the `push_rules` / `pushers` unique constraints are
//! the serialisation point. `notify_user` has no process-local notifier to
//! poke: the `push_rules_stream` row the repo writes *is* the notification,
//! read back through `have_push_rules_changed_for_user`.
//!
//! Everything here is a pure function of (`Ctx`, request): the caller is
//! re-resolved from the access token on every request (see
//! [`authenticate`]), and every rule/pusher byte lives in SQL. Guests are
//! rejected — every pushrules/pushers servlet uses
//! `get_user_by_req(allow_guest=False)`.
//!
//! The push *pipeline* the CS surface feeds lives here too:
//!
//! * [`evaluator`] — the port of Synapse `rust/src/push/evaluator.rs`
//!   (condition matching, glob/flatten, first-match-wins);
//! * [`bulk`] — `push/bulk_push_rule_evaluator.py`, run from the persist
//!   path (`message::persist_client_event`) so `event_push_actions` rows are
//!   staged and flushed in the persist transaction;
//! * [`delivery`] / [`rotate`] — the two background loops RESOLVED.md places
//!   in this binary (pusher delivery and `event_push_summary` rotation),
//!   started from `operations/client-server/push`'s `main()`.

pub mod base_rules;
pub mod bulk;
pub mod clientformat;
pub mod delivery;
pub mod evaluator;
pub mod fanin;
pub mod rotate;

use axum::response::Response;
use bytes::Bytes;
use http::{HeaderMap, Request as HttpRequest, StatusCode};
// The CS endpoint modules wrap their types in `v3`; alias each to its
// operation name so the handlers read like the route table.
use ruma::OwnedDeviceId;
use ruma::api::client::push::{
    delete_pushrule::v3 as delete_pushrule, get_pushers::v3 as get_pushers,
    get_pushrule::v3 as get_pushrule, get_pushrule_actions::v3 as get_pushrule_actions,
    get_pushrule_enabled::v3 as get_pushrule_enabled, get_pushrules_all::v3 as get_pushrules_all,
    get_pushrules_global_scope::v3 as get_pushrules_global_scope, set_pusher::v3 as set_pusher,
    set_pushrule::v3 as set_pushrule, set_pushrule_actions::v3 as set_pushrule_actions,
    set_pushrule_enabled::v3 as set_pushrule_enabled,
};
use std::time::Duration;

use ruma::api::{IncomingRequestExt, OutgoingResponseExt};
use ruma::push::{Action, NewPushRule};
use serde_json::{Map, Value, json};
use shitpost_core::{ApiError, Result, Session};
use shitpost_data::repo;
use shitpost_data::sea_orm::{self, TransactionTrait};
use shitpost_ephemeral::RateLimit;

use crate::Ctx;

/// Synapse `config/push_rules.py` defaults. Out-of-spec limits enforced at the
/// handler edge (the repo layer's `add_push_rule` says so explicitly).
const RULE_ID_LENGTH_LIMIT: usize = 300;
const RULE_SIZE_LIMIT: usize = 1024;
const RULE_COUNT_LIMIT: u64 = 10_000;

/// Spec bounds on the two pusher identifiers (`PusherIds`).
const APP_ID_LENGTH_LIMIT: usize = 64;
const PUSHKEY_LENGTH_LIMIT: usize = 512;

/// MSC3881 per-user feature: `enabled` / `device_id` on pushers, under the
/// unstable `org.matrix.msc3881.` prefix.
const MSC3881: &str = "org.matrix.msc3881";

/// Per-user `POST /pushers/set` registration bucket: five registrations, then
/// one per second. The bucket is the Redis leaky bucket
/// (`Temp::rate_limit`), shared across the deployment.
const RC_PUSHER: RateLimit = RateLimit {
    burst_count: 5,
    rate_hz: 1.0,
};

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

/// Resolve the request's access token to a [`Session`].
///
/// Synapse `get_user_by_req` / `get_access_token_from_request`
/// (`api/auth/base.py`): `Authorization: Bearer` wins over the legacy
/// `access_token` query parameter, mixing the two is an error, and a token is
/// only as good as its `access_tokens` row (plus the `users` row the lookup
/// joins — a token whose user was deleted is invisible). There is no
/// process-local session cache: every request is one SQL lookup.
///
/// Every pushrules/pushers servlet uses `get_user_by_req` with the default
/// `allow_guest=False`, so a guest token is `403 M_GUEST_ACCESS_FORBIDDEN`
/// ("Guest access not allowed", `api/auth/internal.py`) — not a 200.
async fn authenticate(ctx: &Ctx, headers: &HeaderMap, query: Option<&str>) -> Result<Session> {
    let token = access_token_from_request(headers, query)?;
    let lookup = repo::auth::get_user_by_access_token(&ctx.database, &token)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::unknown_token(false))?;
    if let Some(valid_until_ms) = lookup.valid_until_ms
        && repo::auth::now_ms() > valid_until_ms
    {
        return Err(ApiError::unknown_token(false));
    }
    if lookup.is_guest {
        return Err(guest_access_forbidden());
    }
    let user_id = lookup
        .user_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("access_tokens.user_id: {error}")))?;
    // `DeviceId` is opaque: any string is a valid one, so the conversion
    // cannot fail (unlike `user_id`).
    let device_id = lookup.device_id.map(OwnedDeviceId::from);
    Ok(Session {
        user_id,
        device_id,
        appservice_id: lookup.appservice_id,
        is_guest: lookup.is_guest,
    })
}

/// Synapse `AuthError(403, "Guest access not allowed",
/// errcode=Codes.GUEST_ACCESS_FORBIDDEN)` (`api/auth/internal.py`).
fn guest_access_forbidden() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        ruma::api::error::ErrorKind::GuestAccessForbidden,
        "Guest access not allowed",
    )
}

/// Synapse `UnrecognizedRequestError()` — the servlet-level "we don't
/// understand this request shape" error, whose default is **400**
/// (`api/errors.py`, `code: int = 400`), unlike the routing layer which
/// passes `code=404` explicitly. Every push-rule path-shape error is this
/// form.
fn unrecognized_request(message: impl Into<String>) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        ruma::api::error::ErrorKind::Unrecognized,
        message,
    )
}

/// Synapse `UnrecognizedRequestError`'s default message.
const UNRECOGNIZED: &str = "Unrecognized request";

/// Synapse `PushRuleRestServlet.SLIGHTLY_PEDANTIC_TRAILING_SLASH_ERROR` —
/// raised (400) when a GET path is a known prefix with nothing after it.
const PEDANTIC_TRAILING_SLASH: &str = "Unrecognised request: You probably wanted a trailing slash";

/// Synapse `get_access_token_from_request`: header and query parameter are
/// mutually exclusive, the header must be exactly `Bearer <token>`, and a
/// request with no token at all is `M_MISSING_TOKEN`.
fn access_token_from_request(headers: &HeaderMap, query: Option<&str>) -> Result<String> {
    let auth_headers: Vec<_> = headers
        .get_all(http::header::AUTHORIZATION)
        .into_iter()
        .collect();
    let query_token = query.and_then(|q| query_param(q, "access_token"));
    if !auth_headers.is_empty() {
        if query_token.is_some() {
            return Err(ApiError::missing_token());
        }
        if auth_headers.len() > 1 {
            return Err(ApiError::missing_token());
        }
        let value = auth_headers[0]
            .to_str()
            .map_err(|_| ApiError::missing_token())?;
        let mut parts = value.split(' ');
        let (scheme, token) = (parts.next(), parts.next());
        if scheme != Some("Bearer") || token.is_none() || parts.next().is_some() {
            return Err(ApiError::missing_token());
        }
        return Ok(token.expect("checked above").to_owned());
    }
    query_token.ok_or_else(ApiError::missing_token)
}

/// First value of a `application/x-www-form-urlencoded` query parameter,
/// percent-decoded — the legacy `access_token=...` form.
fn query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let mut parts = pair.splitn(2, '=');
        let key = parts.next()?;
        let value = parts.next().unwrap_or("");
        (percent_decode(key) == name).then(|| percent_decode(value))
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(byte) = u8::from_str_radix(&input[i + 1..i + 3], 16)
        {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// Path arguments
// ---------------------------------------------------------------------------

/// The `{kind}` / `{ruleId}` pair of a `/pushrules/global/...` route.
///
/// The generated route table logs and drops axum's `Path` bag (a handler
/// recovers path parameters from ruma's request types), so the values come
/// from the request URI — percent-decoded, because that is what ruma's
/// `IncomingRequest` expects in `path_args`.
///
/// Shape errors are Synapse's `_rule_spec_from_path` errors:
/// `UnrecognizedRequestError()` — 400 `M_UNRECOGNIZED` "Unrecognized request"
/// (`api/errors.py`, the 400 default), never the routing-layer 404.
fn rule_path_args(path: &str) -> Result<(String, String)> {
    let Some(rest) = path_after_pushrules(path) else {
        return Err(unrecognized_request(UNRECOGNIZED));
    };
    // Synapse `_rule_spec_from_path`: [scope, template, rule_id, attr?]; an
    // empty segment anywhere before `rule_id` is an unrecognized request.
    if rest.len() < 3 || rest[0] != "global" {
        return Err(unrecognized_request(UNRECOGNIZED));
    }
    let kind = percent_decode(&rest[1]);
    let rule_id = percent_decode(&rest[2]);
    if kind.is_empty() || rule_id.is_empty() {
        return Err(unrecognized_request(UNRECOGNIZED));
    }
    Ok((kind, rule_id))
}

/// The raw path segments after `pushrules`, empties preserved — Synapse's
/// `path.split("/")[1:]` (`_rule_spec_from_path` / `_filter_ruleset_with_path`
/// both distinguish `global` from `global/`).
fn path_after_pushrules(path: &str) -> Option<Vec<String>> {
    let segments: Vec<String> = path.split('/').map(str::to_owned).collect();
    let start = segments.iter().position(|segment| segment == "pushrules")?;
    Some(segments[start + 1..].to_vec())
}

/// `global/{kind}/{rule_id}` — the `push_rules.rule_id` namespace.
fn namespaced_rule_id(kind: &str, rule_id: &str) -> String {
    format!("global/{kind}/{rule_id}")
}

// ---------------------------------------------------------------------------
// Ruleset loading (Synapse `PushRulesHandler.push_rules_for_user`)
// ---------------------------------------------------------------------------

/// The user's full CS `PushRuleset` object: `{"override": [...], ...}`.
async fn global_ruleset(ctx: &Ctx, session: &Session) -> Result<Value> {
    let user_id = session.user_id.to_string();
    let rows = repo::push::get_push_rules_rows_for_user(&ctx.database, &user_id)
        .await
        .map_err(db_err)?;
    let enabled = repo::push::get_push_rules_enabled_for_user(&ctx.database, &user_id)
        .await
        .map_err(db_err)?;
    let msc4306 = crate::experimental_features::enabled(
        &ctx.database,
        &user_id,
        "org.matrix.msc4306",
        ctx.config.msc4306_enabled,
    )
    .await?;
    let merged = base_rules::merged_rules(&rows, &enabled, msc4306);
    let formatted =
        clientformat::format_push_rules_for_user(&user_id, session.user_id.localpart(), &merged);
    Ok(formatted["global"].clone())
}

/// Synapse `_filter_ruleset_with_path`'s rule lookup: by kind then by the
/// unscoped rule id the client sees.
fn find_rule<'a>(ruleset: &'a Value, kind: &str, rule_id: &str) -> Result<&'a Value> {
    // Synapse's ruleset has one array per `PRIORITY_CLASS_MAP` key — including
    // `postcontent` (MSC4306, out of scope here: always empty) — so a kind
    // that is not one of those keys is `UnrecognizedRequestError()` (400
    // M_UNRECOGNIZED), while a missing rule inside a known kind is
    // `NotFoundError()` (404 M_NOT_FOUND "Not found").
    let Some(list) = ruleset.get(kind).and_then(Value::as_array) else {
        return Err(unrecognized_request(UNRECOGNIZED));
    };
    list.iter()
        .find(|rule| rule.get("rule_id").and_then(Value::as_str) == Some(rule_id))
        .ok_or_else(|| ApiError::not_found("Not found"))
}

/// GET-side path parsing, mirroring Synapse's `_filter_ruleset_with_path`
/// prefix handling for a `{kind}/{ruleId}[/attr]` shape.
///
/// Returns `(kind, rule_id, attr)` where `attr` is `None` when the path stops
/// at the rule and `Some(s)` when a further segment exists (Synapse then only
/// looks at that one segment — a trailing slash after `/actions` is ignored,
/// but an empty segment where the rule id should be is a 400). Shape errors
/// are `UnrecognizedRequestError()` (400) — including the trailing-slash form
/// Synapse answers 400 on (`attr == ""` is not a rule attribute) — except the
/// "known prefix with nothing after it" forms, which get Synapse's
/// `SLIGHTLY_PEDANTIC_TRAILING_SLASH_ERROR` message.
fn get_rule_path_args(path: &str) -> Result<(String, String, Option<String>)> {
    let Some(rest) = path_after_pushrules(path) else {
        return Err(unrecognized_request(UNRECOGNIZED));
    };
    if rest.first().map(String::as_str) != Some("global") {
        return Err(unrecognized_request(UNRECOGNIZED));
    }
    let tail = &rest[1..];
    if tail.is_empty() {
        // `GET /pushrules/global` — Synapse: `_filter_ruleset_with_path(…, [])`.
        return Err(unrecognized_request(PEDANTIC_TRAILING_SLASH));
    }
    if tail[0].is_empty() {
        // `GET /pushrules/global/` — the full global ruleset; that shape is
        // `getPushRulesGlobal`'s, not a rule path.
        return Err(unrecognized_request(UNRECOGNIZED));
    }
    let kind = percent_decode(&tail[0]);
    if tail.len() == 1 {
        // `GET /pushrules/global/{kind}` — Synapse: pedantic trailing slash.
        return Err(unrecognized_request(PEDANTIC_TRAILING_SLASH));
    }
    if tail.len() == 2 && tail[1].is_empty() {
        // `GET /pushrules/global/{kind}/` — Synapse returns the kind's array;
        // the empty `rule_id` marks that shape for the caller.
        return Ok((kind, String::new(), None));
    }
    let rule_id = percent_decode(&tail[1]);
    if rule_id.is_empty() {
        return Err(unrecognized_request(UNRECOGNIZED));
    }
    let attr = tail.get(2).map(|segment| percent_decode(segment));
    Ok((kind, rule_id, attr))
}

fn db_err(error: impl std::fmt::Display) -> ApiError {
    ApiError::internal_error(error.to_string())
}

// ---------------------------------------------------------------------------
// Rule mutation helpers (Synapse `PushRulesHandler.set_rule_attr` etc.)
// ---------------------------------------------------------------------------

/// Synapse `check_actions`: `notify` / the legacy `dont_notify` / `coalesce`,
/// and `set_tweak` objects; anything else is an invalid rule. Checked on the
/// wire form because ruma keeps legacy actions as opaque custom values.
fn check_actions(actions: &[Value]) -> Result<()> {
    for value in actions {
        let valid = *value == json!("notify")
            || *value == json!("dont_notify")
            || *value == json!("coalesce")
            || value
                .as_object()
                .is_some_and(|object| object.contains_key("set_tweak"));
        if !valid {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                ruma::api::error::ErrorKind::Unknown,
                format!("Unrecognised action {value}"),
            ));
        }
    }
    Ok(())
}

/// Synapse `PushRulesHandler.set_rule_attr`'s default-rule check: a
/// `.`-prefixed id may only touch a known server-default rule
/// (`RuleNotFoundException` → 404 "Unknown rule"). User-rule existence is
/// deliberately **not** checked here — Synapse checks it inside the write
/// transaction (`SELECT … FROM push_rules … FOR KEY SHARE`), and a check
/// outside the transaction is exactly what let a concurrent DELETE turn a 404
/// into a silently created ghost row. `repo::push` raises
/// [`sea_orm::DbErr::RecordNotFound`] in-txn, which the callers map to 404.
fn require_base_rule(namespaced: &str, rule_id: &str) -> Result<()> {
    if rule_id.starts_with('.') && !base_rules::is_base_rule(namespaced) {
        return Err(ApiError::not_found("Unknown rule"));
    }
    Ok(())
}

/// Synapse `_push_rule_size_for_limits`: the two JSON blobs' UTF-8 sizes added
/// together.
fn rule_body_size(conditions: &Value, actions: &Value) -> usize {
    let conditions_json = serde_json::to_string(conditions).unwrap_or_default();
    let actions_json = serde_json::to_string(actions).unwrap_or_default();
    conditions_json.len() + actions_json.len()
}

/// Synapse `add_push_rule`'s two out-of-spec limits (413 `M_UNKNOWN`).
fn check_rule_limits(namespaced: &str, conditions: &Value, actions: &Value) -> Result<()> {
    let rule_id_len = namespaced.len();
    if rule_id_len > RULE_ID_LENGTH_LIMIT {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            ruma::api::error::ErrorKind::Unknown,
            format!(
                "Push rule ID length exceeds server limit ({rule_id_len} bytes > {RULE_ID_LENGTH_LIMIT} bytes)."
            ),
        ));
    }
    let rule_body_size = rule_body_size(conditions, actions);
    if rule_body_size > RULE_SIZE_LIMIT {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            ruma::api::error::ErrorKind::Unknown,
            format!(
                "Push rule size exceeds server limit ({rule_body_size} bytes > {RULE_SIZE_LIMIT} bytes)."
            ),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// pushrules: read
// ---------------------------------------------------------------------------

/// A `200 application/json` response carrying `value` verbatim.
///
/// The list endpoints cannot go through ruma's typed responses: ruma's
/// `Ruleset` has `skip_serializing_if = "IndexSet::is_empty"` on every kind
/// and no `postcontent` field at all when MSC4306 is off, so a
/// round-trip silently drops the empty `room` / `sender` / `postcontent`
/// arrays Synapse always emits (`clientformat._add_empty_priority_class_arrays`
/// over `PRIORITY_CLASS_MAP.keys()`). The wire shape is the formatted JSON.
fn json_response(value: &Value) -> Result<Response> {
    let bytes = serde_json::to_vec(value).map_err(db_err)?;
    let mut response = Response::new(axum::body::Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        "application/json".parse().expect("content type"),
    );
    Ok(response)
}

/// `GET /_matrix/client/v3/pushrules/` — getPushRules
///
/// Synapse: `rest/client/push_rule.py:PushRuleRestServlet.on_GET` +
/// `handlers/push_rules.py:push_rules_for_user`. The whole ruleset is built —
/// defaults merged in `base_rules::merged_rules` order — and returned under
/// `global`, with every `PRIORITY_CLASS_MAP` kind present even when empty.
pub async fn get_push_rules(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let session = authenticate(ctx, &parts.headers, parts.uri.query()).await?;
    let request = get_pushrules_all::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    let _ = request;
    let ruleset = global_ruleset(ctx, &session).await?;
    json_response(&json!({ "global": ruleset }))
}

/// `GET /_matrix/client/v3/pushrules/global/` — getPushRulesGlobal
///
/// Synapse: same servlet, `path_parts[0] == "global"` — the `global` object
/// alone, without the outer wrapper.
pub async fn get_push_rules_global(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let session = authenticate(ctx, &parts.headers, parts.uri.query()).await?;
    let request = get_pushrules_global_scope::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    let _ = request;
    let ruleset = global_ruleset(ctx, &session).await?;
    json_response(&ruleset)
}

/// `GET /_matrix/client/v3/pushrules/global/{kind}/{ruleId}` — getPushRule
///
/// Synapse: `_filter_ruleset_with_path` down to one rule; 404 when the rule
/// does not exist in a known kind, 400 `M_UNRECOGNIZED` when the kind itself
/// is not part of the ruleset. `GET …/{kind}/` (empty rule id) returns the
/// kind's array — Synapse `_filter_ruleset_with_path`'s `path[0] == ""` arm.
pub async fn get_push_rule(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let session = authenticate(ctx, &parts.headers, parts.uri.query()).await?;
    let (kind, rule_id, attr) = get_rule_path_args(parts.uri.path())?;
    let _request = get_pushrule::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[&kind, &rule_id],
    )?;
    let ruleset = global_ruleset(ctx, &session).await?;
    if rule_id.is_empty() {
        // The kind's array, Synapse `ruleset[template_kind]`.
        let list = ruleset
            .get(&kind)
            .and_then(Value::as_array)
            .ok_or_else(|| unrecognized_request(UNRECOGNIZED))?;
        return json_response(&Value::Array(list.clone()));
    }
    if attr.is_some() {
        // A trailing segment where a rule object is expected (Synapse:
        // `attr = ""` is not a rule key → `UnrecognizedRequestError()`).
        return Err(unrecognized_request(UNRECOGNIZED));
    }
    let rule = find_rule(&ruleset, &kind, &rule_id)?;
    json_response(rule)
}

/// `GET /_matrix/client/v3/pushrules/global/{kind}/{ruleId}/actions` — getPushRuleActions
///
/// Synapse: `_filter_ruleset_with_path` with `attr = "actions"` — the
/// `{ "actions": [...] }` attribute object.
pub async fn get_push_rule_actions(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let session = authenticate(ctx, &parts.headers, parts.uri.query()).await?;
    let (kind, rule_id, attr) = get_rule_path_args(parts.uri.path())?;
    let _request = get_pushrule_actions::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[&kind, &rule_id],
    )?;
    let ruleset = global_ruleset(ctx, &session).await?;
    let rule = find_rule(&ruleset, &kind, &rule_id)?;
    if !matches!(attr.as_deref(), None | Some("actions")) {
        return Err(unrecognized_request(UNRECOGNIZED));
    }
    let actions: Vec<Action> = serde_json::from_value(rule["actions"].clone()).map_err(db_err)?;
    let response = get_pushrule_actions::Response::new(actions);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `GET /_matrix/client/v3/pushrules/global/{kind}/{ruleId}/enabled` — isPushRuleEnabled
///
/// Synapse: `_filter_ruleset_with_path` with `attr = "enabled"` — the effective
/// flag, i.e. the `push_rules_enable` override or the rule's own default.
pub async fn is_push_rule_enabled(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let session = authenticate(ctx, &parts.headers, parts.uri.query()).await?;
    let (kind, rule_id, attr) = get_rule_path_args(parts.uri.path())?;
    let _request = get_pushrule_enabled::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[&kind, &rule_id],
    )?;
    let ruleset = global_ruleset(ctx, &session).await?;
    let rule = find_rule(&ruleset, &kind, &rule_id)?;
    if !matches!(attr.as_deref(), None | Some("enabled")) {
        return Err(unrecognized_request(UNRECOGNIZED));
    }
    let enabled = rule
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| ApiError::internal_error("formatted rule without 'enabled'"))?;
    let response = get_pushrule_enabled::Response::new(enabled);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

// ---------------------------------------------------------------------------
// pushrules: write
// ---------------------------------------------------------------------------

/// `PUT /_matrix/client/v3/pushrules/global/{kind}/{ruleId}` — setPushRule
///
/// Synapse: `PushRuleRestServlet.handle_put`. The Linearizer is gone (the
/// transaction plus `push_rules`' unique key serialise writers); everything
/// else matches: reserved `.` rule ids, slash-free ids, `before`/`after`
/// anchors namespaced like the rule itself, and the two size limits.
pub async fn set_push_rule(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let session = authenticate(ctx, &parts.headers, parts.uri.query()).await?;
    let (kind, rule_id) = rule_path_args(parts.uri.path())?;
    // Synapse rejects the MSC4306 `postcontent` template explicitly: client
    // rules cannot use that kind.
    if kind == "postcontent" {
        return Err(ApiError::invalid_param(
            "user-defined rules using `postcontent` are not accepted",
        ));
    }
    let request = set_pushrule::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[&kind, &rule_id],
    )?;
    let rule_id = request.rule.rule_id();
    let priority_class = repo::push::priority_class_for_kind(request.rule.kind().as_str())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                ruma::api::error::ErrorKind::Unknown,
                format!("Unknown template: {}", request.rule.kind().as_str()),
            )
        })?;
    if rule_id.contains('/') || rule_id.contains('\\') {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ruma::api::error::ErrorKind::Unknown,
            "rule_id may not contain slashes",
        ));
    }
    if rule_id.starts_with('.') {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ruma::api::error::ErrorKind::Unknown,
            "cannot add new rule_ids that start with '.'",
        ));
    }

    let (conditions, actions) = rule_tuple_from_request(&request.rule, rule_id)?;
    check_actions(&actions)?;
    let conditions_json = serde_json::to_value(&conditions).map_err(db_err)?;
    let actions_json = serde_json::to_value(&actions).map_err(db_err)?;
    let namespaced = namespaced_rule_id(request.rule.kind().as_str(), rule_id);
    check_rule_limits(&namespaced, &conditions_json, &actions_json)?;

    // Synapse namespaces the anchors the same way as the rule id.
    let before = request
        .before
        .as_deref()
        .map(|before| namespaced_rule_id(request.rule.kind().as_str(), before));
    let after = request
        .after
        .as_deref()
        .map(|after| namespaced_rule_id(request.rule.kind().as_str(), after));

    let user_id = session.user_id.to_string();
    let txn = ctx.database.begin().await.map_err(db_err)?;
    // One push-rules-stream id for the write; the repo commits it in the same
    // transaction as the rule (Synapse's `get_next()` block).
    let stream_id = repo::push::allocate_push_rules_stream_ids(&txn, 1)
        .await
        .map_err(db_err)?[0];
    match repo::push::add_push_rule(
        &txn,
        &user_id,
        &namespaced,
        priority_class,
        &conditions,
        &actions,
        before.as_deref(),
        after.as_deref(),
        stream_id,
    )
    .await
    {
        Ok(()) => {}
        // Synapse maps `RuleNotFoundException` / `InconsistentRuleException`
        // (both only from the before/after anchor) to 400, not 404.
        Err(sea_orm::DbErr::RecordNotFound(message)) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                ruma::api::error::ErrorKind::Unknown,
                message,
            ));
        }
        Err(sea_orm::DbErr::Custom(message)) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                ruma::api::error::ErrorKind::Unknown,
                message,
            ));
        }
        Err(error) => return Err(db_err(error)),
    }
    // Rule-count limit only bites on insert; Synapse checks it inside the
    // upsert, ours is checked after the fact and rolled back. A `MAX(id)+1`
    // count under concurrency can race the check, which is exactly as
    // non-authoritative as Synapse's count inside the transaction is not —
    // the unique key is what actually stops duplicates.
    if repo::push::count_push_rules_for_user(&txn, &user_id)
        .await
        .map_err(db_err)?
        > RULE_COUNT_LIMIT
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ruma::api::error::ErrorKind::Unknown,
            format!(
                "Creating a push rule would exceed the limit on the number of push rules associated with your account ({} rules > {RULE_COUNT_LIMIT} rules)",
                RULE_COUNT_LIMIT + 1
            ),
        ));
    }
    txn.commit().await.map_err(db_err)?;

    let response = set_pushrule::Response::new();
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// Synapse `_rule_tuple_from_request_object`, with the conditions ruma already
/// parsed: override/underride rules carry their own conditions, room/sender
/// rules synthesise an `event_match` from the rule id, content rules synthesise
/// one from the body's `pattern`.
fn rule_tuple_from_request(rule: &NewPushRule, rule_id: &str) -> Result<(Vec<Value>, Vec<Value>)> {
    let actions = match rule {
        NewPushRule::Override(r) | NewPushRule::Underride(r) => {
            let conditions = r
                .conditions
                .iter()
                .map(serde_json::to_value)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(db_err)?;
            (conditions, to_value_list(&r.actions))
        }
        NewPushRule::Room(r) => (
            vec![json!({ "kind": "event_match", "key": "room_id", "pattern": rule_id })],
            to_value_list(&r.actions),
        ),
        NewPushRule::Sender(r) => (
            vec![json!({ "kind": "event_match", "key": "user_id", "pattern": rule_id })],
            to_value_list(&r.actions),
        ),
        NewPushRule::Content(r) => (
            vec![json!({ "kind": "event_match", "key": "content.body", "pattern": r.pattern })],
            to_value_list(&r.actions),
        ),
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                ruma::api::error::ErrorKind::Unknown,
                format!("Unknown template: {}", rule.kind().as_str()),
            ));
        }
    };
    Ok(actions)
}

fn to_value_list(actions: &[Action]) -> Vec<Value> {
    actions
        .iter()
        .map(|action| serde_json::to_value(action).unwrap_or(Value::Null))
        .collect()
}

/// Synapse `set_rule_attr`'s `enabled` body — a bare JSON bool or
/// `{"enabled": bool}`:
///
/// > This should *actually* take a dict, but many clients pass bools
/// > directly, so let's not break them.
///
/// Anything else is `SynapseError(400, "Value for 'enabled' must be boolean")`
/// (`M_UNKNOWN`); a body that is not JSON at all is
/// `SynapseError(400, "Content not JSON.", M_NOT_JSON)`
/// (`http/servlet.py:parse_json_value_from_request`).
fn parse_enabled_body(body: &[u8]) -> Result<bool> {
    let value: Value = serde_json::from_slice(body).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            ruma::api::error::ErrorKind::NotJson,
            "Content not JSON.",
        )
    })?;
    let value = match value {
        // Synapse: `if isinstance(val, dict) and "enabled" in val:
        //     val = val["enabled"]` — a dict *without* the key falls through
        // unchanged and fails the bool test below.
        Value::Object(map) => match map.get("enabled") {
            Some(inner) => inner.clone(),
            None => Value::Null,
        },
        other => other,
    };
    match value {
        Value::Bool(enabled) => Ok(enabled),
        _ => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ruma::api::error::ErrorKind::Unknown,
            "Value for 'enabled' must be boolean",
        )),
    }
}

/// `PUT /_matrix/client/v3/pushrules/global/{kind}/{ruleId}/enabled` — setPushRuleEnabled
///
/// Synapse: `set_rule_attr` with `attr = "enabled"`. A default rule is toggled
/// through its `push_rules_enable` row alone; for a user rule the existence
/// check and its `FOR KEY SHARE` lock run inside the write transaction
/// (`repo::push::set_push_rule_enabled`), so a concurrent DELETE cannot leave
/// a dangling `push_rules_enable` row behind.
pub async fn set_push_rule_enabled(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let session = authenticate(ctx, &parts.headers, parts.uri.query()).await?;
    let (kind, rule_id) = rule_path_args(parts.uri.path())?;
    let enabled = parse_enabled_body(&body)?;
    let namespaced = namespaced_rule_id(&kind, &rule_id);
    require_base_rule(&namespaced, &rule_id)?;

    let user_id = session.user_id.to_string();
    let txn = ctx.database.begin().await.map_err(db_err)?;
    let stream_id = repo::push::allocate_push_rules_stream_ids(&txn, 1)
        .await
        .map_err(db_err)?[0];
    repo::push::set_push_rule_enabled(
        &txn,
        &user_id,
        &namespaced,
        enabled,
        stream_id,
        rule_id.starts_with('.'),
    )
    .await
    .map_err(rule_write_error)?;
    txn.commit().await.map_err(db_err)?;

    let response = set_pushrule_enabled::Response::new();
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// Synapse maps a store-level `RuleNotFoundException` to
/// `NotFoundError("Unknown rule")` in `handle_put` — a missing rule is a 404,
/// never a 500 and never a silent insert.
fn rule_write_error(error: sea_orm::DbErr) -> ApiError {
    match error {
        sea_orm::DbErr::RecordNotFound(_) => ApiError::not_found("Unknown rule"),
        other => db_err(other),
    }
}

/// `PUT /_matrix/client/v3/pushrules/global/{kind}/{ruleId}/actions` — setPushRuleActions
///
/// Synapse: `set_rule_attr` with `attr = "actions"` — including the dummy
/// `priority_class = -1` row a default-rule override stores. For a user rule
/// the update runs against the row checked (and locked) inside the same
/// transaction; a rule that disappeared under a concurrent DELETE is a 404
/// (`repo::push::set_push_rule_actions`), not a freshly minted ghost rule.
pub async fn set_push_rule_actions(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let session = authenticate(ctx, &parts.headers, parts.uri.query()).await?;
    let (kind, rule_id) = rule_path_args(parts.uri.path())?;
    let request = set_pushrule_actions::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[&kind, &rule_id],
    )?;
    let namespaced = namespaced_rule_id(&kind, &rule_id);
    require_base_rule(&namespaced, &rule_id)?;

    let actions = to_value_list(&request.actions);
    check_actions(&actions)?;
    let actions_json = serde_json::to_value(&actions).map_err(db_err)?;
    if !rule_id.starts_with('.') {
        // Synapse size-checks the resulting conditions+actions only when
        // updating a real row (default-rule overrides store `conditions = []`).
        let user_id = session.user_id.to_string();
        let rows = repo::push::get_push_rules_rows_for_user(&ctx.database, &user_id)
            .await
            .map_err(db_err)?;
        let conditions = rows
            .iter()
            .find(|row| row.rule_id == namespaced)
            .map(|row| row.conditions.clone())
            .unwrap_or_else(|| json!([]));
        check_rule_limits(&namespaced, &conditions, &actions_json)?;
    }

    let user_id = session.user_id.to_string();
    let txn = ctx.database.begin().await.map_err(db_err)?;
    let stream_id = repo::push::allocate_push_rules_stream_ids(&txn, 1)
        .await
        .map_err(db_err)?[0];
    repo::push::set_push_rule_actions(
        &txn,
        &user_id,
        &namespaced,
        &actions,
        stream_id,
        rule_id.starts_with('.'),
    )
    .await
    .map_err(rule_write_error)?;
    txn.commit().await.map_err(db_err)?;

    let response = set_pushrule_actions::Response::new();
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `DELETE /_matrix/client/v3/pushrules/global/{kind}/{ruleId}` — deletePushRule
///
/// Synapse: `handle_delete` — 404 when the user has no row (deleting a default
/// rule without an actions override is a 404; with one, the override row goes
/// away and the rule reverts to its defaults).
pub async fn delete_push_rule(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let session = authenticate(ctx, &parts.headers, parts.uri.query()).await?;
    let (kind, rule_id) = rule_path_args(parts.uri.path())?;
    let request = delete_pushrule::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[&kind, &rule_id],
    )?;
    let namespaced = namespaced_rule_id(request.kind.as_str(), &request.rule_id);

    let user_id = session.user_id.to_string();
    let txn = ctx.database.begin().await.map_err(db_err)?;
    let stream_id = repo::push::allocate_push_rules_stream_ids(&txn, 1)
        .await
        .map_err(db_err)?[0];
    match repo::push::delete_push_rule(&txn, &user_id, &namespaced, stream_id).await {
        Ok(()) => {}
        Err(sea_orm::DbErr::RecordNotFound(_)) => {
            return Err(ApiError::not_found("Unknown rule"));
        }
        Err(error) => return Err(db_err(error)),
    }
    txn.commit().await.map_err(db_err)?;

    let response = delete_pushrule::Response::new();
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

// ---------------------------------------------------------------------------
// pushers
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/pushers` — getPushers
///
/// Synapse: `rest/client/push/pusher.py:PushersRestServlet` +
/// `PusherConfig.as_dict`. The stored `enabled` / `device_id` columns are
/// always removed from the base dict; MSC3881 re-exposes them under the
/// `org.matrix.msc3881.` prefix when the feature is enabled for the caller.
pub async fn get_pushers(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let session = authenticate(ctx, &parts.headers, parts.uri.query()).await?;
    let request = get_pushers::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    let _ = request;
    let user_id = session.user_id.to_string();
    let msc3881 = crate::experimental_features::enabled(
        &ctx.database,
        &user_id,
        MSC3881,
        ctx.config.msc3881_enabled,
    )
    .await?;
    let rows = repo::push::get_pushers_by_user_id(&ctx.database, &user_id)
        .await
        .map_err(db_err)?;
    let mut pushers = Vec::with_capacity(rows.len());
    for row in &rows {
        pushers.push(pusher_json(row, msc3881));
    }
    json_response(&json!({"pushers": pushers}))
}

/// One pusher as `PusherConfig.as_dict` (minus the two MSC3881 keys), with
/// those keys re-added under their unstable names when enabled.
fn pusher_json(row: &shitpost_core::types::PusherConfig, msc3881: bool) -> Value {
    let mut value = json!({
        "pushkey": row.pushkey,
        "app_id": row.app_id,
        "kind": row.kind,
        "data": row.data.clone().unwrap_or_else(|| json!({})),
        "app_display_name": row.app_display_name,
        "device_display_name": row.device_display_name,
        "profile_tag": row.profile_tag,
        "lang": row.lang.clone().unwrap_or_default(),
    });
    if msc3881 {
        value["org.matrix.msc3881.enabled"] = json!(row.enabled);
        value["org.matrix.msc3881.device_id"] = json!(row.device_id);
    }
    value
}

/// `POST /_matrix/client/v3/pushers/set` — postPusher
///
/// Synapse: `PushersSetRestServlet.on_POST` + `pusherpool.add_or_update_pusher`
/// / `remove_pusher`. A `kind: null` body removes the pusher; otherwise the
/// pusher is registered (and, unless `append`, any pusher with the same
/// `(app_id, pushkey)` belonging to *another* user is removed first). The
/// pusher pool's in-memory dict is forbidden state: the delivery loop re-reads
/// `pushers` from SQL, and this handler only writes the durable row.
pub async fn post_pusher(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let session = authenticate(ctx, &parts.headers, parts.uri.query()).await?;
    let user_id = session.user_id.to_string();

    // Synapse parses the body as a JSON object and checks the required fields
    // itself (`parse_json_object_from_request` + `assert_params_in_dict`)
    // *before* any typed deserialisation, so an absent required field is a
    // `M_MISSING_PARAM` naming that field — not serde's `M_BAD_JSON`.
    let content = json_object_body(body.as_ref())?;
    if matches!(content.get("kind"), Some(Value::Null)) {
        require_fields(&content, &["app_id", "pushkey"])?;
    } else {
        require_fields(
            &content,
            &[
                "kind",
                "app_id",
                "app_display_name",
                "device_display_name",
                "pushkey",
                "lang",
                "data",
            ],
        )?;
        let app_id = content
            .get("app_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if app_id.len() > APP_ID_LENGTH_LIMIT {
            return Err(ApiError::invalid_param("app_id is too long"));
        }
        let pushkey = content
            .get("pushkey")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if pushkey.len() > PUSHKEY_LENGTH_LIMIT {
            return Err(ApiError::invalid_param("pushkey is too long"));
        }
        // Synapse's `PusherFactory` only knows `http` (and `email` when email
        // notifs are on); anything else never gets a worker, so reject it at
        // the edge where a 400 can still name the kind.
        let kind = content
            .get("kind")
            .and_then(Value::as_str)
            .expect("required above");
        if !matches!(kind, "http" | "email") {
            return Err(ApiError::invalid_param(format!(
                "Unknown pusher kind: {kind}"
            )));
        }
        // Synapse validates the pusher config by constructing the pusher
        // before persisting it (PusherFactory -> HttpPusher).
        if kind == "http" {
            validate_http_pusher_data(content.get("data").expect("required above"))?;
        }
    }

    let msc3881 = crate::experimental_features::enabled(
        &ctx.database,
        &user_id,
        MSC3881,
        ctx.config.msc3881_enabled,
    )
    .await?;

    let request = set_pusher::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;

    match request.action {
        set_pusher::PusherAction::Delete(ids) => {
            let txn = ctx.database.begin().await.map_err(db_err)?;
            let stream_id = repo::push::allocate_pushers_stream_ids(&txn, 1)
                .await
                .map_err(db_err)?[0];
            repo::push::delete_pusher_by_app_id_pushkey_user_id(
                &txn,
                &ids.app_id,
                &ids.pushkey,
                &user_id,
                stream_id,
            )
            .await
            .map_err(db_err)?;
            txn.commit().await.map_err(db_err)?;
        }
        set_pusher::PusherAction::Post(post) => {
            // Charge the per-user registration bucket before any SQL work.
            rate_limit_pusher(ctx, &user_id).await?;

            let value = serde_json::to_value(&post.pusher).map_err(db_err)?;
            let app_id = json_str(&value, "app_id")?.to_owned();
            let pushkey = json_str(&value, "pushkey")?.to_owned();
            let kind = json_str(&value, "kind")?.to_owned();
            let data = value.get("data").cloned().unwrap_or_else(|| json!({}));

            // Synapse validates the pusher config by constructing the pusher
            // before persisting it (PusherFactory -> HttpPusher).
            if kind == "http" {
                validate_http_pusher_data(&data)?;
            }

            let txn = ctx.database.begin().await.map_err(db_err)?;

            if !post.append {
                // `remove_pushers_by_app_id_and_pushkey_not_user`: a pushkey
                // belongs to one user — registering it here evicts it from
                // every other account.
                let others = repo::push::get_pushers_by_app_id_and_pushkey(&txn, &app_id, &pushkey)
                    .await
                    .map_err(db_err)?;
                let mut evicted = 0u32;
                for other in &others {
                    if other.user_name != user_id {
                        evicted += 1;
                    }
                }
                if evicted > 0 {
                    let stream_ids = repo::push::allocate_pushers_stream_ids(&txn, evicted)
                        .await
                        .map_err(db_err)?;
                    let mut ids = stream_ids.into_iter();
                    for other in &others {
                        if other.user_name == user_id {
                            continue;
                        }
                        repo::push::delete_pusher_by_app_id_pushkey_user_id(
                            &txn,
                            &other.app_id,
                            &other.pushkey,
                            &other.user_name,
                            ids.next().expect("allocated one id per eviction"),
                        )
                        .await
                        .map_err(db_err)?;
                    }
                }
            }

            if kind == "email" {
                // Synapse `add_or_update_pusher`: the pushkey is the email
                // address, and it must be one of the user's own.
                let canonical = canonicalise_email(&pushkey).ok_or_else(|| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        ruma::api::error::ErrorKind::ThreepidNotFound,
                        "Email not found",
                    )
                })?;
                let owner =
                    repo::accounts::get_user_id_by_threepid(&txn, "email", &canonical).await?;
                if owner.as_deref() != Some(user_id.as_str()) {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        ruma::api::error::ErrorKind::ThreepidNotFound,
                        "Email not found",
                    ));
                }
            }

            // New pushers start at the current event stream watermark so the
            // delivery loop only sees events from here on (Synapse
            // `get_room_max_stream_ordering`).
            let last_stream_ordering =
                repo::streams::stream_positions::get_current_token(&txn, "events")
                    .await
                    .map_err(db_err)?;
            // One device per (app_id, pushkey, user): an update keeps the
            // device already recorded (one device can toggle another's
            // pusher).
            let existing =
                repo::push::get_pusher_by_app_id_pushkey_user_id(&txn, &app_id, &pushkey, &user_id)
                    .await
                    .map_err(db_err)?;
            // MSC3881: `enabled` defaults to true; an update keeps the
            // existing device (one device can toggle another's pusher) and a
            // body `device_id` wins over the session's.
            let enabled = content
                .get("org.matrix.msc3881.enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let requested_device = msc3881
                .then(|| {
                    content
                        .get("org.matrix.msc3881.device_id")
                        .and_then(Value::as_str)
                })
                .flatten();
            let device_id = existing
                .as_ref()
                .and_then(|existing| existing.device_id.clone())
                .or_else(|| requested_device.map(str::to_owned))
                .or_else(|| session.device_id.as_ref().map(ToString::to_string));

            repo::push::add_pusher(
                &txn,
                &user_id,
                &kind,
                &app_id,
                json_str(&value, "app_display_name")?,
                json_str(&value, "device_display_name")?,
                &pushkey,
                shitpost_data::repo::auth::now_ms(),
                value.get("lang").and_then(Value::as_str),
                Some(&data),
                last_stream_ordering,
                value
                    .get("profile_tag")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                enabled,
                device_id.as_deref(),
            )
            .await
            .map_err(db_err)?;
            txn.commit().await.map_err(db_err)?;
        }
        // `PusherAction` is non_exhaustive; a new variant is a client error,
        // not a 500.
        _ => {
            return Err(ApiError::bad_json("unknown pusher action"));
        }
    }

    let response = set_pusher::Response::new();
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

fn json_str<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::missing_param(key))
}

/// Synapse `parse_json_object_from_request`: the body must be a JSON object.
/// An empty body or invalid JSON is `400 M_NOT_JSON "Content not JSON."`
/// (`http/servlet.py:parse_json_value_from_request`).
fn json_object_body(body: &[u8]) -> Result<Map<String, Value>> {
    let not_json = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            ruma::api::error::ErrorKind::NotJson,
            "Content not JSON.",
        )
    };
    if body.is_empty() {
        return Err(not_json());
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(ApiError::bad_json("Content must be a JSON object.")),
        Err(_) => Err(not_json()),
    }
}

/// Synapse `assert_params_in_dict`: the first absent field is a 400
/// `M_MISSING_PARAM` that names it, in Synapse's check order. Presence only —
/// type errors stay with ruma's deserialisation.
fn require_fields(body: &Map<String, Value>, names: &[&str]) -> Result<()> {
    for name in names {
        if !body.contains_key(*name) {
            return Err(ApiError::missing_param(format!(
                "Missing parameter: {name}"
            )));
        }
    }
    Ok(())
}

/// Per-user registration burst. Prefers the Redis bucket (atomic, shared
/// across processes); without a cache tier it falls back to counting the
/// user's rows registered inside the window in SQL, which needs no extra
/// state and is exercised by the tests.
const PUSHER_BURST: usize = 5;
const PUSHER_WINDOW_MS: i64 = 5000;

/// Charge one registration against the caller's bucket.
async fn rate_limit_pusher(ctx: &Ctx, user_id: &str) -> Result<()> {
    if ctx.temp.is_available() {
        let outcome = ctx
            .temp
            .rate_limit(&format!("pusher:{user_id}"), RC_PUSHER, 1, true)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        if outcome.allowed {
            return Ok(());
        }
        return Err(ApiError::limit_exceeded(
            outcome.retry_after.map(ruma::api::error::RetryAfter::Delay),
        ));
    }
    let now = repo::auth::now_ms();
    let cutoff = now - PUSHER_WINDOW_MS;
    let recent: Vec<i64> = repo::push::get_pushers_by_user_id(&ctx.database, user_id)
        .await
        .map_err(db_err)?
        .into_iter()
        .map(|row| row.ts)
        .filter(|ts| *ts > cutoff)
        .collect();
    if recent.len() < PUSHER_BURST {
        return Ok(());
    }
    let oldest = recent.iter().min().copied().unwrap_or(now);
    let retry_after = Duration::from_millis((oldest + PUSHER_WINDOW_MS - now).max(0) as u64);
    Err(ApiError::limit_exceeded(Some(
        ruma::api::error::RetryAfter::Delay(retry_after),
    )))
}

/// Synapse `HttpPusher.__init__`'s config checks (`PusherConfigException` ->
/// 400 `M_MISSING_PARAM` "Config Error: …"), plus the spec's HTTPS and
/// `format` constraints: the URL must be HTTPS with a path of exactly
/// `/_matrix/push/v1/notify`, and `format` may only be `event_id_only`.
fn validate_http_pusher_data(data: &Value) -> Result<()> {
    let config_error = |message: &str| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            ruma::api::error::ErrorKind::MissingParam,
            format!("Config Error: {message}"),
        )
    };
    let Some(data) = data.as_object() else {
        return Err(config_error("'data' key can not be null for HTTP pusher"));
    };
    let Some(url) = data.get("url") else {
        return Err(config_error("'url' required in data for HTTP pusher"));
    };
    let Some(url) = url.as_str() else {
        return Err(config_error("'url' must be a string"));
    };
    let secure = url
        .split_once("://")
        .filter(|(scheme, _)| {
            scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
        })
        .map(|(_, rest)| rest)
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|host| !host.is_empty());
    if !secure {
        return Err(config_error("'url' must be an HTTPS URL"));
    }
    if http_uri_path(url) != Some("/_matrix/push/v1/notify") {
        return Err(config_error(
            "'url' must have a path of '/_matrix/push/v1/notify'",
        ));
    }
    match data.get("format") {
        None => {}
        Some(Value::String(format)) if format == "event_id_only" => {}
        Some(_) => return Err(ApiError::invalid_param("'format' must be 'event_id_only'")),
    }
    Ok(())
}

/// `urllib.parse.urlparse(url).path` for the shapes a pusher URL takes: after
/// `scheme://` (or a protocol-relative `//`) the path runs to the query
/// string; without either, the whole string *is* the path (which is why a
/// scheme-less `host/path` fails the `/_matrix/push/v1/notify` check, exactly
/// as in Synapse).
fn http_uri_path(url: &str) -> Option<&str> {
    let after_netloc = if let Some(idx) = url.find("://") {
        let after = &url[idx + 3..];
        match after.find('/') {
            Some(slash) => &after[slash..],
            None => return Some(""),
        }
    } else if let Some(after) = url.strip_prefix("//") {
        match after.find('/') {
            Some(slash) => &after[slash..],
            None => return Some(""),
        }
    } else {
        url
    };
    Some(
        after_netloc
            .split(['?', '#'])
            .next()
            .unwrap_or(after_netloc),
    )
}

/// MSC2265: case-fold the local part, lowercase the domain.
fn canonicalise_email(address: &str) -> Option<String> {
    let address = address.trim();
    let mut parts = address.split('@');
    let (local, domain) = (parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    Some(format!(
        "{}@{}",
        local.to_lowercase(),
        domain.to_lowercase()
    ))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};

    /// In-memory SQLite through the real migration DDL. One connection: each
    /// pooled `sqlite::memory:` connection would get its own empty database.
    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:".to_owned());
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect");
        for sql in [
            include_str!("../../../shitpost-data/src/migrations/0000-reserved.sql"),
            include_str!("../../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../../shitpost-data/src/migrations/0150_accounts_experimental.sql"),
            include_str!("../../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../../shitpost-data/src/migrations/0300_devices.sql"),
            include_str!("../../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../../shitpost-data/src/migrations/0500_events.sql"),
            include_str!("../../../shitpost-data/src/migrations/2500_delayed_events.sql"),
            include_str!("../../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
            include_str!("../../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../../shitpost-data/src/migrations/3000_state_dags.sql"),
            include_str!("../../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../../shitpost-data/src/migrations/0800_ephemeral.sql"),
            include_str!("../../../shitpost-data/src/migrations/0900_account_data.sql"),
            include_str!("../../../shitpost-data/src/migrations/1000_to_device.sql"),
            include_str!("../../../shitpost-data/src/migrations/1100_keys.sql"),
            include_str!("../../../shitpost-data/src/migrations/1200_media.sql"),
            include_str!("../../../shitpost-data/src/migrations/1300_push.sql"),
            include_str!("../../../shitpost-data/src/migrations/1400_directory.sql"),
            include_str!("../../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
            include_str!("../../../shitpost-data/src/migrations/1600_moderation.sql"),
            include_str!("../../../shitpost-data/src/migrations/1700_threads.sql"),
            include_str!("../../../shitpost-data/src/migrations/1800_sticky.sql"),
        ] {
            apply_sql(&db, sql).await;
        }
        db
    }

    async fn apply_sql(db: &DatabaseConnection, sql: &str) {
        let stripped: String = sql
            .lines()
            .map(|line| match line.find("--") {
                Some(idx) => &line[..idx],
                None => line,
            })
            .collect::<Vec<_>>()
            .join("\n");
        for statement in stripped.split(';') {
            let statement = statement.trim();
            if statement.is_empty() {
                continue;
            }
            db.execute_unprepared(statement)
                .await
                .unwrap_or_else(|err| panic!("statement failed: {err}: {statement}"));
        }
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
                ..MediaConfig::default()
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
            msc4306_enabled: true,

            ..Default::default()
        };
        Ctx::new(config, test_db().await).await.unwrap()
    }

    /// Register `@alice:example.org` and return its access token.
    async fn alice_token(ctx: &Ctx) -> String {
        register_and_token(ctx, "@alice:example.org", "DEVICE").await
    }

    async fn register_and_token(ctx: &Ctx, user_id: &str, device_id: &str) -> String {
        repo::accounts::register_user(
            &ctx.database,
            user_id,
            None,
            false,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        // `repo::auth::add_access_token_to_user` allocates the surrogate id
        // (the entity must never be inserted with `id: NotSet`).
        let token = format!("test-token-{user_id}-{device_id}");
        repo::auth::add_access_token_to_user(
            &ctx.database,
            user_id,
            &token,
            Some(device_id),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        token
    }

    /// Register `@guest:example.org` with `users.is_guest = 1` and return its
    /// access token — every pushrules/pushers servlet uses
    /// `get_user_by_req(allow_guest=False)`, so these must be rejected.
    async fn guest_token(ctx: &Ctx) -> String {
        repo::accounts::register_user(
            &ctx.database,
            "@guest:example.org",
            None,
            false,
            true,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        let token = "test-guest-token".to_owned();
        repo::auth::add_access_token_to_user(
            &ctx.database,
            "@guest:example.org",
            &token,
            Some("GUEST"),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        token
    }

    fn authed(token: &str, method: http::Method, uri: &str, body: Value) -> HttpRequest<Bytes> {
        let bytes = if body.is_null() {
            Bytes::new()
        } else {
            Bytes::from(serde_json::to_vec(&body).unwrap())
        };
        HttpRequest::builder()
            .method(method)
            .uri(uri)
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(bytes)
            .unwrap()
    }

    async fn body_json(response: Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn assert_errcode(error: &ApiError, expected: &str) {
        assert_eq!(error.errcode().as_str(), expected, "wrong errcode: {error}");
    }

    // -- auth ---------------------------------------------------------------

    #[tokio::test]
    async fn missing_token_is_missing_token() {
        let ctx = test_ctx().await;
        let error = get_pushers(&ctx, HttpRequest::default()).await.unwrap_err();
        assert_errcode(&error, "M_MISSING_TOKEN");
    }

    #[tokio::test]
    async fn unknown_token_is_unknown_token() {
        let ctx = test_ctx().await;
        let request = authed(
            "not-a-real-token",
            http::Method::GET,
            "/_matrix/client/v3/pushers",
            Value::Null,
        );
        let error = get_pushers(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_UNKNOWN_TOKEN");
    }

    #[tokio::test]
    async fn mixing_header_and_query_token_is_missing_token() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let request = HttpRequest::builder()
            .method(http::Method::GET)
            .uri("/_matrix/client/v3/pushers?access_token=other")
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Bytes::new())
            .unwrap();
        let error = get_pushers(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_MISSING_TOKEN");
    }

    // -- pushrules read ------------------------------------------------------

    #[tokio::test]
    async fn get_push_rules_lists_the_defaults() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/",
            Value::Null,
        );
        let body = body_json(get_push_rules(&ctx, request).await.unwrap()).await;

        let global = &body["global"];
        assert_eq!(global["override"][0]["rule_id"], json!(".m.rule.master"));
        assert_eq!(global["override"][0]["default"], json!(true));
        // `.m.rule.master` is the one default that ships disabled.
        assert_eq!(global["override"][0]["enabled"], json!(false));
        assert_eq!(
            global["content"][0]["rule_id"],
            json!(".m.rule.contains_user_name")
        );
        // `pattern_type` is resolved against the user (see the next test).
        assert_eq!(global["content"][0]["pattern"], json!("alice"));
        assert!(
            global["underride"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| rule["rule_id"] == json!(".m.rule.message"))
        );
        // Synapse `_add_empty_priority_class_arrays` seeds one array per
        // `PRIORITY_CLASS_MAP` key — every kind is present even when empty,
        // including `room`, `sender` and `postcontent`.
        for kind in [
            "override",
            "content",
            "room",
            "sender",
            "underride",
            "postcontent",
        ] {
            assert!(
                global.get(kind).and_then(Value::as_array).is_some(),
                "{kind} must be an array even when empty: {global}"
            );
        }
        assert_eq!(global["room"], json!([]));
        assert_eq!(global["sender"], json!([]));
        // MSC4306 default rules, in order and with the documented actions.
        assert_eq!(
            global["postcontent"][0]["rule_id"],
            json!(".io.element.msc4306.rule.unsubscribed_thread")
        );
        assert_eq!(global["postcontent"][0]["actions"], json!([]));
        assert_eq!(
            global["postcontent"][0]["conditions"],
            json!([{ "kind": "io.element.msc4306.thread_subscription", "subscribed": false }])
        );
        assert_eq!(
            global["postcontent"][1]["rule_id"],
            json!(".io.element.msc4306.rule.subscribed_thread")
        );
        assert_eq!(
            global["postcontent"][1]["actions"],
            json!(["notify", { "set_tweak": "sound", "value": "default" }])
        );
    }

    #[tokio::test]
    async fn get_push_rules_follow_the_per_user_msc4306_switch() {
        let mut ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        async fn postcontent(ctx: &Ctx, token: &str) -> Value {
            let request = authed(
                token,
                http::Method::GET,
                "/_matrix/client/v3/pushrules/",
                Value::Null,
            );
            let body = body_json(get_push_rules(ctx, request).await.unwrap()).await;
            body["global"]["postcontent"].clone()
        }

        // Global off, per-user TRUE row: the rules are served.
        ctx.config.msc4306_enabled = false;
        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@alice:example.org', 'org.matrix.msc4306', TRUE)",
            )
            .await
            .unwrap();
        assert_eq!(
            postcontent(&ctx, &token).await[0]["rule_id"],
            json!(".io.element.msc4306.rule.unsubscribed_thread")
        );

        // Global on, per-user FALSE row: the rules disappear.
        ctx.config.msc4306_enabled = true;
        ctx.database
            .execute_unprepared(
                "UPDATE per_user_experimental_features SET enabled = FALSE \
                 WHERE user_id = '@alice:example.org' AND feature = 'org.matrix.msc4306'",
            )
            .await
            .unwrap();
        assert_eq!(postcontent(&ctx, &token).await, json!([]));
    }

    #[tokio::test]
    async fn get_push_rules_resolves_user_identity_into_patterns() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/",
            Value::Null,
        );
        let body = body_json(get_push_rules(&ctx, request).await.unwrap()).await;

        let invite = body["global"]["override"]
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| rule["rule_id"] == json!(".m.rule.invite_for_me"))
            .unwrap();
        let state_key = invite["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|condition| condition["key"] == json!("state_key"))
            .unwrap();
        assert_eq!(state_key["pattern"], json!("@alice:example.org"));
        assert!(state_key.get("pattern_type").is_none());

        // The content rule's `pattern_type` is resolved too (Synapse
        // `_convert_type_to_value`).
        assert_eq!(body["global"]["content"][0]["pattern"], json!("alice"));
    }

    #[tokio::test]
    async fn get_push_rules_global_is_the_unwrapped_ruleset() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/",
            Value::Null,
        );
        let body = body_json(get_push_rules_global(&ctx, request).await.unwrap()).await;
        assert!(body.get("global").is_none(), "no outer wrapper");
        assert_eq!(body["override"][0]["rule_id"], json!(".m.rule.master"));
    }

    #[tokio::test]
    async fn get_push_rule_returns_one_rule() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/underride/.m.rule.message",
            Value::Null,
        );
        let body = body_json(get_push_rule(&ctx, request).await.unwrap()).await;
        assert_eq!(body["rule_id"], json!(".m.rule.message"));
        assert_eq!(body["default"], json!(true));
        assert_eq!(
            body["actions"],
            json!(["notify", { "set_tweak": "highlight", "value": false }])
        );
    }

    #[tokio::test]
    async fn get_push_rule_unknown_rule_is_not_found() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/override/.nope",
            Value::Null,
        );
        let error = get_push_rule(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn get_push_rule_kind_errors_match_synapse() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;

        // `postcontent` is a kind Synapse knows (MSC4306, out of scope here):
        // the ruleset keeps its (empty) array, so the rule is simply absent.
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/postcontent/.x",
            Value::Null,
        );
        let error = get_push_rule(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_NOT_FOUND");
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);

        // A kind that is not part of the ruleset at all is
        // `UnrecognizedRequestError()` — 400 `M_UNRECOGNIZED`
        // "Unrecognized request" (Synapse `_filter_ruleset_with_path`), not a
        // 404.
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/nope/.m.rule.master",
            Value::Null,
        );
        let error = get_push_rule(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_UNRECOGNIZED");
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert!(error.to_string().contains("Unrecognized request"));

        // The trailing-slash rule shape is also 400 `M_UNRECOGNIZED`
        // (Synapse: `attr = ""` is not a rule attribute).
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/override/.m.rule.master/",
            Value::Null,
        );
        let error = get_push_rule(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_UNRECOGNIZED");
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);

        // A rule path with nothing after the kind gets Synapse's pedantic
        // trailing-slash message, still 400 `M_UNRECOGNIZED`.
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/override",
            Value::Null,
        );
        let error = get_push_rule(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_UNRECOGNIZED");
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert!(
            error
                .to_string()
                .contains("Unrecognised request: You probably wanted a trailing slash")
        );

        // A missing rule in a known kind is 404 `M_NOT_FOUND` "Not found".
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/override/.nope",
            Value::Null,
        );
        let error = get_push_rule(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_NOT_FOUND");
        assert!(error.to_string().contains("Not found"));
    }

    #[tokio::test]
    async fn get_push_rule_actions_and_enabled_round_trip() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/override/.m.rule.master/actions",
            Value::Null,
        );
        let body = body_json(get_push_rule_actions(&ctx, request).await.unwrap()).await;
        assert_eq!(body["actions"], json!([]));

        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/override/.m.rule.master/enabled",
            Value::Null,
        );
        let body = body_json(is_push_rule_enabled(&ctx, request).await.unwrap()).await;
        assert_eq!(body["enabled"], json!(false));
    }

    // -- pushrules write -----------------------------------------------------

    #[tokio::test]
    async fn set_push_rule_creates_a_room_rule() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/room/!room:example.org",
            json!({ "actions": ["notify"] }),
        );
        let response = set_push_rule(&ctx, request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(body_json(response).await, json!({}));

        // It shows up in the ruleset with the room id as its rule id and no
        // conditions on the wire.
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/",
            Value::Null,
        );
        let body = body_json(get_push_rules(&ctx, request).await.unwrap()).await;
        assert_eq!(
            body["global"]["room"][0]["rule_id"],
            json!("!room:example.org")
        );
        assert_eq!(body["global"]["room"][0]["actions"], json!(["notify"]));
    }

    #[tokio::test]
    async fn set_push_rule_rejects_reserved_rule_ids() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;

        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/.m.rule.master",
            json!({ "conditions": [], "actions": ["notify"] }),
        );
        let error = set_push_rule(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_UNKNOWN");
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn set_push_rule_content_rule_needs_no_conditions_on_the_wire() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/content/tea",
            json!({ "pattern": "tea", "actions": ["notify"] }),
        );
        set_push_rule(&ctx, request).await.unwrap();

        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/",
            Value::Null,
        );
        let body = body_json(get_push_rules(&ctx, request).await.unwrap()).await;
        let tea = body["global"]["content"]
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| rule["rule_id"] == json!("tea"))
            .unwrap();
        assert_eq!(tea["pattern"], json!("tea"));
    }

    #[tokio::test]
    async fn set_push_rule_before_anchor_orders_the_rule() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        for id in ["a", "b"] {
            let request = authed(
                &token,
                http::Method::PUT,
                &format!("/_matrix/client/v3/pushrules/global/override/{id}"),
                json!({ "conditions": [], "actions": ["notify"] }),
            );
            set_push_rule(&ctx, request).await.unwrap();
        }
        // `c` before `a`: the most important user override.
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/c?before=a",
            json!({ "conditions": [], "actions": ["notify"] }),
        );
        set_push_rule(&ctx, request).await.unwrap();

        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/",
            Value::Null,
        );
        let body = body_json(get_push_rules(&ctx, request).await.unwrap()).await;
        let ids: Vec<&str> = body["global"]["override"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| rule["rule_id"].as_str().unwrap())
            .collect();
        let c = ids.iter().position(|id| *id == "c").unwrap();
        let a = ids.iter().position(|id| *id == "a").unwrap();
        assert!(c < a, "c before a: {ids:?}");
    }

    #[tokio::test]
    async fn set_push_rule_unknown_anchor_is_bad_request() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/x?before=ghost",
            json!({ "conditions": [], "actions": ["notify"] }),
        );
        let error = set_push_rule(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_UNKNOWN");
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn set_push_rule_rejects_postcontent() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/postcontent/x",
            json!({ "conditions": [], "actions": ["notify"] }),
        );
        let error = set_push_rule(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_INVALID_PARAM");
    }

    #[tokio::test]
    async fn set_push_rule_actions_updates_and_404s() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;

        // A default rule's actions can be overridden in place.
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/.m.rule.suppress_notices/actions",
            json!({ "actions": ["dont_notify"] }),
        );
        set_push_rule_actions(&ctx, request).await.unwrap();
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/override/.m.rule.suppress_notices/actions",
            Value::Null,
        );
        let body = body_json(get_push_rule_actions(&ctx, request).await.unwrap()).await;
        assert_eq!(body["actions"], json!(["dont_notify"]));

        // An unknown user rule is 404 (Synapse `RuleNotFoundException`).
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/ghost/actions",
            json!({ "actions": ["notify"] }),
        );
        let error = set_push_rule_actions(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_NOT_FOUND");

        // As is an unknown default rule.
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/.m.rule.absent/actions",
            json!({ "actions": ["notify"] }),
        );
        let error = set_push_rule_actions(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn set_push_rule_enabled_toggles_and_404s() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;

        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/underride/.m.rule.message/enabled",
            json!({ "enabled": false }),
        );
        set_push_rule_enabled(&ctx, request).await.unwrap();
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/underride/.m.rule.message/enabled",
            Value::Null,
        );
        let body = body_json(is_push_rule_enabled(&ctx, request).await.unwrap()).await;
        assert_eq!(body["enabled"], json!(false));

        // Recreating a user rule must not resurrect it as enabled
        // (Synapse `test_enabled_on_recreation`): disable `x`, then PUT `x`
        // again and the override sticks.
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/x",
            json!({ "conditions": [], "actions": ["notify"] }),
        );
        set_push_rule(&ctx, request).await.unwrap();
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/x/enabled",
            json!({ "enabled": false }),
        );
        set_push_rule_enabled(&ctx, request).await.unwrap();
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/x",
            json!({ "conditions": [], "actions": ["notify"] }),
        );
        set_push_rule(&ctx, request).await.unwrap();
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/override/x/enabled",
            Value::Null,
        );
        let body = body_json(is_push_rule_enabled(&ctx, request).await.unwrap()).await;
        assert_eq!(body["enabled"], json!(false));

        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/ghost/enabled",
            json!({ "enabled": true }),
        );
        let error = set_push_rule_enabled(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn delete_push_rule_removes_and_404s() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;

        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/doomed",
            json!({ "conditions": [], "actions": ["notify"] }),
        );
        set_push_rule(&ctx, request).await.unwrap();
        let request = authed(
            &token,
            http::Method::DELETE,
            "/_matrix/client/v3/pushrules/global/override/doomed",
            Value::Null,
        );
        let response = delete_push_rule(&ctx, request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);

        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/override/doomed",
            Value::Null,
        );
        let error = get_push_rule(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_NOT_FOUND");

        // Deleting a default rule with no override row is 404.
        let request = authed(
            &token,
            http::Method::DELETE,
            "/_matrix/client/v3/pushrules/global/override/.m.rule.suppress_notices",
            Value::Null,
        );
        let error = delete_push_rule(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_NOT_FOUND");
    }

    // -- pushers ------------------------------------------------------------

    #[tokio::test]
    async fn get_pushers_is_empty_then_lists_the_pusher() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushers",
            Value::Null,
        );
        let body = body_json(get_pushers(&ctx, request).await.unwrap()).await;
        assert_eq!(body["pushers"], json!([]));

        let request = authed(
            &token,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            json!({
                "kind": "http",
                "app_id": "com.example.app",
                "app_display_name": "App",
                "device_display_name": "Phone",
                "pushkey": "a-pushkey",
                "lang": "en",
                "data": { "url": "https://push.example.org/_matrix/push/v1/notify" },
            }),
        );
        post_pusher(&ctx, request).await.unwrap();

        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushers",
            Value::Null,
        );
        let body = body_json(get_pushers(&ctx, request).await.unwrap()).await;
        let pushers = body["pushers"].as_array().unwrap();
        assert_eq!(pushers.len(), 1);
        assert_eq!(pushers[0]["kind"], json!("http"));
        assert_eq!(pushers[0]["pushkey"], json!("a-pushkey"));
        assert_eq!(
            pushers[0]["data"]["url"],
            json!("https://push.example.org/_matrix/push/v1/notify")
        );
        // MSC3881 is off for this user: the ORG-prefixed keys are absent.
        assert!(pushers[0].get("enabled").is_none());
        assert!(pushers[0].get("device_id").is_none());
        assert!(pushers[0].get("org.matrix.msc3881.enabled").is_none());
        assert!(pushers[0].get("org.matrix.msc3881.device_id").is_none());
        // Enabled defaults on even when MSC3881 is disabled.
        let enabled = repo::push::get_enabled_pushers(&ctx.database)
            .await
            .unwrap();
        assert_eq!(enabled.len(), 1);
    }

    #[tokio::test]
    async fn post_pusher_rejects_an_unknown_kind() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let mut body = http_pusher("a-pushkey");
        body["kind"] = json!("carrier-pigeon");
        let request = authed(
            &token,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            body,
        );
        let error = post_pusher(&ctx, request).await.unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_errcode(&error, "M_INVALID_PARAM");
        assert!(error.0.to_string().contains("carrier-pigeon"));
    }

    #[tokio::test]
    async fn msc3881_pushers_carry_enabled_and_device_id_when_enabled() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@alice:example.org', 'org.matrix.msc3881', TRUE)",
            )
            .await
            .unwrap();

        let mut body = http_pusher("a-pushkey");
        body["org.matrix.msc3881.enabled"] = json!(false);
        body["org.matrix.msc3881.device_id"] = json!("OTHERDEVICE");
        let request = authed(
            &token,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            body,
        );
        post_pusher(&ctx, request).await.unwrap();

        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushers",
            Value::Null,
        );
        let body = body_json(get_pushers(&ctx, request).await.unwrap()).await;
        let pusher = &body["pushers"][0];
        assert_eq!(pusher["org.matrix.msc3881.enabled"], json!(false));
        assert_eq!(pusher["org.matrix.msc3881.device_id"], json!("OTHERDEVICE"));
        assert!(pusher.get("enabled").is_none());
        assert!(pusher.get("device_id").is_none());

        // The disabled pusher is not picked up by the delivery loop.
        let enabled = repo::push::get_enabled_pushers(&ctx.database)
            .await
            .unwrap();
        assert!(enabled.is_empty());

        // With the feature off again the keys vanish from the response.
        ctx.database
            .execute_unprepared(
                "UPDATE per_user_experimental_features SET enabled = FALSE \
                 WHERE user_id = '@alice:example.org' AND feature = 'org.matrix.msc3881'",
            )
            .await
            .unwrap();
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushers",
            Value::Null,
        );
        let body = body_json(get_pushers(&ctx, request).await.unwrap()).await;
        assert!(
            body["pushers"][0]
                .get("org.matrix.msc3881.enabled")
                .is_none()
        );
        assert!(
            body["pushers"][0]
                .get("org.matrix.msc3881.device_id")
                .is_none()
        );
    }

    #[tokio::test]
    async fn msc3881_follows_the_global_switch() {
        let mut ctx = test_ctx().await;
        ctx.config.msc3881_enabled = true;
        let token = alice_token(&ctx).await;
        let request = authed(
            &token,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            http_pusher("a-pushkey"),
        );
        post_pusher(&ctx, request).await.unwrap();

        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushers",
            Value::Null,
        );
        let body = body_json(get_pushers(&ctx, request).await.unwrap()).await;
        assert_eq!(
            body["pushers"][0]["org.matrix.msc3881.enabled"],
            json!(true)
        );
        assert!(body["pushers"][0]["org.matrix.msc3881.device_id"].is_string());

        ctx.config.msc3881_enabled = false;
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushers",
            Value::Null,
        );
        let body = body_json(get_pushers(&ctx, request).await.unwrap()).await;
        assert!(
            body["pushers"][0]
                .get("org.matrix.msc3881.enabled")
                .is_none()
        );
    }

    /// A valid HTTP pusher body; tests override one field at a time.
    fn http_pusher(pushkey: &str) -> Value {
        json!({
            "kind": "http",
            "app_id": "com.example.app",
            "app_display_name": "App",
            "device_display_name": "Phone",
            "pushkey": pushkey,
            "lang": "en",
            "data": { "url": "https://push.example.org/_matrix/push/v1/notify" },
        })
    }

    #[tokio::test]
    async fn post_pusher_rejects_a_bad_url() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        for (url, message) in [
            (
                "https://push.example.org/not/the/right/path",
                "'url' must have a path of '/_matrix/push/v1/notify'",
            ),
            (
                "push.example.org/_matrix/push/v1/notify",
                "'url' must be an HTTPS URL",
            ),
            (
                "https:///_matrix/push/v1/notify",
                "'url' must be an HTTPS URL",
            ),
        ] {
            let mut body = http_pusher("a-pushkey");
            body["data"] = json!({ "url": url });
            let request = authed(
                &token,
                http::Method::POST,
                "/_matrix/client/v3/pushers/set",
                body,
            );
            let error = post_pusher(&ctx, request).await.unwrap_err();
            assert_errcode(&error, "M_MISSING_PARAM");
            assert!(
                error.0.to_string().contains(message),
                "want {message} in {error}"
            );
        }
    }

    #[tokio::test]
    async fn post_pusher_names_each_missing_required_field() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        for field in [
            "kind",
            "app_id",
            "app_display_name",
            "device_display_name",
            "pushkey",
            "lang",
            "data",
        ] {
            let mut body = http_pusher("a-pushkey");
            body.as_object_mut().unwrap().remove(field);
            let request = authed(
                &token,
                http::Method::POST,
                "/_matrix/client/v3/pushers/set",
                body,
            );
            let error = post_pusher(&ctx, request).await.unwrap_err();
            assert_errcode(&error, "M_MISSING_PARAM");
            assert!(
                error.0.to_string().contains(field),
                "missing field {field} not named in {error}"
            );
        }
    }

    #[tokio::test]
    async fn post_pusher_rejects_over_long_identifiers() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;

        let mut body = http_pusher("a-pushkey");
        body["app_id"] = json!("a".repeat(65));
        let request = authed(
            &token,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            body,
        );
        let error = post_pusher(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_INVALID_PARAM");
        assert!(error.0.to_string().contains("app_id"));

        let mut body = http_pusher(&"p".repeat(513));
        body["app_id"] = json!("a".repeat(64));
        let request = authed(
            &token,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            body,
        );
        let error = post_pusher(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_INVALID_PARAM");
        assert!(error.0.to_string().contains("pushkey"));

        // The exact bounds are accepted.
        let mut body = http_pusher(&"p".repeat(512));
        body["app_id"] = json!("a".repeat(64));
        let request = authed(
            &token,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            body,
        );
        post_pusher(&ctx, request).await.unwrap();
    }

    #[tokio::test]
    async fn post_pusher_rejects_an_unknown_format() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let mut body = http_pusher("a-pushkey");
        body["data"]["format"] = json!("full");
        let request = authed(
            &token,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            body,
        );
        let error = post_pusher(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_INVALID_PARAM");
        assert!(error.0.to_string().contains("event_id_only"));
    }

    #[tokio::test]
    async fn post_pusher_registrations_are_rate_limited() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        for i in 0..5 {
            let request = authed(
                &token,
                http::Method::POST,
                "/_matrix/client/v3/pushers/set",
                http_pusher(&format!("key-{i}")),
            );
            post_pusher(&ctx, request).await.unwrap();
        }
        let request = authed(
            &token,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            http_pusher("one-too-many"),
        );
        let error = post_pusher(&ctx, request).await.unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::TOO_MANY_REQUESTS);
        assert!(matches!(
            error.error_kind(),
            Some(ruma::api::error::ErrorKind::LimitExceeded(data)) if data.retry_after.is_some()
        ));
    }

    #[tokio::test]
    async fn post_pusher_delete_removes_the_pusher() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let request = authed(
            &token,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            json!({
                "kind": "http",
                "app_id": "com.example.app",
                "app_display_name": "App",
                "device_display_name": "Phone",
                "pushkey": "a-pushkey",
                "lang": "en",
                "data": { "url": "https://push.example.org/_matrix/push/v1/notify" },
            }),
        );
        post_pusher(&ctx, request).await.unwrap();

        let request = authed(
            &token,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            json!({ "app_id": "com.example.app", "pushkey": "a-pushkey", "kind": null }),
        );
        post_pusher(&ctx, request).await.unwrap();

        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushers",
            Value::Null,
        );
        let body = body_json(get_pushers(&ctx, request).await.unwrap()).await;
        assert_eq!(body["pushers"], json!([]));
    }

    #[tokio::test]
    async fn post_pusher_evicts_the_pushkey_from_other_users() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let bob = register_and_token(&ctx, "@bob:example.org", "BOB").await;

        let pusher = |key: &str| {
            json!({
                "kind": "http",
                "app_id": "com.example.app",
                "app_display_name": "App",
                "device_display_name": "Phone",
                "pushkey": key,
                "lang": "en",
                "data": { "url": "https://push.example.org/_matrix/push/v1/notify" },
            })
        };
        let request = authed(
            &token,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            pusher("shared"),
        );
        post_pusher(&ctx, request).await.unwrap();
        let request = authed(
            &bob,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            pusher("shared"),
        );
        post_pusher(&ctx, request).await.unwrap();

        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushers",
            Value::Null,
        );
        let body = body_json(get_pushers(&ctx, request).await.unwrap()).await;
        assert_eq!(body["pushers"], json!([]), "alice's pusher was evicted");
        let request = authed(
            &bob,
            http::Method::GET,
            "/_matrix/client/v3/pushers",
            Value::Null,
        );
        let body = body_json(get_pushers(&ctx, request).await.unwrap()).await;
        assert_eq!(body["pushers"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn post_pusher_email_requires_the_users_own_threepid() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;
        let request = authed(
            &token,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            json!({
                "kind": "email",
                "app_id": "com.example.email",
                "app_display_name": "Email",
                "device_display_name": "Inbox",
                "pushkey": "alice@example.org",
                "lang": "en",
                "data": {},
            }),
        );
        let error = post_pusher(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_THREEPID_NOT_FOUND");

        repo::accounts::user_add_threepid(
            &ctx.database,
            "@alice:example.org",
            "email",
            "alice@example.org",
            1,
            1,
        )
        .await
        .unwrap();
        let request = authed(
            &token,
            http::Method::POST,
            "/_matrix/client/v3/pushers/set",
            json!({
                "kind": "email",
                "app_id": "com.example.email",
                "app_display_name": "Email",
                "device_display_name": "Inbox",
                "pushkey": "Alice@Example.org",
                "lang": "en",
                "data": {},
            }),
        );
        post_pusher(&ctx, request).await.unwrap();
    }

    // -- enabled body, guests, and the write races ---------------------------

    #[tokio::test]
    async fn set_push_rule_enabled_accepts_legacy_bool_bodies() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;

        // Synapse `set_rule_attr`: "This should *actually* take a dict, but
        // many clients pass bools directly, so let's not break them." A bare
        // `true`/`false` body toggles the rule.
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/underride/.m.rule.message/enabled",
            Value::Bool(false),
        );
        set_push_rule_enabled(&ctx, request).await.unwrap();
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/underride/.m.rule.message/enabled",
            Value::Null,
        );
        let body = body_json(is_push_rule_enabled(&ctx, request).await.unwrap()).await;
        assert_eq!(body["enabled"], json!(false));

        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/underride/.m.rule.message/enabled",
            Value::Bool(true),
        );
        set_push_rule_enabled(&ctx, request).await.unwrap();

        // The dict form works too.
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/underride/.m.rule.message/enabled",
            json!({ "enabled": false }),
        );
        set_push_rule_enabled(&ctx, request).await.unwrap();
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/underride/.m.rule.message/enabled",
            Value::Null,
        );
        let body = body_json(is_push_rule_enabled(&ctx, request).await.unwrap()).await;
        assert_eq!(body["enabled"], json!(false));

        // Everything else is Synapse's `SynapseError(400, "Value for
        // 'enabled' must be boolean")` — 400 `M_UNKNOWN`, not `M_BAD_JSON`.
        for body in [
            json!({}),
            json!({ "enabled": "yes" }),
            json!(1),
            json!("true"),
        ] {
            let request = authed(
                &token,
                http::Method::PUT,
                "/_matrix/client/v3/pushrules/global/underride/.m.rule.message/enabled",
                body.clone(),
            );
            let error = set_push_rule_enabled(&ctx, request).await.unwrap_err();
            assert_errcode(&error, "M_UNKNOWN");
            assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
            assert!(
                error
                    .to_string()
                    .contains("Value for 'enabled' must be boolean"),
                "wrong message for {body}: {error}"
            );
        }

        // A literal JSON `null` body is a value, not a bool — same error.
        let request = HttpRequest::builder()
            .method(http::Method::PUT)
            .uri("/_matrix/client/v3/pushrules/global/underride/.m.rule.message/enabled")
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Bytes::from_static(b"null"))
            .unwrap();
        let error = set_push_rule_enabled(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_UNKNOWN");

        // A body that is not JSON at all is `Content not JSON.` (M_NOT_JSON).
        let request = HttpRequest::builder()
            .method(http::Method::PUT)
            .uri("/_matrix/client/v3/pushrules/global/underride/.m.rule.message/enabled")
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Bytes::from_static(b"nope"))
            .unwrap();
        let error = set_push_rule_enabled(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_NOT_JSON");
    }

    #[tokio::test]
    async fn guest_access_is_forbidden() {
        let ctx = test_ctx().await;
        let token = guest_token(&ctx).await;

        // Synapse `get_user_by_req(allow_guest=False)` →
        // `AuthError(403, "Guest access not allowed",
        // errcode=M_GUEST_ACCESS_FORBIDDEN)`.
        for (handler, request) in [
            (
                "get",
                authed(
                    &token,
                    http::Method::GET,
                    "/_matrix/client/v3/pushrules/",
                    Value::Null,
                ),
            ),
            (
                "put",
                authed(
                    &token,
                    http::Method::PUT,
                    "/_matrix/client/v3/pushrules/global/override/x",
                    json!({ "conditions": [], "actions": ["notify"] }),
                ),
            ),
            (
                "pushers",
                authed(
                    &token,
                    http::Method::GET,
                    "/_matrix/client/v3/pushers",
                    Value::Null,
                ),
            ),
        ] {
            let error = match handler {
                "get" => get_push_rules(&ctx, request).await.unwrap_err(),
                "put" => set_push_rule(&ctx, request).await.unwrap_err(),
                _ => get_pushers(&ctx, request).await.unwrap_err(),
            };
            assert_eq!(
                error.errcode().as_str(),
                "M_GUEST_ACCESS_FORBIDDEN",
                "guest not rejected on {handler}"
            );
            assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
            assert!(error.to_string().contains("Guest access not allowed"));
        }

        // No rule was created for the guest.
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/",
            Value::Null,
        );
        assert!(get_push_rules(&ctx, request).await.is_err());
    }

    #[tokio::test]
    async fn mutating_a_rule_deleted_underneath_is_404_not_a_ghost() {
        let ctx = test_ctx().await;
        let token = alice_token(&ctx).await;

        // Create `y`, then delete it, then race the two mutation endpoints
        // against the empty table: both must be 404 and neither may create
        // the ghost `priority_class = -1` row the old unconditional dummy
        // insert produced.
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/y",
            json!({ "conditions": [], "actions": ["notify"] }),
        );
        set_push_rule(&ctx, request).await.unwrap();
        let request = authed(
            &token,
            http::Method::DELETE,
            "/_matrix/client/v3/pushrules/global/override/y",
            Value::Null,
        );
        delete_push_rule(&ctx, request).await.unwrap();

        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/y/actions",
            json!({ "actions": ["notify"] }),
        );
        let error = set_push_rule_actions(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_NOT_FOUND");
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);

        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/y/enabled",
            json!({ "enabled": false }),
        );
        let error = set_push_rule_enabled(&ctx, request).await.unwrap_err();
        assert_errcode(&error, "M_NOT_FOUND");

        // Neither call left a row behind (the ghost rule used to be
        // invisible in the ruleset yet counted against `rule_count`, and the
        // dangling `push_rules_enable` row used to poison the rule's
        // re-creation by reading back `enabled = 0`).
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/",
            Value::Null,
        );
        let body = body_json(get_push_rules(&ctx, request).await.unwrap()).await;
        assert!(
            body["global"]["override"]
                .as_array()
                .unwrap()
                .iter()
                .all(|rule| rule["rule_id"] != json!("y")),
            "ghost rule created: {}",
            body["global"]["override"]
        );

        // Re-creating the rule gives a fresh, enabled rule.
        let request = authed(
            &token,
            http::Method::PUT,
            "/_matrix/client/v3/pushrules/global/override/y",
            json!({ "conditions": [], "actions": ["notify"] }),
        );
        set_push_rule(&ctx, request).await.unwrap();
        let request = authed(
            &token,
            http::Method::GET,
            "/_matrix/client/v3/pushrules/global/override/y/enabled",
            Value::Null,
        );
        let body = body_json(is_push_rule_enabled(&ctx, request).await.unwrap()).await;
        assert_eq!(body["enabled"], json!(true));
    }

    // -- helpers ------------------------------------------------------------

    #[test]
    fn http_uri_path_matches_urlparse() {
        assert_eq!(
            http_uri_path("https://x/_matrix/push/v1/notify"),
            Some("/_matrix/push/v1/notify")
        );
        assert_eq!(
            http_uri_path("https://x/_matrix/push/v1/notify?query=1"),
            Some("/_matrix/push/v1/notify")
        );
        assert_eq!(http_uri_path("https://x"), Some(""));
        assert_eq!(
            http_uri_path("host/_matrix/push/v1/notify"),
            Some("host/_matrix/push/v1/notify")
        );
    }

    #[test]
    fn percent_decode_handles_utf8_and_plus() {
        assert_eq!(percent_decode("a%20b"), "a b");
        assert_eq!(percent_decode("%E2%82%AC"), "€");
        assert_eq!(percent_decode("plain"), "plain");
        assert_eq!(percent_decode("a+b"), "a+b");
    }

    #[test]
    fn canonicalise_email_folds_case() {
        assert_eq!(
            canonicalise_email(" Alice@Example.ORG ").as_deref(),
            Some("alice@example.org")
        );
        assert!(canonicalise_email("not-an-email").is_none());
    }
}
