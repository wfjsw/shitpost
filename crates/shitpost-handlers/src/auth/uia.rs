//! UIAA: session store, stage checkers, and `check_ui_auth`.
//!
//! Synapse: `handlers/auth.py:check_ui_auth` + `handlers/ui_auth/checkers.py`.
//! Sessions live in the `ui_auth_sessions` tables (durable, shared across
//! processes) — never in a process-local map. Failures are `ApiError` wrapping
//! the bare `UiaaInfo` 401 body (Synapse's `InteractiveAuthIncompleteError`
//! wire shape); there is no second error type.
//!
//! The stages we implement are exactly the ones `docs/design/RESOLVED.md`
//! pins: `m.login.dummy`, `m.login.password` (reauth), and
//! `m.login.registration_token`. Recaptcha / terms / email / msisdn / SSO
//! stages need providers this server does not have and are never advertised.

use std::collections::HashMap;

use bytes::Bytes;
use http::Request as HttpRequest;
use ruma::api::client::uiaa::{AuthFlow, AuthType, UiaaInfo};
use ruma::api::error::{Error as RumaError, ErrorBody, ErrorKind, StandardErrorBody};
use serde_json::{Value as JsonValue, json};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;

use super::login;
use crate::Ctx;

/// Synapse `UIAuthSessionDataConstants` — the server-side session keys.
pub const SESSION_KEY_PASSWORD_HASH: &str = "password_hash";
pub const SESSION_KEY_REGISTERED_USER_ID: &str = "registered_user_id";
pub const SESSION_KEY_REQUEST_USER_ID: &str = "request_user_id";
pub const SESSION_KEY_REGISTRATION_TOKEN: &str = "m.login.registration_token";

/// Synapse `SESSION_EXPIRE_MS` (48h): sessions older than this are invisible
/// and the reaper deletes them. Expiry is a row's `creation_time`, never a
/// process-local timer.
pub const SESSION_EXPIRE_MS: i64 = 48 * 60 * 60 * 1000;

/// What a completed UIAA sequence hands back.
pub struct UiAuthOutcome {
    pub session_id: String,
    /// `stage type -> stage result`, straight from `ui_auth_sessions_credentials`.
    pub creds: HashMap<String, JsonValue>,
    /// The `clientdict` the session settled on: the request's parameters, or
    /// the ones remembered from an earlier stage when this request carried
    /// none (Synapse `check_ui_auth`'s `params`).
    pub clientdict: JsonValue,
}

/// The two answers [`check_ui_auth`] can give that are not a hard failure.
///
/// Synapse signals the incomplete case with `InteractiveAuthIncompleteError`,
/// whose `session_id` the register servlet needs in order to stash the
/// password hash against the session before returning the 401. `More` is that
/// shape: the caller does its bookkeeping and then returns `error`.
pub enum Checked {
    Done(UiAuthOutcome),
    More { session_id: String, error: ApiError },
}

/// Build the `401` whose body is a bare `UiaaInfo` — Synapse's
/// incomplete-authentication body, plus the failed-stage `errcode`/`error`
/// fields when a stage was attempted and refused.
///
/// ruma 0.20's `ErrorKind::Unauthorized` is a unit variant, so the payload
/// rides in `ErrorBody::Json`, which is the same bytes Synapse sends.
pub fn uiaa_error(info: &UiaaInfo) -> ApiError {
    // `UiaaInfo` is plain serde; serialising it cannot fail.
    let body = serde_json::to_value(info).expect("UiaaInfo serialises");
    ApiError(RumaError::new(
        http::StatusCode::UNAUTHORIZED,
        ErrorBody::Json(body),
    ))
}

/// Assemble the `UiaaInfo` for a session mid-flow.
///
/// `flows` is the same single-stage-per-flow list Synapse's
/// `_calculate_registration_flows` produces.
pub fn uiaa_info(
    flows: &[Vec<String>],
    session_id: &str,
    completed: &[String],
    auth_error: Option<StandardErrorBody>,
) -> UiaaInfo {
    let flows: Vec<AuthFlow> = flows
        .iter()
        .map(|flow| {
            serde_json::from_value(json!({
                "stages": flow.iter().map(|stage| stage.as_str()).collect::<Vec<_>>(),
            }))
            .expect("AuthFlow deserialises from its own JSON shape")
        })
        .collect();
    let mut info = UiaaInfo::new(flows);
    info.session = Some(session_id.to_owned());
    info.completed = completed
        .iter()
        .map(|stage| AuthType::from(stage.as_str()))
        .collect();
    info.auth_error = auth_error.map(Box::new);
    info
}

/// The registration UIAA flows (Synapse `_calculate_registration_flows`
/// reduced to the stages this server offers).
///
/// `m.login.dummy` alone when registration needs no verification. Otherwise
/// the registration-token stage is required as well (Synapse
/// `registration_requires_token` prepends the stage to every flow).
pub fn registration_flows(enable_registration_without_verification: bool) -> Vec<Vec<String>> {
    if enable_registration_without_verification {
        vec![vec!["m.login.dummy".to_owned()]]
    } else {
        vec![vec![
            "m.login.registration_token".to_owned(),
            "m.login.dummy".to_owned(),
        ]]
    }
}

/// Verify the UIAA stages a request has satisfied so far, extending the
/// durable session as stages complete.
///
/// Returns [`Checked::Done`] when some configured flow is fully covered, or
/// [`Checked::More`] carrying the `UiaaInfo` 401 that describes what is still
/// missing. Raised UIAA errors are NOT cached in the txnId cache (Synapse
/// `HttpTransactionCache` semantics).
///
/// `client_body` is the request body with `auth` still in it (Synapse pops
/// `auth` into `authdict` and persists the rest as `clientdict`).
pub async fn check_ui_auth(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    flows: &[Vec<String>],
    client_body: &JsonValue,
    description: &str,
) -> Result<Checked> {
    let authdict = client_body
        .get("auth")
        .and_then(JsonValue::as_object)
        .cloned()
        .unwrap_or_default();
    let session_hint = authdict
        .get("session")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    // Synapse persists the body minus `auth` as `clientdict`.
    let mut clientdict = client_body.clone();
    if let Some(object) = clientdict.as_object_mut() {
        object.remove("auth");
    }

    let uri = request.uri().path().to_owned();
    let method = request.method().as_str().to_owned();

    let session_id = match session_hint {
        None => {
            let session = repo::auth::create_ui_auth_session(
                &ctx.database,
                &clientdict,
                &uri,
                &method,
                description,
            )
            .await
            .map_err(login::db_err)?;
            session.session_id
        }
        Some(sid) => {
            let Some(session) = repo::auth::get_ui_auth_session(&ctx.database, &sid)
                .await
                .map_err(login::db_err)?
            else {
                // Synapse `SynapseError(400, "Unknown session ID: ...")`.
                return Err(ApiError::new(
                    http::StatusCode::BAD_REQUEST,
                    ErrorKind::Unknown,
                    format!("Unknown session ID: {sid}"),
                ));
            };
            // Synapse `SESSION_EXPIRE_MS` (handlers/auth.py:195): a session
            // older than 48h is invisible here as well as being reaped, so an
            // abandoned session cannot complete UIAA later.
            if session.creation_time <= login::now_ms() - SESSION_EXPIRE_MS {
                return Err(ApiError::new(
                    http::StatusCode::BAD_REQUEST,
                    ErrorKind::Unknown,
                    format!("Unknown session ID: {sid}"),
                ));
            }
            if clientdict.as_object().is_some_and(|o| !o.is_empty()) {
                // Parameters may be refined between stages; the operation
                // itself must not change (Synapse checks uri+method strictly
                // and only warns about the client dict).
                repo::auth::set_ui_auth_clientdict(&ctx.database, &sid, &clientdict)
                    .await
                    .map_err(login::db_err)?;
            } else {
                // A stage-only request (the usual second call) reuses the
                // parameters the session started with.
                clientdict = session.clientdict.clone();
            }
            if (session.uri, session.method) != (uri, method) {
                return Err(ApiError::forbidden(
                    "Requested operation has changed during the UI authentication session.",
                ));
            }
            sid
        }
    };

    // The `(ip, user_agent)` audit row. The client IP is not plumbed into the
    // request (nothing at the HTTP edge carries it), so the row is keyed by
    // the user agent alone — see the report's plumbing gap.
    let user_agent = request
        .headers()
        .get(http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    repo::auth::add_user_agent_ip_to_ui_auth_session(&ctx.database, &session_id, "", user_agent)
        .await
        .map_err(login::db_err)?;

    if authdict.is_empty() {
        return Ok(Checked::More {
            error: uiaa_error(&uiaa_info(flows, &session_id, &[], None)),
            session_id,
        });
    }

    // Present a stage: run its checker. A refused stage merges its error into
    // the 401 body so the client can see why and try again (Synapse's
    // `errordict`).
    let mut auth_error = None;
    if let Some(stage) = authdict.get("type").and_then(JsonValue::as_str) {
        match check_stage(ctx, &session_id, stage, &authdict).await {
            Ok(result) => {
                repo::auth::mark_ui_auth_stage_complete(&ctx.database, &session_id, stage, &result)
                    .await
                    .map_err(login::db_err)?;
            }
            Err(error) => {
                auth_error = Some(stage_failure(error));
            }
        }
    }

    let creds = repo::auth::get_completed_ui_auth_stages(&ctx.database, &session_id)
        .await
        .map_err(login::db_err)?;

    for flow in flows {
        if flow.iter().all(|stage| creds.contains_key(stage)) {
            return Ok(Checked::Done(UiAuthOutcome {
                session_id,
                creds,
                clientdict,
            }));
        }
    }

    let mut completed: Vec<String> = creds.keys().cloned().collect();
    completed.sort();
    Ok(Checked::More {
        error: uiaa_error(&uiaa_info(flows, &session_id, &completed, auth_error)),
        session_id,
    })
}

/// The `errcode`/`error` pair Synapse merges into the 401 body when a stage
/// fails. The stage's own errcode is what the merge keeps: a `401` failure
/// stays `M_UNAUTHORIZED`, a bad parameter stays `M_INVALID_PARAM`.
fn stage_failure(error: ApiError) -> StandardErrorBody {
    let ApiError(inner) = error;
    match inner.body {
        ErrorBody::Standard(standard) => standard,
        ErrorBody::Json(_) | ErrorBody::NotJson { .. } => {
            StandardErrorBody::new(ErrorKind::Unknown, inner.status_code.to_string())
        }
    }
}

/// Dispatch one presented stage to its checker (Synapse `_check_auth_dict`).
///
/// The return value becomes the stage's stored result: the canonical user id
/// for a password reauth, the token string for a registration token, `true`
/// for dummy.
async fn check_stage(
    ctx: &Ctx,
    session_id: &str,
    stage: &str,
    authdict: &serde_json::Map<String, JsonValue>,
) -> Result<JsonValue> {
    let submission = JsonValue::Object(authdict.clone());
    match stage {
        // Synapse `DummyAuthChecker` / `TermsAuthChecker`: always accept. We
        // only advertise dummy; terms is accepted if presented because its
        // checker is the same trivially-true stage.
        "m.login.dummy" | "m.login.terms" => Ok(JsonValue::Bool(true)),
        "m.login.registration_token" => check_registration_token(ctx, session_id, authdict).await,
        // Password reauth: the auth dict is itself a login submission
        // (Synapse's `_check_auth_dict` fallback to `validate_login`).
        _ => {
            let validated =
                login::validate_login(ctx, &submission, &ctx.config.server_name).await?;
            Ok(JsonValue::String(validated.user_id.to_string()))
        }
    }
}

/// Synapse `RegistrationTokenAuthChecker`.
///
/// The token is claimed once per session: `pending` is incremented at the
/// first successful stage and the token is remembered in the session's
/// serverdict so a repeat of the same stage cannot spend a second use and a
/// *different* token is refused.
async fn check_registration_token(
    ctx: &Ctx,
    session_id: &str,
    authdict: &serde_json::Map<String, JsonValue>,
) -> Result<JsonValue> {
    let token = authdict
        .get("token")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ApiError::missing_param("Missing registration token"))?;

    if let Some(stored) = repo::auth::get_ui_auth_session_data_key(
        &ctx.database,
        session_id,
        SESSION_KEY_REGISTRATION_TOKEN,
    )
    .await
    .map_err(login::db_err)?
    {
        let stored = stored.as_str().unwrap_or_default();
        if stored != token {
            return Err(ApiError::invalid_param("Registration token has changed"));
        }
        return Ok(JsonValue::String(token.to_owned()));
    }

    if !repo::accounts::registration_token_is_valid(&ctx.database, token).await? {
        return Err(ApiError::new(
            http::StatusCode::UNAUTHORIZED,
            ErrorKind::Unauthorized,
            "Invalid registration token",
        ));
    }

    // Claim a use now so a concurrent registration cannot spend it first;
    // `use_registration_token` converts the claim when the account is created.
    repo::accounts::set_registration_token_pending(&ctx.database, token).await?;
    repo::auth::set_ui_auth_session_data_key(
        &ctx.database,
        session_id,
        SESSION_KEY_REGISTRATION_TOKEN,
        &JsonValue::String(token.to_owned()),
    )
    .await
    .map_err(login::db_err)?;
    Ok(JsonValue::String(token.to_owned()))
}

/// Read one server-side session key (Synapse `get_session_data`).
pub async fn get_session_data(ctx: &Ctx, session_id: &str, key: &str) -> Result<Option<JsonValue>> {
    repo::auth::get_ui_auth_session_data_key(&ctx.database, session_id, key)
        .await
        .map_err(login::db_err)
}

/// Write one server-side session key (Synapse `set_session_data`).
pub async fn set_session_data(
    ctx: &Ctx,
    session_id: &str,
    key: &str,
    value: &JsonValue,
) -> Result<()> {
    repo::auth::set_ui_auth_session_data_key(&ctx.database, session_id, key, value)
        .await
        .map_err(login::db_err)?;
    Ok(())
}

/// [`set_session_data`] inside the caller's transaction.
///
/// Registration stores `registered_user_id` in the same transaction as the
/// users/profile rows, so a crash cannot leave a created account that the
/// UIAA session does not know about (a retry would then try to register the
/// same localpart again and die on `M_USER_IN_USE`).
pub async fn set_session_data_in_txn(
    txn: &shitpost_data::sea_orm::DatabaseTransaction,
    session_id: &str,
    key: &str,
    value: &JsonValue,
) -> Result<()> {
    repo::auth::set_ui_auth_session_data_key(txn, session_id, key, value)
        .await
        .map_err(login::db_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_flows_follow_the_verification_config() {
        assert_eq!(
            registration_flows(true),
            vec![vec!["m.login.dummy".to_owned()]]
        );
        assert_eq!(
            registration_flows(false),
            vec![vec![
                "m.login.registration_token".to_owned(),
                "m.login.dummy".to_owned()
            ]]
        );
    }

    #[test]
    fn uiaa_info_serialises_the_bare_incomplete_shape() {
        let info = uiaa_info(&[vec!["m.login.dummy".to_owned()]], "sess", &[], None);
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["session"], "sess");
        assert_eq!(json["flows"], json!([{ "stages": ["m.login.dummy"] }]));
        // `completed` is omitted while empty — Synapse's body has no key.
        assert!(json.get("completed").is_none());
        // Incomplete auth carries no errcode.
        assert!(json.get("errcode").is_none());
    }

    #[test]
    fn a_failed_stage_merges_errcode_and_error() {
        let failure = stage_failure(ApiError::new(
            http::StatusCode::UNAUTHORIZED,
            ErrorKind::Unauthorized,
            "Invalid registration token",
        ));
        let info = uiaa_info(
            &[vec!["m.login.dummy".to_owned()]],
            "sess",
            &["m.login.dummy".to_owned()],
            Some(failure),
        );
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["errcode"], "M_UNAUTHORIZED");
        assert_eq!(json["error"], "Invalid registration token");
        assert_eq!(json["completed"], json!(["m.login.dummy"]));
    }
}
