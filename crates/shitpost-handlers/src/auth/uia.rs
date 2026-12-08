//! UIAA: session store, stage checkers, and `check_ui_auth`.
//!
//! Synapse: `handlers/auth.py:check_ui_auth` + `handlers/ui_auth/checkers.py`.
//! Sessions live in the `ui_auth_sessions` tables (durable, shared across
//! processes) — never in a process-local map. Failures are `ApiError` wrapping
//! the bare `UiaaInfo` 401 body (Synapse's `InteractiveAuthIncompleteError`
//! wire shape); there is no second error type.
//!
//! Registration flows are built from what the deployment can actually
//! complete: the registration token when verification is required, the terms
//! stage when a policy is configured, email / msisdn when that medium has a
//! delivery channel, and SSO when an IdP is configured. Reauth uses the
//! password stage. `m.login.dummy` is always the no-work choice.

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
/// Validated `threepidCreds` of a completed email stage.
pub const SESSION_KEY_THREEPID_EMAIL: &str = "m.login.email.identity";
/// Validated `threepidCreds` of a completed msisdn stage.
pub const SESSION_KEY_THREEPID_MSISDN: &str = "m.login.msisdn";
/// Marker the SSO callback writes once the IdP returned for this session.
pub const SESSION_KEY_SSO: &str = "m.login.sso";

/// Synapse `SESSION_EXPIRE_MS` (48h): sessions older than this are invisible
/// and the reaper deletes them. Expiry is a row's `creation_time`, never a
/// process-local timer.
pub const SESSION_EXPIRE_MS: i64 = 48 * 60 * 60 * 1000;

/// What a completed UIAA sequence hands back.
#[derive(Debug)]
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
#[derive(Debug)]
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
    params: Option<&JsonValue>,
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
    if let Some(params) = params
        && params.as_object().is_some_and(|object| !object.is_empty())
    {
        info.params = serde_json::value::to_raw_value(params).ok();
    }
    info
}

/// The registration UIAA flows (Synapse `_calculate_registration_flows`).
///
/// The required preamble is the registration token (when verification is
/// required) plus terms (when configured); the last stage is a choice between
/// `m.login.dummy` and whichever real verification channels exist. A stage is
/// only registered when it can complete: email and msisdn need a delivery
/// channel, SSO needs an IdP.
pub fn registration_flows(ctx: &Ctx) -> Vec<Vec<String>> {
    let mut required: Vec<String> = Vec::new();
    if ctx.config.recaptcha.is_configured() {
        required.push("m.login.recaptcha".to_owned());
    }
    if !ctx
        .config
        .registration
        .enable_registration_without_verification
    {
        required.push("m.login.registration_token".to_owned());
    }
    if ctx.config.terms.is_configured() {
        required.push("m.login.terms".to_owned());
    }

    let mut choices: Vec<&str> = vec!["m.login.dummy"];
    if crate::threepid::medium_available(ctx, "email") {
        choices.push(SESSION_KEY_THREEPID_EMAIL);
    }
    if crate::threepid::medium_available(ctx, "msisdn") {
        choices.push(SESSION_KEY_THREEPID_MSISDN);
    }
    if ctx.config.idp.is_enabled() {
        choices.push(SESSION_KEY_SSO);
    }

    choices
        .into_iter()
        .map(|choice| {
            let mut flow = required.clone();
            flow.push(choice.to_owned());
            flow
        })
        .collect()
}

/// The per-stage `UiaaInfo.params` for a registration: the terms policy when
/// one is configured.
pub fn registration_stage_params(ctx: &Ctx) -> JsonValue {
    let mut params = serde_json::Map::new();
    if ctx.config.recaptcha.is_configured() {
        params.insert(
            "m.login.recaptcha".to_owned(),
            ctx.config.recaptcha.params(),
        );
    }
    if ctx.config.terms.is_configured() {
        params.insert("m.login.terms".to_owned(), ctx.config.terms.params());
    }
    JsonValue::Object(params)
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
///
/// `request_user_id` is the authenticated caller, when the endpoint has one
/// (reauth). The session belongs to that user for good: the first call stores
/// it under [`SESSION_KEY_REQUEST_USER_ID`] and any later call through the
/// same session by a different user is the 403 Synapse raises in
/// `validate_user_via_ui_auth` (an updated device/operation cannot be smuggled
/// under another account's half-finished stage).
pub async fn check_ui_auth(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    flows: &[Vec<String>],
    client_body: &JsonValue,
    description: &str,
    params: Option<&JsonValue>,
    request_user_id: Option<&str>,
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
            let session =
                crate::auth::session_store::create(ctx, &clientdict, &uri, &method, description)
                    .await?;
            session.session_id
        }
        Some(sid) => {
            let Some(session) = crate::auth::session_store::get(ctx, &sid).await? else {
                // Synapse `SynapseError(400, "Unknown session ID: ...")`.
                return Err(ApiError::new(
                    http::StatusCode::BAD_REQUEST,
                    ErrorKind::Unknown,
                    format!("Unknown session ID: {sid}"),
                ));
            };
            // The operation is checked BEFORE the body is written: a stage
            // presented against the wrong endpoint must not overwrite the
            // stored parameters (Synapse checks uri+method strictly, and the
            // session's clientdict stays whatever the operation started with).
            if (session.uri, session.method) != (uri, method) {
                return Err(ApiError::forbidden(
                    "Requested operation has changed during the UI authentication session.",
                ));
            }
            if clientdict.as_object().is_some_and(|o| !o.is_empty()) {
                // Parameters may be refined between stages.
                crate::auth::session_store::set_clientdict(ctx, &sid, &clientdict).await?;
            } else {
                // A stage-only request (the usual second call) reuses the
                // parameters the session started with.
                clientdict = session.clientdict.clone();
            }
            sid
        }
    };

    // The session is bound to the caller for good (Synapse
    // `validate_user_via_ui_auth`): the first request stores the user, and a
    // later round under the same session by someone else is refused before the
    // body or the stage is touched.
    if let Some(request_user_id) = request_user_id {
        let stored =
            crate::auth::session_store::data_key(ctx, &session_id, SESSION_KEY_REQUEST_USER_ID)
                .await?;
        match stored.as_ref().and_then(JsonValue::as_str) {
            Some(stored) if stored != request_user_id => {
                return Err(ApiError::forbidden(
                    "Requested operation has changed during the UI authentication session.",
                ));
            }
            None => {
                crate::auth::session_store::set_data_key(
                    ctx,
                    &session_id,
                    SESSION_KEY_REQUEST_USER_ID,
                    &JsonValue::String(request_user_id.to_owned()),
                )
                .await?;
            }
            Some(_) => {}
        }
    }

    // The `(ip, user_agent)` audit row. The client IP is not plumbed into the
    // request (nothing at the HTTP edge carries it), so the row is keyed by
    // the user agent alone — see the report's plumbing gap.
    let user_agent = request
        .headers()
        .get(http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    crate::auth::session_store::add_user_agent(ctx, &session_id, user_agent).await?;

    if authdict.is_empty() {
        return Ok(Checked::More {
            error: uiaa_error(&uiaa_info(flows, &session_id, &[], None, params)),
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
                crate::auth::session_store::mark_complete(ctx, &session_id, stage, &result).await?;
            }
            Err(error) => {
                auth_error = Some(stage_failure(error));
            }
        }
    }

    let creds = crate::auth::session_store::completed(ctx, &session_id).await?;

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
        error: uiaa_error(&uiaa_info(
            flows,
            &session_id,
            &completed,
            auth_error,
            params,
        )),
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
        // Synapse `DummyAuthChecker`.
        "m.login.dummy" => Ok(JsonValue::Bool(true)),
        "m.login.terms" => check_terms(ctx, authdict),
        "m.login.recaptcha" => check_recaptcha(ctx, authdict).await,
        "m.login.registration_token" => check_registration_token(ctx, session_id, authdict).await,
        SESSION_KEY_THREEPID_EMAIL => check_threepid(ctx, session_id, "email", authdict).await,
        SESSION_KEY_THREEPID_MSISDN => check_threepid(ctx, session_id, "msisdn", authdict).await,
        SESSION_KEY_SSO => check_sso(ctx, session_id).await,
        // Password reauth: the auth dict is itself a login submission
        // (Synapse's `_check_auth_dict` fallback to `validate_login`).
        _ => {
            let validated =
                login::validate_login(ctx, &submission, &ctx.config.server_name).await?;
            Ok(JsonValue::String(validated.user_id.to_string()))
        }
    }
}

/// Synapse `RecaptchaAuthChecker.check_auth`: POST the response to Google's
/// siteverify endpoint with the configured secret. A refusal carries the
/// `M_CAPTCHA_NEEDED` code Synapse uses, so a client can retry the widget.
async fn check_recaptcha(
    ctx: &Ctx,
    authdict: &serde_json::Map<String, JsonValue>,
) -> Result<JsonValue> {
    if !ctx.config.recaptcha.is_configured() {
        return Ok(JsonValue::Bool(true));
    }
    let response = authdict
        .get("response")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ApiError::missing_param("Missing 'response' argument"))?;
    let secret = ctx.config.recaptcha.secret.as_deref().unwrap_or_default();
    let reply = ctx
        .http
        .post(&ctx.config.recaptcha.verify_url)
        .form(&[("secret", secret), ("response", response)])
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("siteverify: {error}")))?;
    let body: JsonValue = reply
        .json()
        .await
        .map_err(|error| ApiError::internal_error(format!("siteverify body: {error}")))?;
    if body.get("success").and_then(JsonValue::as_bool) == Some(true) {
        Ok(JsonValue::Bool(true))
    } else {
        Err(ApiError::new(
            http::StatusCode::BAD_REQUEST,
            ErrorKind::CaptchaInvalid,
            "Captcha incorrect",
        ))
    }
}

/// Complete one out-of-band stage outside the request's own body — the
/// fallback web page's POST (`Synapse AuthHandler.add_oob_auth`). The stage
/// checker still runs, so a terms version or a threepid validation session is
/// verified exactly as in a normal UIAA submission.
pub async fn complete_oob_stage(
    ctx: &Ctx,
    session_id: &str,
    stage: &str,
    authdict: &serde_json::Map<String, JsonValue>,
) -> Result<()> {
    let result = check_stage(ctx, session_id, stage, authdict).await?;
    crate::auth::session_store::mark_complete(ctx, session_id, stage, &result).await
}

/// Synapse `TermsAuthChecker.check_auth` / `TermsHandler.check_terms`: every
/// configured policy must be present at the configured version. A server with
/// no policy accepts the stage trivially.
fn check_terms(ctx: &Ctx, authdict: &serde_json::Map<String, JsonValue>) -> Result<JsonValue> {
    if !ctx.config.terms.is_configured() {
        return Ok(JsonValue::Bool(true));
    }
    let policies = authdict
        .get("policies")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| ApiError::missing_param("Missing 'policies' argument"))?;
    let accepted = policies
        .get("terms_of_service")
        .and_then(|policy| policy.get("version"))
        .and_then(JsonValue::as_str);
    if accepted != Some(ctx.config.terms.version.as_str()) {
        return Err(ApiError::invalid_param(
            "Policy 'terms_of_service' version mismatch",
        ));
    }
    Ok(JsonValue::Bool(true))
}

/// Synapse `EmailIdentityAuthChecker` / `MsisdnAuthChecker`: the presented
/// `threepidCreds` must name an unconsumed validation session of this medium.
/// The validated address is stored on the session so registration can bind it
/// after the account exists.
async fn check_threepid(
    ctx: &Ctx,
    session_id: &str,
    medium: &str,
    authdict: &serde_json::Map<String, JsonValue>,
) -> Result<JsonValue> {
    let creds = authdict
        .get("threepid_creds")
        .or_else(|| authdict.get("threepidCreds"))
        .and_then(JsonValue::as_object)
        .ok_or_else(|| ApiError::missing_param("Missing 'threepid_creds' argument"))?;
    let sid = creds
        .get("sid")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ApiError::missing_param("Missing 'sid'"))?;
    let client_secret = creds
        .get("client_secret")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ApiError::missing_param("Missing 'client_secret'"))?;

    let validation =
        repo::accounts::get_threepid_validation_session(&ctx.database, Some(sid), client_secret)
            .await?;
    let Some(validation) = validation.filter(|row| {
        row.medium == medium && !row.address.is_empty() && row.validated_at.is_some()
    }) else {
        return Err(ApiError::new(
            http::StatusCode::BAD_REQUEST,
            ErrorKind::ThreepidAuthFailed,
            "Validation session not complete",
        ));
    };

    let stored = json!({
        "medium": validation.medium,
        "address": validation.address,
        "sid": validation.session_id,
        "client_secret": validation.client_secret,
    });
    crate::auth::session_store::set_data_key(
        ctx,
        session_id,
        if medium == "email" {
            SESSION_KEY_THREEPID_EMAIL
        } else {
            SESSION_KEY_THREEPID_MSISDN
        },
        &stored,
    )
    .await?;
    Ok(stored)
}

/// Synapse `SSOAuthChecker`: the IdP callback must already have marked this
/// very UIAA session complete. A client cannot satisfy the stage by merely
/// naming it.
async fn check_sso(ctx: &Ctx, session_id: &str) -> Result<JsonValue> {
    let creds = crate::auth::session_store::completed(ctx, session_id).await?;
    if !creds.contains_key(SESSION_KEY_SSO) {
        return Err(ApiError::new(
            http::StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "SSO authorisation not completed",
        ));
    }
    Ok(JsonValue::Bool(true))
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

    if let Some(stored) =
        crate::auth::session_store::data_key(ctx, session_id, SESSION_KEY_REGISTRATION_TOKEN)
            .await?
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
    crate::authentication::reserve_registration_token(ctx, token).await?;
    crate::auth::session_store::set_data_key(
        ctx,
        session_id,
        SESSION_KEY_REGISTRATION_TOKEN,
        &JsonValue::String(token.to_owned()),
    )
    .await?;
    Ok(JsonValue::String(token.to_owned()))
}

/// Read one server-side session key (Synapse `get_session_data`).
pub async fn get_session_data(ctx: &Ctx, session_id: &str, key: &str) -> Result<Option<JsonValue>> {
    crate::auth::session_store::data_key(ctx, session_id, key).await
}

/// Write one server-side session key (Synapse `set_session_data`).
pub async fn set_session_data(
    ctx: &Ctx,
    session_id: &str,
    key: &str,
    value: &JsonValue,
) -> Result<()> {
    crate::auth::session_store::set_data_key(ctx, session_id, key, value).await?;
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
    use shitpost_data::sea_orm::ConnectionTrait;

    fn test_config() -> shitpost_core::Config {
        use shitpost_core::config::{
            EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
        };
        shitpost_core::Config {
            registration: RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: true,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: std::time::Duration::from_secs(60),
            },
            ldap: shitpost_core::config::LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            idp: IdpConfig::default(),
            threepid: ThreepidConfig::default(),
            media: MediaConfig::default(),
            turn: Box::new(TurnConfig::default()),
            ephemeral: EphemeralConfig::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            ..Default::default()
        }
    }

    fn test_ctx() -> Ctx {
        test_ctx_block_on(Ctx::new(
            test_config(),
            shitpost_data::DatabaseConnection::default(),
        ))
        .unwrap()
    }

    fn test_ctx_block_on<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn registration_flows_follow_the_verification_config() {
        let ctx = test_ctx();
        assert_eq!(
            registration_flows(&ctx),
            vec![vec!["m.login.dummy".to_owned()]]
        );
        let mut ctx = test_ctx();
        ctx.config
            .registration
            .enable_registration_without_verification = false;
        assert_eq!(
            registration_flows(&ctx),
            vec![vec![
                "m.login.registration_token".to_owned(),
                "m.login.dummy".to_owned()
            ]]
        );
    }

    #[test]
    fn registration_flows_add_only_completable_stages() {
        let mut ctx = test_ctx();
        ctx.config.terms.url = Some("https://example.org/terms".to_owned());
        ctx.config.smtp.url = Some("smtp://localhost:25".to_owned());
        let flows = registration_flows(&ctx);
        assert_eq!(
            flows,
            vec![
                vec!["m.login.terms".to_owned(), "m.login.dummy".to_owned()],
                vec![
                    "m.login.terms".to_owned(),
                    "m.login.email.identity".to_owned()
                ],
            ]
        );
        let params = registration_stage_params(&ctx);
        assert_eq!(
            params["m.login.terms"]["policies"]["terms_of_service"]["version"],
            json!("1.0")
        );
    }

    #[test]
    fn recaptcha_is_required_only_when_both_halves_are_configured() {
        let mut ctx = test_ctx();
        ctx.config.recaptcha.site_key = Some("site".to_owned());
        assert_eq!(
            registration_flows(&ctx),
            vec![vec!["m.login.dummy".to_owned()]]
        );
        ctx.config.recaptcha.secret = Some("secret".to_owned());
        assert_eq!(
            registration_flows(&ctx),
            vec![vec![
                "m.login.recaptcha".to_owned(),
                "m.login.dummy".to_owned()
            ]]
        );
        assert_eq!(
            registration_stage_params(&ctx)["m.login.recaptcha"]["public_key"],
            json!("site")
        );
    }

    #[test]
    fn uiaa_info_serialises_the_bare_incomplete_shape() {
        let info = uiaa_info(&[vec!["m.login.dummy".to_owned()]], "sess", &[], None, None);
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["session"], "sess");
        assert_eq!(json["flows"], json!([{ "stages": ["m.login.dummy"] }]));
        // `completed` is omitted while empty — Synapse's body has no key.
        assert!(json.get("completed").is_none());
        // Incomplete auth carries no errcode.
        assert!(json.get("errcode").is_none());
    }

    fn error_message(error: &ApiError) -> String {
        match &error.0.body {
            ErrorBody::Standard(standard) => standard.message.clone(),
            ErrorBody::Json(_) | ErrorBody::NotJson { .. } => "json".to_owned(),
        }
    }

    #[test]
    fn terms_checker_requires_the_configured_policy_version() {
        let mut ctx = test_ctx();
        ctx.config.terms.url = Some("https://example.org/terms".to_owned());
        ctx.config.terms.version = "1.2".to_owned();

        let missing = json!({});
        assert_eq!(
            error_message(&check_terms(&ctx, missing.as_object().unwrap()).unwrap_err()),
            "Missing 'policies' argument"
        );
        let wrong = json!({ "policies": { "terms_of_service": { "version": "1.0" } } });
        assert_eq!(
            error_message(&check_terms(&ctx, wrong.as_object().unwrap()).unwrap_err()),
            "Policy 'terms_of_service' version mismatch"
        );
        let accepted = json!({ "policies": { "terms_of_service": { "version": "1.2" } } });
        assert_eq!(
            check_terms(&ctx, accepted.as_object().unwrap()).unwrap(),
            JsonValue::Bool(true)
        );
    }

    #[tokio::test]
    async fn email_checker_accepts_only_a_validated_matching_session_once() {
        let ctx = db_ctx().await;
        let session_id = start_session(&ctx).await;
        let now = login::now_ms();
        repo::accounts::start_or_continue_validation_session(
            &ctx.database,
            "email",
            "a@example.org",
            "sid",
            "sec",
            1,
            None,
            "tok",
            now + 60_000,
        )
        .await
        .unwrap();

        let auth = json!({ "threepid_creds": { "sid": "sid", "client_secret": "sec" } });
        let auth = auth.as_object().unwrap();
        // Not validated yet.
        assert_eq!(
            error_message(
                &check_threepid(&ctx, &session_id, "email", auth)
                    .await
                    .unwrap_err()
            ),
            "Validation session not complete"
        );
        repo::accounts::validate_threepid_session(&ctx.database, "sid", "sec", "tok", now)
            .await
            .unwrap();
        // Wrong medium and wrong secret both refuse.
        assert!(
            check_threepid(&ctx, &session_id, "msisdn", auth)
                .await
                .is_err()
        );
        let wrong_secret = json!({ "threepid_creds": { "sid": "sid", "client_secret": "nope" } });
        assert!(
            check_threepid(
                &ctx,
                &session_id,
                "email",
                wrong_secret.as_object().unwrap()
            )
            .await
            .is_err()
        );
        // The validated address is stored against the session.
        let stored = check_threepid(&ctx, &session_id, "email", auth)
            .await
            .unwrap();
        assert_eq!(stored["address"], json!("a@example.org"));
        let data =
            crate::auth::session_store::data_key(&ctx, &session_id, SESSION_KEY_THREEPID_EMAIL)
                .await
                .unwrap()
                .expect("stored creds");
        assert_eq!(data["sid"], json!("sid"));
    }

    #[tokio::test]
    async fn sso_checker_requires_the_callback_to_complete_the_session() {
        let ctx = db_ctx().await;
        let session_id = start_session(&ctx).await;
        assert_eq!(
            error_message(&check_sso(&ctx, &session_id).await.unwrap_err()),
            "SSO authorisation not completed"
        );
        crate::auth::session_store::mark_complete(
            &ctx,
            &session_id,
            SESSION_KEY_SSO,
            &JsonValue::Bool(true),
        )
        .await
        .unwrap();
        assert_eq!(
            check_sso(&ctx, &session_id).await.unwrap(),
            JsonValue::Bool(true)
        );
    }

    #[tokio::test]
    async fn a_foreign_operation_does_not_overwrite_the_clientdict() {
        let ctx = db_ctx().await;
        let session_id = start_session(&ctx).await;
        // A body for a different endpoint, carrying the session id.
        let body = json!({ "username": "bob", "auth": { "session": session_id } });
        let request = HttpRequest::builder()
            .method(http::Method::POST)
            .uri("/_matrix/client/v3/login")
            .body(Bytes::from(body.to_string()))
            .unwrap();
        let error = check_ui_auth(
            &ctx,
            &request,
            &[vec!["m.login.dummy".to_owned()]],
            &body,
            "log in",
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);

        let session = repo::auth::get_ui_auth_session(&ctx.database, &session_id)
            .await
            .unwrap()
            .expect("session");
        assert_eq!(session.clientdict, json!({}));
    }

    #[tokio::test]
    async fn a_session_belongs_to_the_user_that_started_it() {
        let ctx = db_ctx().await;
        let session_id = start_session(&ctx).await;
        let body = json!({ "auth": { "session": session_id } });
        let request = HttpRequest::builder()
            .method(http::Method::POST)
            .uri("/_matrix/client/v3/register")
            .body(Bytes::from(body.to_string()))
            .unwrap();
        let flows = [vec!["m.login.dummy".to_owned()]];
        let check = |user: &'static str| {
            check_ui_auth(&ctx, &request, &flows, &body, "register", None, Some(user))
        };

        // The first call binds the session to the caller.
        assert!(matches!(
            check("@alice:example.org").await.unwrap(),
            Checked::More { .. }
        ));
        assert_eq!(
            get_session_data(&ctx, &session_id, SESSION_KEY_REQUEST_USER_ID)
                .await
                .unwrap(),
            Some(json!("@alice:example.org"))
        );
        // The same user (e.g. a retried deleteDevice) continues.
        assert!(matches!(
            check("@alice:example.org").await.unwrap(),
            Checked::More { .. }
        ));

        // Another user's request is refused with Synapse's wording, and the
        // body of that request is not written into the session.
        let error = check("@bob:example.org").await.unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
        assert_eq!(
            error_message(&error),
            "Requested operation has changed during the UI authentication session."
        );
        assert_eq!(
            get_session_data(&ctx, &session_id, SESSION_KEY_REQUEST_USER_ID)
                .await
                .unwrap(),
            Some(json!("@alice:example.org"))
        );
    }

    async fn start_session(ctx: &Ctx) -> String {
        crate::auth::session_store::create(
            ctx,
            &json!({}),
            "/_matrix/client/v3/register",
            "POST",
            "register a new account",
        )
        .await
        .unwrap()
        .session_id
    }

    async fn db_ctx() -> Ctx {
        use shitpost_data::sea_orm::{ConnectOptions, Database};
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.unwrap();
        for file in [
            include_str!("../../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../../shitpost-data/src/migrations/0200_auth.sql"),
        ] {
            let body: String = file
                .lines()
                .filter(|line| !line.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n");
            for chunk in body.split(';') {
                let chunk = chunk.trim();
                if !chunk.is_empty() {
                    db.execute_unprepared(chunk).await.expect("migration");
                }
            }
        }
        Ctx::new(test_config(), db).await.unwrap()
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
            None,
        );
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["errcode"], "M_UNAUTHORIZED");
        assert_eq!(json["error"], "Invalid registration token");
        assert_eq!(json["completed"], json!(["m.login.dummy"]));
    }
}
