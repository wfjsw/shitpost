//! `GET`/`POST /auth/{stagetype}/fallback/web` — the out-of-band UIAA page.
//!
//! Synapse: `rest/client/auth.py:AuthRestServlet` + `handlers/auth.py`
//! `add_oob_auth`. A client that cannot render a stage opens this page with
//! the session id; the page completes the stage against that same durable UIA
//! session and redirects back. Supported stages are the ones this tree's
//! handlers can complete without a client: `m.login.dummy`,
//! `m.login.terms`, `m.login.email.identity`, `m.login.msisdn` and
//! `m.login.recaptcha` (while configured).

use axum::response::Response;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode, header};
use serde_json::{Map, Value, json};
use shitpost_core::{ApiError, Result};

use crate::Ctx;
use crate::auth::uia;

#[cfg(test)]
const CONTENT_TYPE_FORM: &str = "application/x-www-form-urlencoded";

fn html(status: StatusCode, body: String) -> Result<Response> {
    http::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(axum::body::Body::from(body))
        .map_err(|error| ApiError::internal_error(error.to_string()))
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.chars() {
        match byte {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn form_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hex = &value[index + 1..index + 3];
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    Err(_) => {
                        out.push(b'%');
                        index += 1;
                    }
                }
            }
            other => {
                out.push(other);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// First value of a URL-encoded pair list (`query` or form body).
fn param(pairs: &str, key: &str) -> Option<String> {
    pairs.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        (form_decode(name) == key).then(|| form_decode(value))
    })
}

fn require(pairs: &str, key: &str) -> Result<String> {
    param(pairs, key)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ApiError::missing_param(format!("Missing '{key}' argument")))
}

/// The redirect target, validated as something a browser can follow: an
/// absolute `http(s)` URL with an authority. The `://` test alone lets
/// `javascript://example.org/%0Aalert(1)` through, which the browser runs as
/// script instead of visiting.
fn redirect_url(pairs: &str) -> Result<String> {
    let url = param(pairs, "redirect_url")
        .or_else(|| param(pairs, "redirectUrl"))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ApiError::missing_param("Missing 'redirect_url' argument"))?;
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(ApiError::invalid_param("Invalid 'redirect_url' argument"));
    };
    let has_host = !rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .is_empty();
    if !matches!(scheme, "http" | "https") || !has_host {
        return Err(ApiError::invalid_param("Invalid 'redirect_url' argument"));
    }
    Ok(url)
}

/// Reject an unknown/disabled stage with Synapse's 404 wording.
fn ensure_stage(ctx: &Ctx, stage: &str) -> Result<()> {
    let known = matches!(
        stage,
        "m.login.dummy"
            | "m.login.terms"
            | uia::SESSION_KEY_THREEPID_EMAIL
            | uia::SESSION_KEY_THREEPID_MSISDN
            | "m.login.recaptcha"
    );
    if !known {
        return Err(ApiError::not_found("Unknown auth stage type"));
    }
    if stage == "m.login.recaptcha" && !ctx.config.recaptcha.is_configured() {
        return Err(ApiError::not_found("Unknown auth stage type"));
    }
    Ok(())
}

async fn ensure_session(ctx: &Ctx, session: &str) -> Result<()> {
    if crate::auth::session_store::get(ctx, session)
        .await?
        .is_none()
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ruma::api::error::ErrorKind::Unknown,
            format!("Unknown session ID: {session}"),
        ));
    }
    Ok(())
}

fn hidden(session: &str, redirect: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"session\" value=\"{}\">\
         <input type=\"hidden\" name=\"redirect_url\" value=\"{}\">",
        escape(session),
        escape(redirect)
    )
}

/// `GET`: the stage's form. The session and redirect target ride as hidden
/// fields so the POST needs no other state.
pub async fn get(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let query = request.uri().query().unwrap_or_default();
    let stage = request
        .uri()
        .path()
        .split('/')
        .nth_back(2)
        .unwrap_or_default()
        .to_owned();
    ensure_stage(ctx, &stage)?;
    let session = require(query, "session")?;
    ensure_session(ctx, &session).await?;
    let redirect = redirect_url(query)?;
    let fields = hidden(&session, &redirect);

    let body = match stage.as_str() {
        "m.login.dummy" => format!(
            "<p>Confirm to continue.</p><form method=\"post\">{fields}\
             <button type=\"submit\">Continue</button></form>"
        ),
        "m.login.terms" => {
            let policy = ctx.config.terms.params();
            let name = policy["policies"]["terms_of_service"]["en"]["name"]
                .as_str()
                .unwrap_or("Terms of Service");
            let url = policy["policies"]["terms_of_service"]["en"]["url"]
                .as_str()
                .unwrap_or_default();
            format!(
                "<p>You must accept the <a href=\"{}\">{}</a> to continue.</p>\
                 <form method=\"post\">{fields}\
                 <label><input type=\"checkbox\" name=\"accept\" value=\"1\" required> Accept</label>\
                 <button type=\"submit\">Continue</button></form>",
                escape(url),
                escape(name)
            )
        }
        uia::SESSION_KEY_THREEPID_EMAIL | uia::SESSION_KEY_THREEPID_MSISDN => {
            let medium = if stage == uia::SESSION_KEY_THREEPID_EMAIL {
                "email"
            } else {
                "msisdn"
            };
            format!(
                "<p>Enter the <code>sid</code> and <code>client_secret</code> from the \
                 validation message.</p><form method=\"post\">{fields}\
                 <label>sid <input name=\"sid\" required></label>\
                 <label>client_secret <input name=\"client_secret\" required></label>\
                 <button type=\"submit\">Continue</button></form>\
                 <p>{medium}</p>"
            )
        }
        "m.login.recaptcha" => {
            let site_key = ctx.config.recaptcha.site_key.as_deref().unwrap_or_default();
            format!(
                "<script src=\"https://www.google.com/recaptcha/api.js\" async defer></script>\
                 <form method=\"post\">{fields}\
                 <div class=\"g-recaptcha\" data-sitekey=\"{}\"></div>\
                 <button type=\"submit\">Continue</button></form>",
                escape(site_key)
            )
        }
        _ => unreachable!("ensure_stage checked the stage"),
    };

    let page = format!(
        "<!doctype html><meta charset=\"utf-8\"><title>Authenticate</title>\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">{body}"
    );
    html(StatusCode::OK, page)
}

/// `POST`: run the stage's checker against the session, then redirect back.
pub async fn post(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let stage = request
        .uri()
        .path()
        .split('/')
        .nth_back(2)
        .unwrap_or_default()
        .to_owned();
    ensure_stage(ctx, &stage)?;
    let body = axum::body::to_bytes(request.into_body().into(), 1 << 20)
        .await
        .map_err(|error| ApiError::bad_json(format!("cannot read request body: {error}")))?;
    let form = String::from_utf8_lossy(&body);
    let session = require(&form, "session")?;
    ensure_session(ctx, &session).await?;
    let redirect = redirect_url(&form)?;

    let mut authdict = Map::new();
    authdict.insert("type".to_owned(), Value::String(stage.clone()));
    match stage.as_str() {
        "m.login.dummy" => {}
        "m.login.terms" => {
            if param(&form, "accept").is_none() {
                return Err(ApiError::missing_param("Policy not accepted"));
            }
            let version = ctx.config.terms.version.clone();
            authdict.insert(
                "policies".to_owned(),
                json!({ "terms_of_service": { "version": version } }),
            );
        }
        uia::SESSION_KEY_THREEPID_EMAIL | uia::SESSION_KEY_THREEPID_MSISDN => {
            authdict.insert(
                "threepid_creds".to_owned(),
                json!({
                    "sid": require(&form, "sid")?,
                    "client_secret": require(&form, "client_secret")?,
                }),
            );
        }
        "m.login.recaptcha" => {
            authdict.insert(
                "response".to_owned(),
                Value::String(require(&form, "response")?),
            );
        }
        _ => unreachable!("ensure_stage checked the stage"),
    }

    uia::complete_oob_stage(ctx, &session, &stage, &authdict).await?;

    http::Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, redirect)
        .body(axum::body::Body::empty())
        .map_err(|error| ApiError::internal_error(error.to_string()))
}

/// One entry point for the axum route: dispatch on the method.
pub async fn handle(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    if request.method() == http::Method::POST {
        post(ctx, request).await
    } else {
        get(ctx, request).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{extract::State, routing};
    use serde_json::json;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};
    use tokio::net::TcpListener;

    use super::*;

    fn split_sql(sql: &str) -> Vec<String> {
        sql.lines()
            .map(|line| match line.find("--") {
                Some(idx) => &line[..idx],
                None => line,
            })
            .collect::<Vec<_>>()
            .join("\n")
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    async fn test_ctx() -> Ctx {
        let mut options = ConnectOptions::new("sqlite::memory:".to_owned());
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        for migration in [
            include_str!("../../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../../shitpost-data/src/migrations/0200_auth.sql"),
        ] {
            for statement in split_sql(migration) {
                db.execute_unprepared(&statement)
                    .await
                    .unwrap_or_else(|error| panic!("migration statement failed: {error}"));
            }
        }
        Ctx::new(
            shitpost_core::Config {
                server_name: "example.org".try_into().unwrap(),
                listen_addr: ([127, 0, 0, 1], 0).into(),
                database_url: "sqlite::memory:".to_owned(),
                media: MediaConfig::default(),
                registration: RegistrationConfig::default(),
                threepid: ThreepidConfig::default(),
                idp: IdpConfig::default(),
                turn: Box::new(TurnConfig::default()),
                ephemeral: EphemeralConfig::default(),
                ..Default::default()
            },
            db,
        )
        .await
        .unwrap()
    }

    fn request(method: http::Method, path: &str, body: &str) -> HttpRequest<Bytes> {
        HttpRequest::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, CONTENT_TYPE_FORM)
            .body(Bytes::from(body.to_owned()))
            .unwrap()
    }

    fn path(stage: &str, pairs: &str) -> String {
        format!("/_matrix/client/v3/auth/{stage}/fallback/web?{pairs}")
    }

    async fn start(ctx: &Ctx) -> String {
        crate::auth::session_store::create(
            ctx,
            &json!({}),
            "/_matrix/client/v3/register",
            "POST",
            "register",
        )
        .await
        .unwrap()
        .session_id
    }

    async fn completed(ctx: &Ctx, session: &str) -> Vec<String> {
        let mut names: Vec<String> = crate::auth::session_store::completed(ctx, session)
            .await
            .unwrap()
            .keys()
            .cloned()
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn dummy_form_completes_the_session_and_redirects_back() {
        let ctx = test_ctx().await;
        let session = start(&ctx).await;

        let page = get(
            &ctx,
            request(
                http::Method::GET,
                &path(
                    "m.login.dummy",
                    &format!("session={session}&redirect_url=https%3A%2F%2Fc.example%2Fdone"),
                ),
                "",
            ),
        )
        .await
        .unwrap();
        assert_eq!(page.status(), StatusCode::OK);

        let response = post(
            &ctx,
            request(
                http::Method::POST,
                &path("m.login.dummy", ""),
                &format!("session={session}&redirect_url=https%3A%2F%2Fc.example%2Fdone"),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers()[header::LOCATION],
            "https://c.example/done"
        );
        assert_eq!(completed(&ctx, &session).await, ["m.login.dummy"]);
    }

    #[tokio::test]
    async fn terms_page_requires_the_configured_version() {
        let mut ctx = test_ctx().await;
        ctx.config.terms.url = Some("https://example.org/terms".to_owned());
        ctx.config.terms.version = "1.4".to_owned();
        let session = start(&ctx).await;

        let rejected = post(
            &ctx,
            request(
                http::Method::POST,
                &path("m.login.terms", ""),
                &format!("session={session}&redirect_url=https%3A%2F%2Fc.example%2Fdone"),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(rejected.errcode().as_str(), "M_MISSING_PARAM");

        post(
            &ctx,
            request(
                http::Method::POST,
                &path("m.login.terms", ""),
                &format!("session={session}&accept=1&redirect_url=https%3A%2F%2Fc.example%2Fdone"),
            ),
        )
        .await
        .unwrap();
        assert_eq!(completed(&ctx, &session).await, ["m.login.terms"]);
    }

    #[test]
    fn redirect_url_requires_an_absolute_http_url_with_a_host() {
        assert_eq!(
            redirect_url("redirect_url=https://c.example/done").unwrap(),
            "https://c.example/done"
        );
        assert_eq!(
            redirect_url("redirectUrl=http%3A%2F%2Fc.example").unwrap(),
            "http://c.example"
        );
        for bad in [
            "redirect_url=/app",
            "redirect_url=javascript:alert(1)",
            // The scheme says javascript even though `://` is present.
            "redirect_url=javascript://example.org/%0Aalert(1)",
            "redirect_url=https://?next",
            "redirect_url=data://text/plain,hi",
        ] {
            assert_eq!(
                redirect_url(bad).unwrap_err().errcode().as_str(),
                "M_INVALID_PARAM",
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn unknown_stage_is_404_and_missing_session_is_400() {
        let ctx = test_ctx().await;
        let unknown = get(
            &ctx,
            request(
                http::Method::GET,
                &path(
                    "m.login.password",
                    "session=x&redirect_url=https%3A%2F%2Fc.example",
                ),
                "",
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(unknown.0.status_code, StatusCode::NOT_FOUND);

        let missing = get(
            &ctx,
            request(
                http::Method::GET,
                &path("m.login.dummy", "redirect_url=https%3A%2F%2Fc.example"),
                "",
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(missing.errcode().as_str(), "M_MISSING_PARAM");
    }

    #[tokio::test]
    async fn recaptcha_is_off_by_default_and_completes_against_mocked_siteverify() {
        let mut ctx = test_ctx().await;
        let session = start(&ctx).await;
        let unknown = get(
            &ctx,
            request(
                http::Method::GET,
                &path(
                    "m.login.recaptcha",
                    &format!("session={session}&redirect_url=https%3A%2F%2Fc.example"),
                ),
                "",
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(unknown.0.status_code, StatusCode::NOT_FOUND);

        // Mock siteverify: accept `good`, refuse anything else.
        let calls = Arc::new(AtomicUsize::new(0));
        async fn verify(State(calls): State<Arc<AtomicUsize>>, body: String) -> String {
            calls.fetch_add(1, Ordering::SeqCst);
            let pairs: Vec<(&str, String)> = body
                .split('&')
                .map(|pair| {
                    let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                    (name, form_decode(value))
                })
                .collect();
            let secret = pairs
                .iter()
                .find(|(name, _)| *name == "secret")
                .map(|(_, value)| value.as_str());
            let response = pairs
                .iter()
                .find(|(name, _)| *name == "response")
                .map(|(_, value)| value.as_str());
            if secret == Some("sekret") && response == Some("good") {
                json!({ "success": true }).to_string()
            } else {
                json!({ "success": false }).to_string()
            }
        }
        let app = axum::Router::new()
            .route("/siteverify", routing::post(verify))
            .with_state(calls.clone());
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        ctx.config.recaptcha.site_key = Some("site".to_owned());
        ctx.config.recaptcha.secret = Some("sekret".to_owned());
        ctx.config.recaptcha.verify_url = format!("http://{addr}/siteverify");

        let page = get(
            &ctx,
            request(
                http::Method::GET,
                &path(
                    "m.login.recaptcha",
                    &format!("session={session}&redirect_url=https%3A%2F%2Fc.example"),
                ),
                "",
            ),
        )
        .await
        .unwrap();
        assert_eq!(page.status(), StatusCode::OK);

        let rejected = post(
            &ctx,
            request(
                http::Method::POST,
                &path("m.login.recaptcha", ""),
                &format!("session={session}&response=bad&redirect_url=https%3A%2F%2Fc.example"),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(rejected.errcode().as_str(), "M_CAPTCHA_INVALID");

        post(
            &ctx,
            request(
                http::Method::POST,
                &path("m.login.recaptcha", ""),
                &format!("session={session}&response=good&redirect_url=https%3A%2F%2Fc.example"),
            ),
        )
        .await
        .unwrap();
        assert_eq!(completed(&ctx, &session).await, ["m.login.recaptcha"]);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
