//! CAS 2.0 service provider: service URL redirect and ticket validation.
//!
//! CAS uses the same account mapping and login-token leg as OIDC/SAML. The
//! callback's `state` is a one-time `idp_sessions` row; `serviceValidate`
//! must return an authenticated user before a Matrix login token is minted.

use http::Request as HttpRequest;
use http::StatusCode;
use quick_xml::Reader;
use quick_xml::events::Event;
use shitpost_core::{ApiError, Result};

use super::{bad_request, finish_login, random_hex, resolve_account, resolve_redirect, url_encode};
use crate::Ctx;

/// Provider id used in the Matrix routes and `getLoginTypes`.
pub const IDP_ID: &str = "cas";

/// Start a CAS login: persist state and return the CAS login URL.
pub async fn begin(ctx: &Ctx, redirect_url: &str) -> Result<String> {
    let server = ctx
        .config
        .idp
        .cas_server_url
        .as_deref()
        .ok_or_else(|| bad_request("No SSO provider configured"))?
        .trim_end_matches('/');
    let state = random_hex(ctx, 32).await?;
    let redirect_url = resolve_redirect(ctx, redirect_url);
    crate::auth::session_store::create_idp(
        ctx,
        &state,
        IDP_ID,
        &state,
        "",
        "",
        &redirect_url,
        ctx.config.idp.session_ttl.as_millis() as i64,
    )
    .await?;
    let service = service_url(ctx, &state);
    Ok(format!("{server}/login?service={}", url_encode(&service)))
}

fn service_url(ctx: &Ctx, state: &str) -> String {
    format!(
        "{}?state={}",
        ctx.config.idp.callback_url(IDP_ID),
        url_encode(state)
    )
}

/// Complete a CAS callback: validate the ticket, map the account and mint the
/// Matrix login token.
pub async fn complete(ctx: &Ctx, query: &str) -> Result<String> {
    let params: std::collections::HashMap<String, String> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            Some((key.to_owned(), value.to_owned()))
        })
        .collect();
    let state = params
        .get("state")
        .ok_or_else(|| bad_request("Missing CAS state"))?;
    let ticket = params
        .get("ticket")
        .ok_or_else(|| bad_request("Missing CAS ticket"))?;
    let session = crate::auth::session_store::consume_idp(ctx, state)
        .await?
        .ok_or_else(|| bad_request("Invalid or replayed CAS state"))?;
    if session.provider != IDP_ID {
        return Err(bad_request("CAS state was issued for another provider"));
    }
    let server = ctx
        .config
        .idp
        .cas_server_url
        .as_deref()
        .ok_or_else(|| bad_request("No SSO provider configured"))?
        .trim_end_matches('/');
    let service = service_url(ctx, state);
    let url = format!(
        "{server}/serviceValidate?service={}&ticket={}",
        url_encode(&service),
        url_encode(ticket)
    );
    let response = ctx.http.get(&url).send().await.map_err(|error| {
        ApiError::internal_error(format!("CAS serviceValidate failed: {error}"))
    })?;
    if response.status() != StatusCode::OK {
        return Err(bad_request("CAS ticket validation failed"));
    }
    let body = response
        .bytes()
        .await
        .map_err(|error| ApiError::internal_error(format!("CAS validation body: {error}")))?;
    let body = String::from_utf8_lossy(&body);
    let (success, username) = validate_document(&body)?;
    if !success {
        return Err(bad_request("CAS ticket was not accepted"));
    }
    let user_id = resolve_account(ctx, IDP_ID, &username, None, None).await?;
    finish_login(ctx, IDP_ID, state, &session.redirect_url, &user_id, &[]).await
}

/// Parse the CAS 2.0 response. The namespace prefix is not significant.
fn validate_document(body: &str) -> Result<(bool, String)> {
    let mut reader = Reader::from_str(body);
    let mut success = false;
    let mut user = None;
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(element)) => match element.name().local_name().as_ref() {
                b"authenticationSuccess" => success = true,
                b"user" => {
                    user = Some(
                        reader
                            .read_text(element.name())
                            .map_err(|error| bad_request(format!("CAS user: {error}")))?
                            .into_owned()
                            .trim()
                            .to_owned(),
                    );
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(error) => return Err(bad_request(format!("CAS response XML: {error}"))),
        }
        buf.clear();
    }
    Ok((success, user.unwrap_or_default()))
}

/// Raw URI query, as consumed by the SSO callback dispatcher.
pub fn query_of(request: &HttpRequest<bytes::Bytes>) -> String {
    request.uri().query().unwrap_or_default().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use shitpost_data::sea_orm::ConnectionTrait;

    fn split_sql(sql: &str) -> Vec<String> {
        sql.lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    async fn test_db() -> shitpost_data::DatabaseConnection {
        let mut options = shitpost_data::sea_orm::ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = shitpost_data::sea_orm::Database::connect(options)
            .await
            .expect("connect");
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../shitpost-data/src/migrations");
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .expect("migrations")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "sql"))
            .collect();
        files.sort();
        for file in files {
            let sql = std::fs::read_to_string(&file).unwrap();
            for statement in split_sql(&sql) {
                db.execute_unprepared(&statement)
                    .await
                    .unwrap_or_else(|error| panic!("{}: {error}", file.display()));
            }
        }
        db
    }

    #[tokio::test]
    async fn cas_begin_and_complete_mint_a_login_token() {
        use axum::{Router, response::IntoResponse, routing::get};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_handler = seen.clone();
        let app = Router::new().route(
            "/serviceValidate",
            get(move |request: axum::extract::Request| {
                let seen = seen_handler.clone();
                async move {
                    let query = request.uri().query().unwrap_or_default().to_owned();
                    seen.lock().unwrap().push(query);
                    axum::response::Response::builder()
                        .status(StatusCode::OK)
                        .body(axum::body::Body::from(
                            "<cas:serviceResponse xmlns:cas=\"urn:cas\"><cas:authenticationSuccess><cas:user>alice</cas:user></cas:authenticationSuccess></cas:serviceResponse>",
                        ))
                        .unwrap()
                        .into_response()
                }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut config = shitpost_core::Config::default();
        config.idp.cas_server_url = Some(format!("http://{addr}"));
        config.idp.redirect_base = "https://client.example".to_owned();
        config.idp.auto_provision = true;
        let ctx = Ctx::new(config, test_db().await).await.unwrap();
        let login = begin(&ctx, "https://client.example/app").await.unwrap();
        let service = login.split("service=").nth(1).unwrap();
        let state = service.split("state%3D").nth(1).unwrap();
        let location = complete(&ctx, &format!("state={state}&ticket=ticket"))
            .await
            .unwrap();
        assert!(location.contains("loginToken="));
        let queries = seen.lock().unwrap();
        assert_eq!(queries.len(), 1);
        assert!(queries[0].contains("service="));
        assert!(queries[0].contains("state%3D"));
        assert!(queries[0].contains("ticket=ticket"));
    }

    #[test]
    fn cas_document_parser_accepts_namespaced_success() {
        let (success, user) = validate_document(
            "<cas:serviceResponse xmlns:cas=\"urn:cas\"><cas:authenticationSuccess><cas:user>alice</cas:user></cas:authenticationSuccess></cas:serviceResponse>",
        )
        .unwrap();
        assert!(success);
        assert_eq!(user, "alice");
    }

    #[test]
    fn cas_document_parser_rejects_failure() {
        let (success, user) = validate_document(
            "<serviceResponse><authenticationFailure code=\"INVALID_TICKET\" /></serviceResponse>",
        )
        .unwrap();
        assert!(!success);
        assert_eq!(user, "");
    }
}
