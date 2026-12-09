//! The entry point every generated route table ends in.
//!
//! `operations/` is routing, triage, and operation metadata — generated code
//! keeps to that and nothing else. [`ServiceState::handle`] is the one door
//! into [`shitpost_handlers::dispatch`], and this crate owns the type axum
//! hands a handler along with the door.

use std::{collections::HashMap, sync::Arc};

use axum::{extract::Request, response::Response};
use http_body_util::LengthLimitError;
use shitpost_core::ApiError;
use shitpost_core::ruma::api::error::ErrorKind;
use shitpost_handlers::dispatch;
use shitpost_http::error_response;

pub use shitpost_core::GeneratedEndpoint;
pub use shitpost_handlers::Ctx;

pub mod console;

/// Synapse `api/constants.py` `MAX_REQUEST_SIZE` (`200 * MAX_PDU_SIZE`): the
/// request-body ceiling Synapse gives listeners whose config asks for nothing
/// larger.
const MAX_REQUEST_SIZE: usize = 200 * 65_536;

/// Synapse `app/_base.py` `max_request_body_size`: the wire ceiling is the
/// baseline request size, widened to `max_upload_size` when the media repo is
/// loaded so that a full-size upload is not rejected by the listener.
fn request_body_limit(max_upload_size: u64) -> usize {
    usize::try_from(max_upload_size)
        .unwrap_or(usize::MAX)
        .max(MAX_REQUEST_SIZE)
}

/// The request's declared `Content-Length`, when the header is present and
/// parses. Absent means chunked framing — `to_bytes` below still bounds those.
fn declared_content_length(headers: &http::HeaderMap) -> Option<usize> {
    headers
        .get(http::header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

/// `axum::body::to_bytes` surfaces the limit as `http_body_util::LengthLimitError`
/// (its docs direct callers at the error's source).
fn is_length_limit(error: &axum::Error) -> bool {
    let mut source = std::error::Error::source(error);
    while let Some(error) = source {
        if error.is::<LengthLimitError>() {
            return true;
        }
        source = error.source();
    }
    false
}

/// Synapse `http/site.py` `_validate_content_length`: an oversize body is a
/// `413 M_TOO_LARGE` before any of it is buffered.
fn request_body_too_large(limit: usize) -> ApiError {
    ApiError::new(
        http::StatusCode::PAYLOAD_TOO_LARGE,
        ErrorKind::TooLarge,
        format!("Request content is too large (>{limit})"),
    )
}

/// Axum's state: what every operation is allowed to see, plus the service name.
///
/// Cloning a `ServiceState` bumps an `Arc`; the `Ctx` it points at is built
/// once per process and never mutated. See [`Ctx`] for the contract.
#[derive(Clone)]
pub struct ServiceState {
    service: &'static str,
    ctx: Arc<Ctx>,
}

impl ServiceState {
    /// Build the state around a [`Ctx`] built at startup.
    pub fn new(service: &'static str, ctx: Ctx) -> Self {
        Self {
            service,
            ctx: Arc::new(ctx),
        }
    }

    pub fn service(&self) -> &'static str {
        self.service
    }

    pub fn ctx(&self) -> &Ctx {
        &self.ctx
    }

    /// Shared handle for background workers that outlive one request.
    pub fn shared(&self) -> Arc<Ctx> {
        Arc::clone(&self.ctx)
    }

    /// The one door into [`dispatch`].
    ///
    /// `path_parameters` is what axum's `Path` extractor already pulled apart;
    /// it is logged and then dropped, because a handler recovers path
    /// parameters from ruma's request types rather than a bag of strings.
    pub async fn handle(
        &self,
        endpoint: GeneratedEndpoint,
        path_parameters: HashMap<String, String>,
        request: Request,
    ) -> Response {
        tracing::debug!(
            service = self.service,
            source_categories = ?endpoint.source_categories,
            operation_ids = ?endpoint.operation_ids,
            spec_paths = ?endpoint.spec_paths,
            method = request.method().as_str(),
            uri = %request.uri(),
            path_parameters = ?path_parameters,
            auth_required = endpoint.auth_required,
            "generated endpoint called"
        );
        let (parts, body) = request.into_parts();
        let limit = request_body_limit(self.ctx.config.media.max_upload_size);
        // Synapse `http/site.py` `_validate_content_length` rejects a declared
        // oversize body before a byte of it is buffered.
        if declared_content_length(&parts.headers).is_some_and(|length| length > limit) {
            return error_response(request_body_too_large(limit));
        }
        let body = match axum::body::to_bytes(body, limit).await {
            Ok(body) => body,
            Err(error) if is_length_limit(&error) => {
                return error_response(request_body_too_large(limit));
            }
            Err(error) => {
                return error_response(ApiError::bad_json(format!(
                    "cannot read request body: {error}"
                )));
            }
        };
        let request = http::Request::from_parts(parts, body);
        match dispatch(&self.ctx, endpoint, request).await {
            Ok(response) => response,
            Err(error) => error_response(error),
        }
    }
}

pub struct OperationServer {
    service: &'static str,
}

impl OperationServer {
    pub const fn new(service: &'static str) -> Self {
        Self { service }
    }

    pub async fn serve(
        &self,
        state: ServiceState,
        routes: axum::Router<ServiceState>,
    ) -> anyhow::Result<()> {
        let config = (*state.ctx().config).clone();
        let ctx = state.shared();
        let routes = routes.layer(axum::middleware::from_fn_with_state(
            ctx,
            stale_user_redirect,
        ));
        shitpost_http::serve(self.service, config, routes.with_state(state)).await
    }
}

/// Directory index first, token prefix second. Survives GC deleting local rows.
async fn token_target(cluster: &shitpost_cluster::Cluster, token: &str) -> Option<String> {
    cluster
        .directory()
        .token_region(&shitpost_cluster::token::hash(token))
        .await
        .ok()
        .flatten()
        .or_else(|| cluster.region_for_token(token))
}

/// Redirect a request still addressed to a drained old home.
fn internal_hop(headers: &http::HeaderMap) -> bool {
    headers
        .get("x-shitpost-hop")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u8>().ok())
        .is_some_and(|hop| hop > 0)
        && headers.contains_key("x-shitpost-assertion")
}

async fn stale_user_redirect(
    axum::extract::State(ctx): axum::extract::State<std::sync::Arc<Ctx>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if !request.uri().path().starts_with("/_matrix/client/") {
        return next.run(request).await;
    }
    let path = request.uri().path().to_owned();
    // Media is placed by media id, not by the caller's home. The edge already
    // chose the placement; redirecting to the token's home would lose the
    // cross-region copy.
    if path.contains("/media/download/") || path.contains("/media/thumbnail/") {
        return next.run(request).await;
    }
    let Some(cluster) = &ctx.cluster else {
        return next.run(request).await;
    };
    if request.headers().contains_key("x-shitpost-replay") {
        return next.run(request).await;
    }
    let body_endpoint = path.ends_with("/login") || path.ends_with("/refresh");
    let (parts, body) = request.into_parts();
    let (body, body_bytes) = if body_endpoint {
        // 1 MiB is far above both request shapes; a failed read still leaves
        // the handler a well-formed empty body.
        let bytes = axum::body::to_bytes(body, 1024 * 1024)
            .await
            .unwrap_or_default();
        (axum::body::Body::from(bytes.clone()), Some(bytes))
    } else {
        (body, None)
    };
    let auth_request = http::Request::from_parts(parts.clone(), bytes::Bytes::new());
    let mut target = None;
    let mut user_id = None;
    if let Some(token) = shitpost_handlers::auth::login::access_token_from_request(&auth_request)
        && let Some(region) = token_target(cluster, &token).await
        && region != cluster.self_region()
    {
        target = Some(region);
    }
    if target.is_none()
        && let Some(bytes) = &body_bytes
        && let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes)
    {
        if path.ends_with("/refresh") {
            if let Some(token) = value["refresh_token"].as_str() {
                if let Some(region) = token_target(cluster, token).await
                    && region != cluster.self_region()
                {
                    target = Some(region);
                }
                if target.is_none() {
                    user_id = shitpost_data::repo::auth::lookup_refresh_token(&ctx.database, token)
                        .await
                        .ok()
                        .flatten()
                        .map(|refresh| refresh.user_id);
                }
            }
        } else if path.ends_with("/login") {
            user_id = shitpost_handlers::auth::login::resolve_identifier(
                &ctx,
                &value,
                &ctx.config.server_name,
            )
            .await
            .ok();
        }
    }
    if target.is_none()
        && user_id.is_none()
        && let Ok(session) = shitpost_handlers::auth::login::authenticate(&ctx, &auth_request).await
    {
        user_id = Some(session.user_id.to_string());
    }
    if target.is_none()
        && let Some(user_id) = user_id
        && let Ok(Some(placement)) = cluster.directory().get_user(&user_id).await
        && placement.region != cluster.self_region()
    {
        target = Some(placement.region);
    }
    let is_hop = internal_hop(&parts.headers);
    let request = axum::extract::Request::from_parts(parts, body);
    let Some(target) = (if is_hop { None } else { target }) else {
        return next.run(request).await;
    };
    let Some(base) = cluster.region_urls().get(&target) else {
        return next.run(request).await;
    };
    let path = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    let Ok(location) =
        http::HeaderValue::from_str(&format!("{}{}", base.trim_end_matches('/'), path))
    else {
        return next.run(request).await;
    };
    let mut response = axum::response::Response::new(axum::body::Body::empty());
    *response.status_mut() = http::StatusCode::TEMPORARY_REDIRECT;
    response
        .headers_mut()
        .insert(http::header::LOCATION, location);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_limit_follows_synapse_max_request_body_size() {
        // Below the baseline the baseline wins (`200 * MAX_PDU_SIZE`).
        assert_eq!(request_body_limit(1), MAX_REQUEST_SIZE);
        assert_eq!(request_body_limit(0), MAX_REQUEST_SIZE);
        // A configured upload size widens the ceiling so full uploads fit.
        assert_eq!(request_body_limit(50 * 1024 * 1024), 50 * 1024 * 1024);
        assert_eq!(request_body_limit(u64::MAX), usize::MAX);
    }

    #[test]
    fn declared_content_length_is_optional() {
        let mut headers = http::HeaderMap::new();
        assert_eq!(declared_content_length(&headers), None);
        headers.insert(http::header::CONTENT_LENGTH, "42".parse().unwrap());
        assert_eq!(declared_content_length(&headers), Some(42));
        headers.insert(
            http::header::CONTENT_LENGTH,
            "not-a-number".parse().unwrap(),
        );
        assert_eq!(declared_content_length(&headers), None);
    }

    #[tokio::test]
    async fn length_limit_errors_are_too_large_not_bad_json() {
        // `to_bytes` surfaces the limit as `LengthLimitError` on the source
        // chain — detect through the real call, not a hand-built error.
        let oversize = axum::body::to_bytes(axum::body::Body::from(vec![0_u8; 16]), 4)
            .await
            .unwrap_err();
        assert!(is_length_limit(&oversize));
        assert!(!is_length_limit(&axum::Error::new(std::io::Error::other(
            "connection reset"
        ))));
    }

    #[test]
    fn oversize_bodies_are_reported_as_m_too_large() {
        let error = request_body_too_large(1024);
        assert_eq!(error.0.status_code, http::StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(error.errcode().as_str(), "M_TOO_LARGE");
    }

    #[test]
    fn internal_hop_requires_positive_hop_and_assertion() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-shitpost-hop", "0".parse().unwrap());
        assert!(!internal_hop(&headers));
        headers.insert("x-shitpost-hop", "1".parse().unwrap());
        assert!(!internal_hop(&headers));
        headers.insert("x-shitpost-assertion", "signed".parse().unwrap());
        assert!(internal_hop(&headers));
    }

}
