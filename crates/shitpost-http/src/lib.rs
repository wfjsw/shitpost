//! Common HTTP lifecycle, diagnostics, and Matrix error responses.

use std::time::Duration;

use anyhow::{Context, Result};
use axum::{Json, Router, http::StatusCode, routing::get};
use serde::Serialize;
use shitpost_core::Config;
use tokio::net::TcpListener;
use tower_http::{timeout::TimeoutLayer, trace::TraceLayer};
use tracing_subscriber::EnvFilter;

pub use axum;

pub fn init_tracing() -> Result<()> {
    let filter = match std::env::var("RUST_LOG") {
        Ok(value) => EnvFilter::new(value),
        Err(std::env::VarError::NotPresent) => EnvFilter::new("info,tower_http=debug"),
        Err(error) => return Err(error).context("cannot read RUST_LOG"),
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .try_init()
        .map_err(|error| anyhow::anyhow!("cannot initialize tracing: {error}"))
}

#[derive(Serialize)]
struct Health {
    service: &'static str,
    status: &'static str,
}

#[derive(Serialize)]
struct MatrixError {
    errcode: &'static str,
    error: &'static str,
}

/// Wrap service routes with a liveness endpoint and common middleware.
pub fn router(service: &'static str, routes: Router) -> Router {
    routes
        .route(
            "/health",
            get(move || async move {
                Json(Health {
                    service,
                    status: "ok",
                })
            }),
        )
        .fallback(|| async {
            (
                StatusCode::NOT_FOUND,
                Json(MatrixError {
                    errcode: "M_UNRECOGNIZED",
                    error: "Unrecognized endpoint",
                }),
            )
        })
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(TraceLayer::new_for_http())
}

pub async fn serve(service: &'static str, config: Config, routes: Router) -> Result<()> {
    // Register signal handlers before accepting requests so setup errors surface at startup.
    let shutdown = shutdown_signal()?;
    let listener = TcpListener::bind(config.listen_addr)
        .await
        .with_context(|| format!("cannot bind {service} to {}", config.listen_addr))?;
    tracing::info!(
        service,
        address = %listener.local_addr()?,
        server_name = %config.server_name,
        "service listening"
    );
    axum::serve(listener, router(service, routes))
        .with_graceful_shutdown(shutdown)
        .await
        .context("HTTP server failed")
}

fn shutdown_signal() -> Result<impl std::future::Future<Output = ()>> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("cannot register SIGTERM handler")?;

    #[cfg(windows)]
    let mut interrupt =
        tokio::signal::windows::ctrl_c().context("cannot register Ctrl+C handler")?;

    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .context("cannot register SIGINT handler")?;

    Ok(async move {
        let interrupt_signal = async {
            interrupt.recv().await;
        };
        let terminate_signal = async {
            #[cfg(unix)]
            terminate.recv().await;
            #[cfg(not(unix))]
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = interrupt_signal => {},
            () = terminate_signal => {},
        }
        tracing::info!("shutdown requested; draining connections");
    })
}

#[cfg(test)]
mod tests {
    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_is_available_and_unknown_endpoints_use_matrix_errors() {
        let app = super::router("test", Router::new());
        let health = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let unknown = app
            .oneshot(
                Request::builder()
                    .uri("/_matrix/client/v3/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        assert_eq!(unknown.headers()["content-type"], "application/json");
        let body = to_bytes(unknown.into_body(), 1024).await.unwrap();
        assert_eq!(
            &body[..],
            br#"{"errcode":"M_UNRECOGNIZED","error":"Unrecognized endpoint"}"#
        );
    }
}
