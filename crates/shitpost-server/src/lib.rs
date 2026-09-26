use std::collections::HashMap;

use axum::{
    Router,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use shitpost_core::Config;
use shitpost_data::sea_orm::DatabaseConnection;

#[derive(Clone)]
pub struct ServiceState {
    service: &'static str,
    database: DatabaseConnection,
}

impl ServiceState {
    pub fn new(service: &'static str, database: DatabaseConnection) -> Self {
        Self { service, database }
    }

    pub fn service(&self) -> &'static str {
        self.service
    }

    pub fn database(&self) -> &DatabaseConnection {
        &self.database
    }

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
        self.not_implemented(endpoint)
    }

    fn not_implemented(&self, endpoint: GeneratedEndpoint) -> Response {
        MatrixError::not_implemented(endpoint.operation_ids).into_response()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct GeneratedEndpoint {
    pub source_categories: &'static [&'static str],
    pub operation_ids: &'static [&'static str],
    pub method: &'static str,
    pub spec_paths: &'static [&'static str],
    pub route_path: &'static str,
    pub auth_required: bool,
}

impl GeneratedEndpoint {
    pub const fn new(
        source_categories: &'static [&'static str],
        operation_ids: &'static [&'static str],
        method: &'static str,
        spec_paths: &'static [&'static str],
        route_path: &'static str,
        auth_required: bool,
    ) -> Self {
        Self {
            source_categories,
            operation_ids,
            method,
            spec_paths,
            route_path,
            auth_required,
        }
    }
}

#[derive(Serialize)]
struct MatrixError {
    errcode: &'static str,
    error: String,
}

impl MatrixError {
    fn not_implemented(operation_ids: &'static [&'static str]) -> Self {
        Self {
            errcode: "M_UNKNOWN",
            error: format!("{} is not implemented", operation_ids.join(", ")),
        }
    }
}

impl IntoResponse for MatrixError {
    fn into_response(self) -> Response {
        (StatusCode::NOT_IMPLEMENTED, axum::Json(self)).into_response()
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
        config: Config,
        state: ServiceState,
        routes: Router<ServiceState>,
    ) -> anyhow::Result<()> {
        shitpost_http::serve(self.service, config, routes.with_state(state)).await
    }
}
