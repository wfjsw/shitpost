//! Generated from Matrix OpenAPI service `third-party`.

use shitpost_client_server_third_party::{SERVICE, routes};
use shitpost_core::Config;
use shitpost_server::{OperationServer, ServiceState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    shitpost_http::init_tracing()?;
    let config = Config::from_env("SHITPOST_THIRD_PARTY_BIND", "127.0.0.1:18014")?;
    let database = shitpost_data::connect_from_env().await?;
    let state = ServiceState::new(SERVICE, database);
    OperationServer::new(SERVICE)
        .serve(config, state, routes())
        .await
}
