//! Generated from Matrix OpenAPI service `authentication`.

use shitpost_client_server_authentication::{SERVICE, admin, callback, routes};
use shitpost_core::Config;
use shitpost_server::{Ctx, OperationServer, ServiceState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    shitpost_http::init_tracing()?;
    let config = Config::from_env("SHITPOST_AUTHENTICATION_BIND", "127.0.0.1:18002")?;
    let database = shitpost_data::connect_from_env().await?;
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    OperationServer::new(SERVICE)
        .serve(
            state,
            routes().merge(callback::routes()).merge(admin::routes()),
        )
        .await
}
