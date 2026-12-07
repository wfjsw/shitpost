//! Generated from Matrix OpenAPI service `appservice`.

use shitpost_client_server_appservice::{SERVICE, routes};
use shitpost_core::Config;
use shitpost_server::{Ctx, OperationServer, ServiceState};

fn main() -> anyhow::Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(16 * 1024 * 1024)
        .enable_all()
        .build()?
        .block_on(run())
}

async fn run() -> anyhow::Result<()> {
    shitpost_http::init_tracing()?;
    let config = Config::from_env("SHITPOST_APPSERVICE_BIND", "127.0.0.1:18001")?;
    let database = shitpost_data::connect_from_env().await?;
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    // BEGIN HAND startup
    if let Err(error) =
        shitpost_handlers::appservice::background::import_registry(state.ctx()).await
    {
        tracing::warn!(%error, "appservice registry import");
    }
    tokio::spawn(shitpost_handlers::appservice::background::run(
        state.shared(),
    ));
    // END HAND startup
    OperationServer::new(SERVICE).serve(state, routes()).await
}
