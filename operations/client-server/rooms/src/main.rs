//! Generated from Matrix OpenAPI service `rooms`.

use shitpost_client_server_rooms::{SERVICE, routes};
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
    let config = Config::from_env("SHITPOST_ROOMS_BIND", "127.0.0.1:18012")?;
    let database = shitpost_data::connect_from_env().await?;
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    let database = state.ctx().database.clone();
    let server_name = state.ctx().config.server_name.to_string();
    let retention_enabled = state.ctx().config.media.retention_purge_enabled;
    let retention_interval = state.ctx().config.media.retention_purge_interval_secs;
    tokio::spawn(async move {
        shitpost_handlers::rooms::background::run(
            database,
            server_name,
            retention_enabled,
            retention_interval,
        )
        .await;
    });
    OperationServer::new(SERVICE).serve(state, routes()).await
}
