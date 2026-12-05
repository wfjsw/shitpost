//! Generated from Matrix OpenAPI service `directory`.

use shitpost_client_server_directory::{SERVICE, routes};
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
    let config = Config::from_env("SHITPOST_DIRECTORY_BIND", "127.0.0.1:18003")?;
    let database = shitpost_data::connect_from_env().await?;
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    tokio::spawn(shitpost_handlers::cluster_gc::spawn(state.shared()));
    tokio::spawn(shitpost_handlers::auth::reaper::spawn(
        state.ctx().database.clone(),
        state.ctx().cluster.clone(),
    ));
    OperationServer::new(SERVICE).serve(state, routes()).await
}
