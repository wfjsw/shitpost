//! Generated from Matrix OpenAPI service `push`.

use shitpost_client_server_push::{SERVICE, routes};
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
    let config = Config::from_env("SHITPOST_PUSH_BIND", "127.0.0.1:18009")?;
    let database = shitpost_data::connect_from_env().await?;
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    tokio::spawn(shitpost_handlers::push::delivery::run(state.shared()));
    tokio::spawn(shitpost_handlers::push::rotate::run(state.shared()));
    OperationServer::new(SERVICE).serve(state, routes()).await
}
