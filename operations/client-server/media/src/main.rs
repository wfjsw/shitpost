//! Generated from Matrix OpenAPI service `media`.

use shitpost_client_server_media::{SERVICE, routes};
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
    let config = Config::from_env("SHITPOST_MEDIA_BIND", "127.0.0.1:18006")?;
    let database = shitpost_data::connect_from_env().await?;
    let _background = shitpost_handlers::media::background::start(config.clone(), database.clone());
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    OperationServer::new(SERVICE).serve(state, routes()).await
}
