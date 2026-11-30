//! Generated from Matrix OpenAPI service `media`.

use shitpost_client_server_media::{SERVICE, routes};
use shitpost_core::Config;
use shitpost_server::{Ctx, OperationServer, ServiceState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    shitpost_http::init_tracing()?;
    let config = Config::from_env("SHITPOST_MEDIA_BIND", "127.0.0.1:18006")?;
    let database = shitpost_data::connect_from_env().await?;
    // Media background loops (url-cache expiry + media retention) run in the
    // binary that owns the media write path — docs/design/RESOLVED.md
    // "background-workers", handlers/src/media/background.rs.
    let _background = shitpost_handlers::media::background::start(config.clone(), database.clone());
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    OperationServer::new(SERVICE).serve(state, routes()).await
}
