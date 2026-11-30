//! Generated from Matrix OpenAPI service `push`.

use shitpost_client_server_push::{SERVICE, routes};
use shitpost_core::Config;
use shitpost_server::{Ctx, OperationServer, ServiceState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    shitpost_http::init_tracing()?;
    let config = Config::from_env("SHITPOST_PUSH_BIND", "127.0.0.1:18009")?;
    let database = shitpost_data::connect_from_env().await?;
    // This binary owns the `event_push_actions` / `pushers` write paths, so its
    // background loops live here (docs/design/RESOLVED.md "background-workers"):
    // pusher delivery (SQL cursor over `pushers`, `worker_locks` lease) and
    // `rotate_notifs` / event_push_summary rotation — see
    // `shitpost_handlers::push::{delivery,rotate}`. Both loops are pure
    // functions of SQL state; a restart or a second process is safe.
    let delivery_ctx = Ctx::new(config.clone(), database.clone()).await?;
    tokio::spawn(shitpost_handlers::push::delivery::run(delivery_ctx));
    let rotate_ctx = Ctx::new(config.clone(), database.clone()).await?;
    tokio::spawn(shitpost_handlers::push::rotate::run(rotate_ctx));
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    OperationServer::new(SERVICE).serve(state, routes()).await
}
