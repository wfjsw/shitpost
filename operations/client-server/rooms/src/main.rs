//! Generated from Matrix OpenAPI service `rooms`.

use shitpost_client_server_rooms::{SERVICE, routes};
use shitpost_core::Config;
use shitpost_server::{Ctx, OperationServer, ServiceState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    shitpost_http::init_tracing()?;
    let config = Config::from_env("SHITPOST_ROOMS_BIND", "127.0.0.1:18012")?;
    let database = shitpost_data::connect_from_env().await?;
    // Synapse `handlers/stats.py:StatsHandler._unsafe_process`: this binary
    // owns the `current_state_delta_stream` -> `room_stats_*` write path, so
    // its background stats consumer lives here
    // (`shitpost_handlers::rooms::background`). The loop is a durable SQL
    // cursor under a `worker_locks` advisory lease.
    tokio::spawn(shitpost_handlers::rooms::background::run(
        database.clone(),
        config.server_name.to_string(),
    ));
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    OperationServer::new(SERVICE).serve(state, routes()).await
}
