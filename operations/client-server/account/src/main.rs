//! Generated from Matrix OpenAPI service `account`.

use shitpost_client_server_account::{SERVICE, routes};
use shitpost_core::Config;
use shitpost_server::{Ctx, OperationServer, ServiceState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    shitpost_http::init_tracing()?;
    let config = Config::from_env("SHITPOST_ACCOUNT_BIND", "127.0.0.1:18000")?;
    let database = shitpost_data::connect_from_env().await?;
    // Synapse `DeactivateAccountHandler._user_parter_loop`: this binary owns
    // the `users_pending_deactivation` write path, so its background parter
    // lives here (`shitpost_handlers::account::background`). The loop is a
    // durable SQL cursor under a `worker_locks` advisory lease.
    tokio::spawn(shitpost_handlers::account::background::run(
        database.clone(),
    ));
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    OperationServer::new(SERVICE).serve(state, routes()).await
}
