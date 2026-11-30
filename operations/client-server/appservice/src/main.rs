//! Generated from Matrix OpenAPI service `appservice`.

use shitpost_client_server_appservice::{SERVICE, routes};
use shitpost_core::Config;
use shitpost_server::{Ctx, OperationServer, ServiceState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    shitpost_http::init_tracing()?;
    let config = Config::from_env("SHITPOST_APPSERVICE_BIND", "127.0.0.1:18001")?;
    let database = shitpost_data::connect_from_env().await?;

    // The application-service registry is written only here
    // (docs/design/impl-plan.json, "overbuilt-surfaces"): an idempotent config
    // import at startup, mirroring Synapse's YAML `load_appservices` into the
    // durable `application_services` table. The txn sender then drains
    // `application_services_txns` under a `worker_locks` lease — see
    // `shitpost_handlers::appservice::background`.
    let background_ctx = Ctx::new(config.clone(), database.clone()).await?;
    let imported =
        shitpost_handlers::appservice::background::import_registry(&background_ctx).await?;
    eprintln!("application service registry imported: {imported} entries");
    tokio::spawn(shitpost_handlers::appservice::background::run(
        background_ctx,
    ));

    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    OperationServer::new(SERVICE).serve(state, routes()).await
}
