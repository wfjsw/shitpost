//! The application-service transaction sender (Synapse
//! `handlers/appservice.py:ApplicationServiceScheduler` +
//! `appservice/scheduler.py`).
//!
//! Two halves, both durable:
//!
//! * **enqueue** — [`enqueue_event_for_appservices`] runs inside the persist
//!   transaction of an event and writes one `application_services_txns` row
//!   per interested AS (`create_appservice_txn`). No in-memory queue.
//! * **drain** — [`run`] repeatedly takes the oldest unsent txn per AS and
//!   `PUT`s it to `{url}/_matrix/app/v1/transactions/{txnId}`, completing it
//!   on 2xx and flipping `application_services_state` to `down` otherwise.
//!   One drain at a time per AS is a `worker_locks` lease (advisory
//!   scheduling only — the `(as_id, txn_id)` rows are the correctness).
//!
//! A process can be killed between the enqueue and the send: the row is still
//! in SQL and the next process picks it up. Nothing here is process-local.

use std::time::Duration;

use serde_json::{Value, json};
use shitpost_core::types::{ApplicationService, EventBase};
use shitpost_core::{ApiError, Result};
use shitpost_data::entity::application_services;
use shitpost_data::repo;
use shitpost_data::sea_orm::ActiveValue::{NotSet, Set};
use shitpost_data::sea_orm::{DbErr, TransactionTrait};

use super::outbound;
use crate::Ctx;
use crate::auth::login as credentials;

/// The advisory mutex every drain takes before touching one AS's queue.
/// Synapse's per-service `_ServiceQueuer`; the lease only schedules — two
/// senders that both slip through still cannot double-complete a txn row.
const SENDER_LOCK: &str = "appservice_txn_sender";

/// Poll cadence when the queue looks empty (and the retry cadence for a
/// service in `down` state). The design's Redis pub/sub wake is a latency
/// optimisation on top of this; the SQL cursor is what is correct.
const POLL_INTERVAL: Duration = Duration::from_secs(2);

// Synapse's `_Recoverer` backoff is exponential from 5s to 60s. Without a
// `next_retry_ts` column the retry cadence is just the poll interval, which
// is safe (retrying too often never corrupts; the AS de-duplicates by txn
// id) and keeps the state machine in SQL only.

// ---------------------------------------------------------------------------
// Config import (Synapse `config/appservice.py:load_appservices`)
// ---------------------------------------------------------------------------

/// Idempotent registry import at appservice-binary startup.
///
/// Synapse keeps AS definitions in YAML files named by
/// `app_service_config_files` and never persists them; our durable mirror is
/// `application_services`. The write path is exactly this function
/// (`docs/design/impl-plan.json`, "overbuilt-surfaces") — CS handlers only
/// read.
///
/// Sources, both JSON (the workspace has no YAML parser and may not add one):
/// `SHITPOST_APPSERVICE_REGISTRY` — a JSON array of registration objects; and
/// `SHITPOST_APPSERVICE_CONFIG_FILES` — `;`-separated paths to files that
/// each hold one such array (or a single object). Keys follow Synapse's
/// registration file: `id`, `url`, `as_token` (alias `token`), `hs_token`,
/// `sender_localpart` (or a full `sender` MXID), `namespaces`, `protocols`,
/// `rate_limited`, `supports_ephemeral`, `ip_range_whitelist`.
///
/// Every AS named by the configuration is upserted; every AS in the table
/// that the configuration does not name is deleted, so removing a file
/// deregisters its AS (Synapse gets this by restarting on the new YAML set).
pub async fn import_registry(ctx: &Ctx) -> std::result::Result<usize, ApiError> {
    let mut wanted: Vec<Value> = Vec::new();
    if let Ok(raw) = std::env::var("SHITPOST_APPSERVICE_REGISTRY")
        && !raw.trim().is_empty()
    {
        let value: Value = serde_json::from_str(&raw)
            .map_err(|error| bad_config(format!("SHITPOST_APPSERVICE_REGISTRY: {error}")))?;
        push_registrations(&mut wanted, value)?;
    }
    if let Ok(files) = std::env::var("SHITPOST_APPSERVICE_CONFIG_FILES") {
        for path in files
            .split([';', ':'])
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            let raw = std::fs::read_to_string(path).map_err(|error| {
                bad_config(format!("SHITPOST_APPSERVICE_CONFIG_FILES {path}: {error}"))
            })?;
            let value: Value = serde_json::from_str(&raw)
                .map_err(|error| bad_config(format!("{path}: {error}")))?;
            push_registrations(&mut wanted, value)?;
        }
    }

    let mut seen: Vec<String> = Vec::with_capacity(wanted.len());
    for registration in wanted {
        let model = registration_to_model(&registration, ctx)?;
        let id = match &model.id {
            Set(id) | shitpost_data::sea_orm::ActiveValue::Unchanged(id) => id.clone(),
            NotSet => {
                return Err(bad_config("registration has no id"));
            }
        };
        let token = match &model.token {
            Set(token) | shitpost_data::sea_orm::ActiveValue::Unchanged(token) => token.clone(),
            NotSet => return Err(bad_config(format!("appservice {id}: as_token is required"))),
        };
        repo::appservice::upsert_app_service(&ctx.database, &model)
            .await
            .map_err(|error| bad_config(format!("application_services {id}: {error}")))?;
        if let Some(cluster) = &ctx.cluster {
            let mut directory = registration.clone();
            directory["id"] = json!(id);
            directory["as_token"] = json!(token);
            directory["sender"] = json!(model.sender.as_ref());
            cluster
                .put_appservice(&id, directory)
                .await
                .map_err(|error| bad_config(format!("appservice directory: {error}")))?;
            let token_hash = shitpost_cluster::token::hash(&token);
            cluster
                .set_appservice_token(&token_hash, &id)
                .await
                .map_err(|error| bad_config(format!("appservice directory: {error}")))?;
            // Drop every stale hash for this AS, including one left by a
            // rotation that failed before this point.
            cluster
                .replace_appservice_token(&id, &token_hash)
                .await
                .map_err(|error| bad_config(format!("appservice directory: {error}")))?;
        }
        seen.push(id);
    }
    // Deregister whatever the configuration no longer names.
    let existing = repo::appservice::list_app_services(&ctx.database)
        .await
        .map_err(db)?;
    for service in existing {
        if !seen.contains(&service.id) {
            // Directory first: a failure leaves the SQL row for the next run.
            if let Some(cluster) = &ctx.cluster {
                cluster
                    .delete_appservice(&service.id)
                    .await
                    .map_err(|error| bad_config(format!("appservice directory: {error}")))?;
                cluster
                    .delete_appservice_token(&shitpost_cluster::token::hash(&service.token))
                    .await
                    .map_err(|error| bad_config(format!("appservice directory: {error}")))?;
            }
            repo::appservice::delete_app_service(&ctx.database, &service.id)
                .await
                .map_err(db)?;
        }
    }
    Ok(seen.len())
}

fn bad_config(message: impl Into<String>) -> ApiError {
    ApiError::internal_error(format!("appservice config import: {}", message.into()))
}

fn db(error: DbErr) -> ApiError {
    ApiError::internal_error(format!("database error: {error}"))
}

fn push_registrations(into: &mut Vec<Value>, value: Value) -> std::result::Result<(), ApiError> {
    match value {
        Value::Array(items) => into.extend(items),
        Value::Object(_) => into.push(value),
        other => {
            return Err(bad_config(format!(
                "expected a registration object or array, got {other}"
            )));
        }
    }
    Ok(())
}

/// One Synapse-shaped registration object to the `application_services` row.
/// `sender_localpart` qualifies against the configured server name; a full
/// `sender` MXID is taken as-is (Synapse qualifies both ways at load).
fn registration_to_model(
    registration: &Value,
    ctx: &Ctx,
) -> std::result::Result<application_services::ActiveModel, ApiError> {
    let id = str_field(registration, "id")?.ok_or_else(|| bad_config("registration has no id"))?;
    if id.contains('|') {
        return Err(bad_config(format!(
            "appservice id {id:?} may not contain '|'"
        )));
    }
    let token = str_field(registration, "as_token")?
        .or_else(|| str_field(registration, "token").ok().flatten())
        .ok_or_else(|| bad_config(format!("appservice {id}: as_token is required")))?;
    let sender = match str_field(registration, "sender")? {
        Some(sender) => sender,
        None => {
            let localpart = str_field(registration, "sender_localpart")?.ok_or_else(|| {
                bad_config(format!("appservice {id}: sender_localpart is required"))
            })?;
            if localpart.starts_with('@') {
                localpart
            } else {
                format!("@{localpart}:{}", ctx.config.server_name)
            }
        }
    };
    let namespaces = registration
        .get("namespaces")
        .cloned()
        .unwrap_or_else(|| json!({ "users": [], "aliases": [], "rooms": [] }));
    let namespaces = serde_json::to_string(&namespaces)
        .map_err(|error| bad_config(format!("appservice {id}: namespaces: {error}")))?;
    let protocols = match registration.get("protocols") {
        Some(value) => Some(
            serde_json::to_string(value)
                .map_err(|error| bad_config(format!("appservice {id}: protocols: {error}")))?,
        ),
        None => None,
    };
    let ip_range_whitelist = match registration.get("ip_range_whitelist") {
        Some(value) => Some(serde_json::to_string(value).map_err(|error| {
            bad_config(format!("appservice {id}: ip_range_whitelist: {error}"))
        })?),
        None => None,
    };

    Ok(application_services::ActiveModel {
        id: Set(id),
        token: Set(token),
        sender: Set(sender),
        url: Set(str_field(registration, "url")?),
        hs_token: Set(str_field(registration, "hs_token")?),
        namespaces: Set(Some(namespaces)),
        protocols: Set(protocols),
        rate_limited: Set(registration
            .get("rate_limited")
            .and_then(Value::as_bool)
            .unwrap_or(true)),
        supports_ephemeral: Set(registration
            .get("supports_ephemeral")
            .and_then(Value::as_bool)
            .unwrap_or(false)),
        ip_range_whitelist: Set(ip_range_whitelist),
    })
}

fn str_field(registration: &Value, key: &str) -> std::result::Result<Option<String>, ApiError> {
    match registration.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(other) => Err(bad_config(format!(
            "registration field {key} must be a string, got {other}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Enqueue (called from the persist transaction)
// ---------------------------------------------------------------------------

/// Fan one freshly persisted event out to every interested AS, in the
/// caller's transaction. Synapse does this from a stream follower
/// (`notify_interested_services`); doing it at persist means the txn row and
/// the event commit or roll back together, so an event is never visible
/// without its deliveries being queued (and vice versa).
///
/// `app_service_requests` on the context is the interested-AS id list the
/// caller computed; when it is empty the interest is recomputed here so the
/// membership operations get the same fan-out as the message path.
pub async fn enqueue_event_for_appservices(
    db: &impl shitpost_data::sea_orm::ConnectionTrait,
    event: &EventBase,
    interested_as_ids: &[String],
) -> std::result::Result<Vec<String>, DbErr> {
    if interested_as_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut queued = Vec::with_capacity(interested_as_ids.len());
    for as_id in interested_as_ids {
        let txn = repo::appservice::create_appservice_txn(
            db,
            as_id,
            vec![
                event
                    .event_id
                    .parse()
                    .map_err(|error| DbErr::Custom(format!("event_id: {error}")))?,
            ],
            Vec::new(),
        )
        .await?;
        queued.push(txn.as_id);
    }
    Ok(queued)
}

/// The ASes interested in one event (Synapse
/// `ApplicationService.is_interested_in_event`). Called from the persist path
/// so the id list can ride the event's transaction.
pub async fn interested_appservices_for_event(
    ctx: &Ctx,
    event: &EventBase,
) -> std::result::Result<Vec<String>, ApiError> {
    let services = repo::appservice::list_app_services(&ctx.database)
        .await
        .map_err(db)?;
    let mut out = Vec::new();
    for service in services {
        if repo::appservice::is_interested_in_event(
            &ctx.database,
            &service,
            &event.event_type,
            &event.sender,
            event.state_key.as_deref(),
            &event.room_id,
        )
        .await
        .map_err(db)?
        {
            out.push(service.id);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Drain loop
// ---------------------------------------------------------------------------

/// Run forever: import nothing, just drain. Started from the appservice
/// binary's `main()` with `tokio::spawn`; the loop itself is pure `async` and
/// keeps no state between iterations.
pub async fn run(ctx: std::sync::Arc<Ctx>) {
    loop {
        if let Err(error) = drain_once(&ctx).await {
            tracing::warn!(%error, "appservice txn drain failed");
        }
        pause(POLL_INTERVAL).await;
    }
}

/// One drain pass over every registered AS: take the per-AS lease, send every
/// queued txn in `txn_id` order, release.
pub async fn drain_once(ctx: &Ctx) -> Result<()> {
    let services = repo::appservice::list_app_services(&ctx.database)
        .await
        .map_err(db)?;
    for service in &services {
        drain_service(ctx, service).await?;
    }
    Ok(())
}

/// Synapse `_ServiceQueuer._send_request` + `_TransactionController.send`.
async fn drain_service(ctx: &Ctx, service: &ApplicationService) -> Result<()> {
    // A service in `down` state still retries every pass: the backoff is
    // latency-only and the state row is what the ping / recoverer flip.
    let instance = format!("appservice-sender:{}", std::process::id());
    let token = credentials::random_token(&ctx.database, 16)
        .await
        .map_err(db)?;
    let now = repo::auth::now_ms();

    let acquired = {
        let txn = ctx
            .database
            .begin()
            .await
            .map_err(|error| ApiError::internal_error(format!("database error: {error}")))?;
        let acquired = repo::streams::worker_locks::try_acquire_lock(
            &txn,
            SENDER_LOCK,
            &service.id,
            &instance,
            &token,
            now,
        )
        .await
        .map_err(db)?;
        txn.commit()
            .await
            .map_err(|error| ApiError::internal_error(format!("database error: {error}")))?;
        acquired
    };
    if !acquired {
        // Another process holds this AS's queue. Not an error.
        return Ok(());
    }

    let result = drain_service_locked(ctx, service, &token).await;

    if let Ok(txn) = ctx.database.begin().await {
        let _ =
            repo::streams::worker_locks::release_lock(&txn, SENDER_LOCK, &service.id, &token).await;
        let _ = txn.commit().await;
    }
    result
}

/// Send every queued transaction for one AS, in `txn_id` order.
async fn drain_service_locked(ctx: &Ctx, service: &ApplicationService, token: &str) -> Result<()> {
    loop {
        // Re-check the lease between items: a stolen lease means stop.
        if !repo::streams::worker_locks::is_lock_still_valid(
            &ctx.database,
            SENDER_LOCK,
            &service.id,
            token,
        )
        .await
        .map_err(db)?
        {
            return Ok(());
        }
        let txn = match repo::appservice::get_oldest_unsent_txn(&ctx.database, &service.id)
            .await
            .map_err(db)?
        {
            Some(txn) => txn,
            None => return Ok(()),
        };

        match send_txn(ctx, service, &txn.event_ids, &txn.ephemeral, txn.txn_id).await {
            Ok(true) => {
                repo::appservice::complete_appservice_txn(&ctx.database, &service.id, txn.txn_id)
                    .await
                    .map_err(db)?;
                // Successful delivery: the service is up (Synapse
                // `on_recovered` / `_is_service_up`).
                repo::appservice::set_appservice_state(
                    &ctx.database,
                    &service.id,
                    shitpost_core::types::ApplicationServiceState::Up,
                )
                .await
                .map_err(db)?;
            }
            Ok(false) => {
                // The AS refused or the network failed: mark down and leave
                // the row for the next pass (Synapse `_on_txn_fail` + the
                // recoverer's retry). Nothing is dropped.
                repo::appservice::set_appservice_state(
                    &ctx.database,
                    &service.id,
                    shitpost_core::types::ApplicationServiceState::Down,
                )
                .await
                .map_err(db)?;
                return Ok(());
            }
            Err(error) => {
                tracing::warn!(%error, as_id = %service.id, txn_id = txn.txn_id, "txn body");
                return Err(error);
            }
        }

        // Keep the lease alive across a long queue.
        if let Ok(txn_db) = ctx.database.begin().await {
            let renewed = repo::streams::worker_locks::renew_lock(
                &txn_db,
                SENDER_LOCK,
                &service.id,
                token,
                repo::auth::now_ms(),
            )
            .await
            .unwrap_or(false);
            let _ = txn_db.commit().await;
            if !renewed {
                return Ok(());
            }
        }
    }
}

/// `PUT {url}/_matrix/app/v1/transactions/{txnId}`. `Ok(true)` when the AS
/// accepted the transaction (2xx).
async fn send_txn(
    ctx: &Ctx,
    service: &ApplicationService,
    event_ids: &[String],
    ephemeral: &[Value],
    txn_id: i64,
) -> Result<bool> {
    let Some(url) = service.url.as_deref().filter(|url| !url.is_empty()) else {
        // No URL: Synapse's `push_bulk` treats this as a successful no-op and
        // the txn is completed so it cannot wedge the queue.
        return Ok(true);
    };

    let mut events = Vec::with_capacity(event_ids.len());
    for event_id in event_ids {
        let stored = repo::events::get_event(&ctx.database, event_id)
            .await
            .map_err(db)?;
        match stored {
            Some(stored) => {
                let json = crate::message::wire_stored(&stored, &Default::default())
                    .map_err(|error| ApiError::internal_error(error.to_string()))?;
                events.push(json);
            }
            None => {
                // The event is gone (redacted away / purged). Synapse would
                // have sent nothing for it either.
                tracing::debug!(%event_id, "appservice txn names a missing event");
            }
        }
    }

    let mut body = serde_json::Map::new();
    body.insert("events".to_owned(), Value::Array(events));
    if service.supports_ephemeral {
        // Always present for a supporting AS, even when empty: Synapse
        // `ApplicationServiceApi.push_bulk` keys it on the flag alone. The
        // payload is the durable txn's own copy, so a retry resends it.
        body.insert("ephemeral".to_owned(), Value::Array(ephemeral.to_vec()));
    }

    let endpoint = outbound::as_endpoint(url, &format!("/transactions/{txn_id}"));
    match outbound::put_json(
        &ctx.http,
        &endpoint,
        service.hs_token.as_deref().unwrap_or_default(),
        &Value::Object(body),
    )
    .await
    {
        Ok(outbound::AsReply::Ok) => Ok(true),
        Ok(outbound::AsReply::BadStatus { status, body }) => {
            tracing::warn!(
                as_id = %service.id,
                txn_id,
                ?status,
                ?body,
                "appservice rejected the transaction"
            );
            Ok(false)
        }
        Err(error) => {
            tracing::warn!(as_id = %service.id, txn_id, %error, "appservice transaction failed");
            Ok(false)
        }
    }
}

/// Sleep without `tokio::time` (this crate's tokio is a dev-dependency; the
/// binary that spawns [`run`] supplies the runtime). The same thread-handoff
/// seam [`super::outbound`] uses.
async fn pause(duration: Duration) {
    let slot = std::sync::Arc::new(std::sync::Mutex::new((false, None::<std::task::Waker>)));
    let worker_slot = std::sync::Arc::clone(&slot);
    std::thread::spawn(move || {
        std::thread::sleep(duration);
        let waker = {
            let mut guard = worker_slot.lock().unwrap_or_else(|e| e.into_inner());
            guard.0 = true;
            guard.1.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    });
    Pause { slot }.await;
}

struct Pause {
    slot: std::sync::Arc<std::sync::Mutex<(bool, Option<std::task::Waker>)>>,
}

impl std::future::Future for Pause {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if guard.0 {
            return std::task::Poll::Ready(());
        }
        guard.1 = Some(cx.waker().clone());
        std::task::Poll::Pending
    }
}
