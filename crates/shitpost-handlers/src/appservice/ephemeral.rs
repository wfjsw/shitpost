//! Ephemeral fan-out to application services (Synapse
//! `handlers/appservice.py:_notify_interested_services_ephemeral`).
//!
//! Writers call one of the `notify_*` functions AFTER their own durable write
//! landed; each one queues a durable `application_services_txns` row carrying
//! the EDU JSON for every registered AS that declared `supports_ephemeral` and
//! is interested in the room / user namespace. [`super::background`] sends and
//! retries those rows like any other transaction, so a crash between the write
//! and the send cannot lose an EDU.
//!
//! Cursors: receipts and presence advance the per-AS durable positions on
//! `application_services_state` (`read_receipt_stream_id`, `presence_stream_id`)
//! under the AS's row lock, exactly like Synapse's
//! `set_appservice_stream_type_pos`. The cursor moves only after the payload is
//! in a txn row, so a failed send retries the row rather than skipping it.
//! Typing has no durable stream (it lives in Redis with a TTL); like Synapse
//! the latest typing set is read fresh and enqueued, without persisting a
//! position.
//!
//! Interest: Synapse `ApplicationService.is_interested_in_room` (room-id
//! namespace, aliases, local member namespace) for typing and receipts, and
//! `is_interested_in_presence` (user namespace, or any of the user's rooms is
//! an interested room) for presence. `m.read.private` receipts are stripped of
//! users outside the AS's user namespace (Synapse
//! `ReceiptEventSource._filter_private_receipts`).

use serde_json::{Value, json};
use shitpost_core::types::{ApplicationService, AsStreamType, UserPresenceState};
use shitpost_data::repo;
use shitpost_data::sea_orm::{ConnectionTrait, DbErr, TransactionTrait};

use crate::Ctx;

/// Synapse `MAX_EPHEMERAL_EVENTS_PER_TRANSACTION`.
pub const MAX_EPHEMERAL: u64 = 100;

/// Bound on the number of capped pages one notification drains before leaving
/// the rest to the next notification; 1000 EDUs is already far beyond a live
/// burst and keeps a single call's transaction short.
const MAX_PAGES: u32 = 10;

/// Queue the current typing set of `room_id`. Best effort: a Redis or SQL
/// failure is logged and never fails the caller's request.
pub async fn notify_typing(ctx: &Ctx, room_id: &str) {
    if !ctx.temp.is_available() {
        return;
    }
    match ctx.temp.typing_in_room(room_id).await {
        Ok(typing) => enqueue_typing(ctx, room_id, &typing.user_ids).await,
        Err(error) => tracing::debug!(%error, %room_id, "appservice typing read"),
    }
}

/// The writing half of [`notify_typing`], separated so tests without Redis can
/// supply the set the writer would have read back.
pub async fn enqueue_typing(ctx: &Ctx, room_id: &str, user_ids: &[String]) {
    let edu = json!({
        "type": "m.typing",
        "room_id": room_id,
        "content": { "user_ids": user_ids },
    });
    for service in supporting_services(ctx).await {
        match is_interested_in_room(&ctx.database, &service, room_id).await {
            Ok(true) => {}
            Ok(false) => continue,
            Err(error) => {
                tracing::warn!(%error, as_id = %service.id, "appservice typing interest");
                continue;
            }
        }
        match repo::appservice::create_appservice_txn(
            &ctx.database,
            &service.id,
            Vec::new(),
            vec![edu.clone()],
        )
        .await
        {
            Ok(txn) => {
                tracing::debug!(as_id = %service.id, txn_id = txn.txn_id, "queued typing EDU")
            }
            Err(error) => {
                tracing::warn!(%error, as_id = %service.id, "queue typing EDU");
            }
        }
    }
}

/// Queue every receipt in `(per-AS cursor, new_token]` the AS may see.
pub async fn notify_receipt(ctx: &Ctx, new_token: i64) {
    for service in supporting_services(ctx).await {
        if let Err(error) = enqueue_receipts(ctx, &service, new_token).await {
            tracing::warn!(%error, as_id = %service.id, "queue receipt EDUs");
        }
    }
}

/// Queue presence updates for `users` in `(per-AS cursor, new_token]`.
pub async fn notify_presence(ctx: &Ctx, users: &[String], new_token: i64) {
    if users.is_empty() {
        return;
    }
    for service in supporting_services(ctx).await {
        if let Err(error) = enqueue_presence(ctx, &service, new_token).await {
            tracing::warn!(%error, as_id = %service.id, "queue presence EDUs");
        }
    }
}

// ---------------------------------------------------------------------------
// enqueue
// ---------------------------------------------------------------------------

async fn supporting_services(ctx: &Ctx) -> Vec<ApplicationService> {
    match repo::appservice::list_app_services(&ctx.database).await {
        Ok(services) => services
            .into_iter()
            .filter(|service| service.supports_ephemeral)
            .collect(),
        Err(error) => {
            tracing::warn!(%error, "appservice ephemeral registry");
            Vec::new()
        }
    }
}

/// One receipt page loop for one AS. The AS row lock serialises concurrent
/// notifications; the cursor is read after it and advanced only after the
/// page's EDUs are in a txn row.
async fn enqueue_receipts(
    ctx: &Ctx,
    service: &ApplicationService,
    new_token: i64,
) -> Result<(), DbErr> {
    let txn = ctx.database.begin().await?;
    repo::appservice::lock_appservice_state(&txn, &service.id).await?;
    let mut from = repo::appservice::get_type_stream_id_for_appservice(
        &txn,
        &service.id,
        AsStreamType::ReadReceipt,
    )
    .await?;
    for _ in 0..MAX_PAGES {
        if from >= new_token {
            break;
        }
        let (edus, reached) = repo::ephemeral::get_linearized_receipts_for_all_rooms(
            &txn,
            from,
            new_token,
            MAX_EPHEMERAL,
        )
        .await?;
        if reached <= from {
            break;
        }
        let mut visible = Vec::with_capacity(edus.len());
        for edu in edus {
            let Some(room_id) = edu["room_id"].as_str() else {
                continue;
            };
            if is_interested_in_room(&txn, service, room_id).await? {
                visible.push(edu);
            }
        }
        let visible = filter_private_receipts(visible, service);
        if !visible.is_empty() {
            repo::appservice::create_appservice_txn(&txn, &service.id, Vec::new(), visible).await?;
        }
        repo::appservice::set_appservice_stream_type_pos(
            &txn,
            &service.id,
            AsStreamType::ReadReceipt,
            Some(reached),
        )
        .await?;
        from = reached;
    }
    txn.commit().await
}

/// One presence page loop for one AS (same locking / cursor shape as
/// [`enqueue_receipts`]).
async fn enqueue_presence(
    ctx: &Ctx,
    service: &ApplicationService,
    new_token: i64,
) -> Result<(), DbErr> {
    let txn = ctx.database.begin().await?;
    repo::appservice::lock_appservice_state(&txn, &service.id).await?;
    let mut from = repo::appservice::get_type_stream_id_for_appservice(
        &txn,
        &service.id,
        AsStreamType::Presence,
    )
    .await?;
    let now = repo::auth::now_ms();
    for _ in 0..MAX_PAGES {
        if from >= new_token {
            break;
        }
        let rows = repo::ephemeral::get_presence_for_users_since_limited(
            &txn,
            from,
            new_token,
            Some(MAX_EPHEMERAL),
        )
        .await?;
        let reached = if rows.len() as u64 == MAX_EPHEMERAL {
            rows.last().map_or(from, |(stream_id, _)| *stream_id)
        } else {
            new_token
        };
        if reached <= from {
            break;
        }
        let mut edus = Vec::new();
        for (_, state) in &rows {
            if is_interested_in_presence(&txn, service, &state.user_id).await? {
                edus.push(presence_edu(state, now));
            }
        }
        if !edus.is_empty() {
            repo::appservice::create_appservice_txn(&txn, &service.id, Vec::new(), edus).await?;
        }
        repo::appservice::set_appservice_stream_type_pos(
            &txn,
            &service.id,
            AsStreamType::Presence,
            Some(reached),
        )
        .await?;
        from = reached;
    }
    txn.commit().await
}

// ---------------------------------------------------------------------------
// interest + EDU shapes
// ---------------------------------------------------------------------------

/// Synapse `ApplicationService.is_interested_in_room`: room-id namespace, an
/// alias namespace, or a local member in the user namespace.
async fn is_interested_in_room(
    db: &impl ConnectionTrait,
    service: &ApplicationService,
    room_id: &str,
) -> Result<bool, DbErr> {
    if repo::appservice::is_room_id_in_namespace(service, room_id) {
        return Ok(true);
    }
    for alias in repo::rooms::get_aliases_for_room(db, room_id).await? {
        if repo::appservice::is_room_alias_in_namespace(service, &alias) {
            return Ok(true);
        }
    }
    let users = repo::rooms::get_local_users_in_room(db, room_id).await?;
    Ok(!repo::appservice::filter_interested_users(service, &users).is_empty())
}

/// Synapse `ApplicationService.is_interested_in_presence`: the user namespace
/// (or the AS sender), or any room the user is joined to is an interested
/// room.
async fn is_interested_in_presence(
    db: &impl ConnectionTrait,
    service: &ApplicationService,
    user_id: &str,
) -> Result<bool, DbErr> {
    if repo::appservice::is_interested_in_user_str(service, user_id) {
        return Ok(true);
    }
    for room_id in repo::rooms::get_rooms_for_user(db, user_id).await? {
        if is_interested_in_room(db, service, &room_id).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Synapse `ReceiptEventSource._filter_private_receipts` for one AS: an
/// `m.read.private` receipt is only visible when its user is in the AS's user
/// namespace (announcement rooms are not modelled, so every room is filtered).
/// Empty types / events / rooms are dropped.
fn filter_private_receipts(edus: Vec<Value>, service: &ApplicationService) -> Vec<Value> {
    const PRIVATE: &str = "m.read.private";
    edus.into_iter()
        .filter_map(|mut edu| {
            let content = edu["content"].as_object_mut()?;
            content.retain(|_, event| {
                let Some(types) = event.as_object_mut() else {
                    return false;
                };
                types.retain(|receipt_type, users| {
                    if receipt_type != PRIVATE {
                        return true;
                    }
                    let Some(users) = users.as_object_mut() else {
                        return false;
                    };
                    users.retain(|user, _| {
                        repo::appservice::is_interested_in_user_str(service, user)
                    });
                    !users.is_empty()
                });
                !types.is_empty()
            });
            (!content.is_empty()).then_some(edu)
        })
        .collect()
}

/// Synapse `format_user_presence_state(event, now, include_user_id=False)`
/// inside the AS EDU wrapper.
fn presence_edu(state: &UserPresenceState, now: i64) -> Value {
    let mut content = json!({ "presence": state.state });
    content["last_active_ago"] = json!(now.saturating_sub(state.last_active_ts));
    if let Some(status_msg) = &state.status_msg {
        content["status_msg"] = json!(status_msg);
    }
    if state.state == "online" {
        content["currently_active"] = json!(state.currently_active);
    }
    json!({
        "type": "m.presence",
        "sender": state.user_id,
        "content": content,
    })
}

#[cfg(test)]
mod tests {
    //! Supported vs unsupported AS and namespace filtering, against SQLite
    //! in-memory through the real repo path.

    use std::path::PathBuf;
    use std::time::Duration;

    use serde_json::{Value as JsonValue, json};
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::entity::{
        application_services, application_services_txns, local_current_membership,
    };
    use shitpost_data::sea_orm::ActiveValue::Set;
    use shitpost_data::sea_orm::{
        ColumnTrait, ConnectOptions, ConnectionTrait, Database, DatabaseConnection, EntityTrait,
        QueryFilter,
    };

    use super::*;

    fn split_sql(sql: &str) -> Vec<String> {
        let mut stripped = String::new();
        for line in sql.lines() {
            match line.find("--") {
                Some(idx) => stripped.push_str(&line[..idx]),
                None => stripped.push_str(line),
            }
            stripped.push('\n');
        }
        stripped
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        // One connection: the enqueue transaction reads through `&txn`, and a
        // second pooled connection would deadlock against it.
        options
            .max_connections(1)
            .min_connections(1)
            .sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../shitpost-data/src/migrations");
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .expect("migrations dir")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "sql"))
            .collect();
        files.sort();
        for file in files {
            let sql = std::fs::read_to_string(&file).expect("read migration");
            for statement in split_sql(&sql) {
                db.execute_unprepared(&statement)
                    .await
                    .unwrap_or_else(|error| panic!("migration {} failed: {error}", file.display()));
            }
        }
        db
    }

    async fn test_ctx() -> Ctx {
        let config = shitpost_core::Config {
            public_base_url: None,
            ldap: shitpost_core::config::LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            idp: IdpConfig::default(),
            threepid: ThreepidConfig::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: MediaConfig::default(),
            registration: RegistrationConfig::default(),
            turn: Box::new(TurnConfig::default()),
            ephemeral: EphemeralConfig {
                typing_timeout: Duration::from_secs(2 * 60),
                presence_timeout: Duration::from_secs(60),
            },
            ..Default::default()
        };
        Ctx::new(config, test_db().await).await.unwrap()
    }

    async fn register_as(ctx: &Ctx, id: &str, supports_ephemeral: bool, namespaces: JsonValue) {
        let model = application_services::ActiveModel {
            id: Set(id.to_owned()),
            token: Set(format!("tok-{id}")),
            sender: Set(format!("@{id}as:example.org")),
            url: Set(None),
            hs_token: Set(Some("hs-tok".to_owned())),
            namespaces: Set(Some(namespaces.to_string())),
            protocols: Set(None),
            rate_limited: Set(false),
            supports_ephemeral: Set(supports_ephemeral),
            ip_range_whitelist: Set(None),
        };
        repo::appservice::upsert_app_service(&ctx.database, &model)
            .await
            .expect("upsert appservice");
    }

    async fn queued(ctx: &Ctx, as_id: &str) -> Vec<application_services_txns::Model> {
        application_services_txns::Entity::find()
            .filter(application_services_txns::Column::AsId.eq(as_id))
            .all(&ctx.database)
            .await
            .expect("queued txns")
    }

    async fn ephemeral_of(ctx: &Ctx, as_id: &str) -> Vec<JsonValue> {
        queued(ctx, as_id)
            .await
            .into_iter()
            .flat_map(|row| {
                serde_json::from_str::<Vec<JsonValue>>(&row.ephemeral.unwrap_or_default())
                    .expect("ephemeral json")
            })
            .collect()
    }

    async fn receipt(ctx: &Ctx, room_id: &str, user_id: &str, receipt_type: &str) -> i64 {
        let room: ruma::OwnedRoomId = room_id.try_into().unwrap();
        let user: ruma::OwnedUserId = user_id.try_into().unwrap();
        let event: ruma::OwnedEventId = format!("$e{}:example.org", rand_suffix())
            .try_into()
            .unwrap();
        repo::ephemeral::insert_receipt(
            &ctx.database,
            &room,
            receipt_type,
            &user,
            std::slice::from_ref(&event),
            None,
            json!({}),
        )
        .await
        .expect("receipt")
        .expect("newer receipt")
        .stream_id
    }

    fn rand_suffix() -> String {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        NEXT.fetch_add(1, Ordering::Relaxed).to_string()
    }

    async fn join(ctx: &Ctx, user_id: &str, room_id: &str) {
        local_current_membership::Entity::insert(local_current_membership::ActiveModel {
            user_id: Set(user_id.to_owned()),
            room_id: Set(room_id.to_owned()),
            event_id: Set(format!("$m{}:example.org", rand_suffix())),
            membership: Set("join".to_owned()),
            event_stream_ordering: Set(None),
        })
        .exec(&ctx.database)
        .await
        .expect("membership");
    }

    async fn presence(ctx: &Ctx, user_id: &str, state: &str) -> i64 {
        let now = repo::auth::now_ms();
        let update = UserPresenceState {
            user_id: user_id.to_owned(),
            state: state.to_owned(),
            last_active_ts: now,
            last_user_sync_ts: now,
            status_msg: None,
            currently_active: state == "online",
        };
        repo::ephemeral::update_presence(&ctx.database, std::slice::from_ref(&update))
            .await
            .expect("presence")
            .1
    }

    fn rooms(regex: &str) -> JsonValue {
        json!({ "rooms": [{ "regex": regex, "exclusive": false }] })
    }

    fn users(regex: &str) -> JsonValue {
        json!({ "users": [{ "regex": regex, "exclusive": false }] })
    }

    #[tokio::test]
    async fn unsupported_as_gets_no_ephemeral_txn() {
        let ctx = test_ctx().await;
        register_as(&ctx, "quiet", false, rooms("!app_.*")).await;
        register_as(&ctx, "loud", true, rooms("!app_.*")).await;

        // Receipt cursors start at 1 and ids at 1, so the first row is the
        // seed; the second is what a fresh AS window carries.
        receipt(&ctx, "!app_x:example.org", "@alice:example.org", "m.read").await;
        let token = receipt(&ctx, "!app_x:example.org", "@bob:example.org", "m.read").await;
        notify_receipt(&ctx, token).await;

        assert!(queued(&ctx, "quiet").await.is_empty());
        let rows = queued(&ctx, "loud").await;
        assert_eq!(rows.len(), 1);
        let ephemeral = ephemeral_of(&ctx, "loud").await;
        assert_eq!(ephemeral[0]["type"], "m.receipt");
        assert_eq!(ephemeral[0]["room_id"], "!app_x:example.org");

        assert_eq!(
            repo::appservice::get_type_stream_id_for_appservice(
                &ctx.database,
                "loud",
                AsStreamType::ReadReceipt
            )
            .await
            .unwrap(),
            token
        );
        assert_eq!(
            repo::appservice::get_type_stream_id_for_appservice(
                &ctx.database,
                "quiet",
                AsStreamType::ReadReceipt
            )
            .await
            .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn receipts_are_filtered_by_room_namespace() {
        let ctx = test_ctx().await;
        register_as(&ctx, "as", true, rooms("!app_.*")).await;

        receipt(&ctx, "!app_x:example.org", "@alice:example.org", "m.read").await;
        receipt(&ctx, "!other:example.org", "@alice:example.org", "m.read").await;
        let token = receipt(&ctx, "!app_x:example.org", "@bob:example.org", "m.read").await;
        notify_receipt(&ctx, token).await;

        let ephemeral = ephemeral_of(&ctx, "as").await;
        assert_eq!(ephemeral.len(), 1);
        assert_eq!(ephemeral[0]["room_id"], "!app_x:example.org");
        // The skipped room's receipt is still consumed by the cursor.
        assert_eq!(
            repo::appservice::get_type_stream_id_for_appservice(
                &ctx.database,
                "as",
                AsStreamType::ReadReceipt
            )
            .await
            .unwrap(),
            token
        );
    }

    #[tokio::test]
    async fn private_receipts_of_other_users_are_stripped() {
        let ctx = test_ctx().await;
        register_as(&ctx, "as", true, users("@app_.*")).await;
        // The room is interesting through the member namespace.
        join(&ctx, "@app_one:example.org", "!room:example.org").await;

        // id 1 is the cursor seed and is skipped.
        receipt(&ctx, "!room:example.org", "@app_one:example.org", "m.read").await;
        receipt(&ctx, "!room:example.org", "@other:example.org", "m.read").await;
        receipt(
            &ctx,
            "!room:example.org",
            "@other:example.org",
            "m.read.private",
        )
        .await;
        let token = receipt(
            &ctx,
            "!room:example.org",
            "@app_one:example.org",
            "m.read.private",
        )
        .await;
        notify_receipt(&ctx, token).await;

        let ephemeral = ephemeral_of(&ctx, "as").await;
        assert_eq!(ephemeral.len(), 1);
        let content = ephemeral[0]["content"].as_object().unwrap();
        // Each receipt names its own event, so collect the users per type
        // across every event of the room.
        let mut shared = std::collections::HashSet::new();
        let mut private = std::collections::HashSet::new();
        for event in content.values() {
            let event = event.as_object().unwrap();
            for (name, users) in event {
                let users = users.as_object().unwrap();
                let into = if name == "m.read" {
                    &mut shared
                } else {
                    &mut private
                };
                into.extend(users.keys().cloned());
            }
        }
        assert!(shared.contains("@other:example.org"));
        assert!(private.contains("@app_one:example.org"));
        assert!(!private.contains("@other:example.org"));
    }

    #[tokio::test]
    async fn presence_follows_user_namespace() {
        let ctx = test_ctx().await;
        register_as(&ctx, "as", true, users("@app_.*")).await;
        register_as(&ctx, "quiet", false, users("@app_.*")).await;

        // id 1 is the cursor seed and is skipped; both later rows are in the
        // window, but only the namespaced user may be emitted.
        presence(&ctx, "@app_one:example.org", "online").await;
        presence(&ctx, "@other:example.org", "online").await;
        let token = presence(&ctx, "@app_two:example.org", "online").await;
        notify_presence(
            &ctx,
            &[
                "@other:example.org".to_owned(),
                "@app_two:example.org".to_owned(),
            ],
            token,
        )
        .await;

        let ephemeral = ephemeral_of(&ctx, "as").await;
        assert_eq!(ephemeral.len(), 1);
        assert_eq!(ephemeral[0]["type"], "m.presence");
        assert_eq!(ephemeral[0]["sender"], "@app_two:example.org");
        assert!(queued(&ctx, "quiet").await.is_empty());
        assert_eq!(
            repo::appservice::get_type_stream_id_for_appservice(
                &ctx.database,
                "as",
                AsStreamType::Presence
            )
            .await
            .unwrap(),
            token
        );
    }

    #[tokio::test]
    async fn presence_follows_a_joined_room_namespace() {
        let ctx = test_ctx().await;
        register_as(&ctx, "as", true, rooms("!app_.*")).await;
        join(&ctx, "@bob:example.org", "!app_room:example.org").await;

        presence(&ctx, "@bob:example.org", "online").await;
        let token = presence(&ctx, "@bob:example.org", "unavailable").await;
        notify_presence(&ctx, &["@bob:example.org".to_owned()], token).await;

        let ephemeral = ephemeral_of(&ctx, "as").await;
        assert_eq!(ephemeral.len(), 1);
        assert_eq!(ephemeral[0]["sender"], "@bob:example.org");
    }

    #[tokio::test]
    async fn typing_follows_room_namespace() {
        let ctx = test_ctx().await;
        register_as(&ctx, "as", true, rooms("!app_.*")).await;
        register_as(&ctx, "quiet", false, rooms("!app_.*")).await;

        enqueue_typing(
            &ctx,
            "!other:example.org",
            &["@alice:example.org".to_owned()],
        )
        .await;
        enqueue_typing(
            &ctx,
            "!app_x:example.org",
            &["@alice:example.org".to_owned()],
        )
        .await;

        let ephemeral = ephemeral_of(&ctx, "as").await;
        assert_eq!(ephemeral.len(), 1);
        assert_eq!(ephemeral[0]["type"], "m.typing");
        assert_eq!(ephemeral[0]["room_id"], "!app_x:example.org");
        assert_eq!(ephemeral[0]["content"]["user_ids"][0], "@alice:example.org");
        assert!(queued(&ctx, "quiet").await.is_empty());
    }

    #[tokio::test]
    async fn receipt_pages_are_capped() {
        let ctx = test_ctx().await;
        register_as(&ctx, "as", true, rooms("!app_.*")).await;

        let mut token = 1;
        for index in 0..105 {
            token = receipt(
                &ctx,
                &format!("!app_{index}:example.org"),
                "@alice:example.org",
                "m.read",
            )
            .await;
        }
        notify_receipt(&ctx, token).await;

        let rows = queued(&ctx, "as").await;
        let sizes: Vec<usize> = rows
            .iter()
            .map(|row| {
                serde_json::from_str::<Vec<JsonValue>>(&row.ephemeral.clone().unwrap_or_default())
                    .unwrap()
                    .len()
            })
            .collect();
        // 105 writes, the first row consumed by the cursor seed.
        assert_eq!(sizes, vec![MAX_EPHEMERAL as usize, 4]);
        assert_eq!(
            repo::appservice::get_type_stream_id_for_appservice(
                &ctx.database,
                "as",
                AsStreamType::ReadReceipt
            )
            .await
            .unwrap(),
            token
        );
    }
}
