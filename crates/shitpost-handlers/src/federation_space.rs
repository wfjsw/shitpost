//! Federation contract slice: `GET /_matrix/federation/v1/hierarchy/{roomId}`.
//!
//! Synapse: `rest/federation/room.py:FederationRoomHierarchyServlet` +
//! `handlers/room_summary.py:get_federation_hierarchy`. Unlike the client
//! endpoint this does not recurse: the requested space's direct children are
//! summarised, and children the requesting server cannot peek/join are listed
//! in `inaccessible_children` so the caller need not try them itself.
//!
//! Access to local rooms is evaluated for the requesting *server*: public/knock
//! join rules, world-readable history, a joined/invited user on that server, or
//! a user on that server in a room allowed by restricted join rules. Nonlocal
//! children are fetched with this server as the federation origin. Local state
//! is read through the repositories; no state survives the call.

use std::collections::{BTreeMap, HashSet};

use ruma::room::{JoinRuleKind, JoinRuleSummary, RestrictedSummary, RoomSummary, RoomType};
use ruma::serde::Raw;
use ruma::{OwnedRoomId, RoomId};
use serde_json::{Map, Value, json};
use shitpost_core::types::StoredEvent;
use shitpost_core::{ApiError, Result};
use shitpost_data::repo::{events as events_repo, rooms as rooms_repo, state as state_repo};

use crate::Ctx;

/// Synapse `RoomSummaryHandler.MAX_ROOMS_PER_SPACE`.
const MAX_ROOMS_PER_SPACE: usize = 50;

type StateContents = BTreeMap<(String, String), Value>;

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

/// Current state as `(type, state_key) -> content`; unreadable or missing
/// events are skipped, exactly like the client hierarchy's fold.
async fn current_state_contents(ctx: &Ctx, room_id: &str) -> Result<StateContents> {
    let ids = state_repo::get_current_state_ids(&ctx.database, room_id, Default::default())
        .await
        .map_err(db)?;
    let event_ids: Vec<String> = ids.values().map(ToString::to_string).collect();
    let events = events_repo::get_events_as_list(&ctx.database, &event_ids)
        .await
        .map_err(db)?;
    let mut out = StateContents::new();
    for (((event_type, state_key), _), event) in ids.into_iter().zip(events) {
        let Some(stored) = event else {
            continue;
        };
        let Ok(json) = crate::message::wire_stored(&stored, &Default::default()) else {
            continue;
        };
        out.insert(
            (event_type, state_key),
            json.get("content").cloned().unwrap_or(Value::Null),
        );
    }
    Ok(out)
}

fn join_rule(state: &StateContents) -> Option<&str> {
    state
        .get(&("m.room.join_rules".to_owned(), String::new()))
        .and_then(|content| content.get("join_rule"))
        .and_then(Value::as_str)
}

fn history_visibility(state: &StateContents) -> Option<&str> {
    state
        .get(&("m.room.history_visibility".to_owned(), String::new()))
        .and_then(|content| content.get("history_visibility"))
        .and_then(Value::as_str)
}

/// `allow[].room_id` of a restricted join-rules event.
fn restricted_allowed_rooms(state: &StateContents) -> Vec<String> {
    state
        .get(&("m.room.join_rules".to_owned(), String::new()))
        .and_then(|content| content.get("allow"))
        .and_then(Value::as_array)
        .map(|rules| {
            rules
                .iter()
                .filter(|rule| {
                    rule.get("type").and_then(Value::as_str) == Some("m.room_membership")
                })
                .filter_map(|rule| {
                    rule.get("room_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default()
}

async fn join_rule_summary(state: &StateContents) -> Result<JoinRuleSummary> {
    let Some(rule) = join_rule(state) else {
        return Ok(JoinRuleSummary::Invite);
    };
    Ok(match rule {
        "invite" => JoinRuleSummary::Invite,
        "knock" => JoinRuleSummary::Knock,
        "private" => JoinRuleSummary::Private,
        "public" => JoinRuleSummary::Public,
        "restricted" | "knock_restricted" => {
            let summary = RestrictedSummary::new(
                restricted_allowed_rooms(state)
                    .into_iter()
                    .filter_map(|room_id| room_id.try_into().ok())
                    .collect(),
            );
            if rule == "restricted" {
                JoinRuleSummary::Restricted(summary)
            } else {
                JoinRuleSummary::KnockRestricted(summary)
            }
        }
        other => JoinRuleSummary::from(JoinRuleKind::from(other)),
    })
}

/// Whether `origin` can see the room: anything publicly joinable/peekable, a
/// user of `origin` joined or invited, or a user of `origin` in one of the
/// rooms allowed by restricted join rules.
async fn room_accessible(ctx: &Ctx, room_id: &str, origin: &str) -> Result<bool> {
    let state = current_state_contents(ctx, room_id).await?;
    if state.is_empty() {
        return Ok(false);
    }
    if matches!(
        join_rule(&state),
        Some("public") | Some("knock") | Some("knock_restricted")
    ) {
        return Ok(true);
    }
    if history_visibility(&state) == Some("world_readable") {
        return Ok(true);
    }

    // Any membership row on the requesting server counts (join and invite).
    let origin_server = origin.to_owned();
    let server_has_member = state.iter().any(|((event_type, state_key), content)| {
        if event_type != "m.room.member" {
            return false;
        }
        let Some(user) = state_key
            .parse::<ruma::OwnedUserId>()
            .ok()
            .filter(|user| user.server_name().as_str() == origin_server)
        else {
            return false;
        };
        let _ = user;
        matches!(
            content.get("membership").and_then(Value::as_str),
            Some("join") | Some("invite")
        )
    });
    if server_has_member {
        return Ok(true);
    }

    if matches!(
        join_rule(&state),
        Some("restricted") | Some("knock_restricted")
    ) {
        for allowed in restricted_allowed_rooms(&state) {
            let allowed_state = current_state_contents(ctx, &allowed).await?;
            let has_member = allowed_state
                .iter()
                .any(|((event_type, state_key), content)| {
                    event_type == "m.room.member"
                        && content.get("membership").and_then(Value::as_str) == Some("join")
                        && state_key
                            .parse::<ruma::OwnedUserId>()
                            .map(|user| user.server_name().as_str() == origin)
                            .unwrap_or(false)
                });
            if has_member {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Whether this server hosts any joined user (Synapse `is_host_joined`).
async fn hosted_here(ctx: &Ctx, room_id: &str) -> Result<bool> {
    Ok(!rooms_repo::get_local_users_in_room(&ctx.database, room_id)
        .await
        .map_err(db)?
        .is_empty())
}

/// Synapse `_build_room_entry`: the summary plus the v1.19 fields
/// (`room_version`, `encryption`, and restricted `allowed_room_ids`).
async fn build_room_summary(ctx: &Ctx, room_id: &RoomId) -> Result<RoomSummary> {
    let state = current_state_contents(ctx, room_id.as_str()).await?;
    let stats = rooms_repo::get_room_with_stats(&ctx.database, room_id.as_str())
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found(format!("Unknown room: {room_id}")))?;

    let world_readable = history_visibility(&state) == Some("world_readable");
    let guest_can_join = state
        .get(&("m.room.guest_access".to_owned(), String::new()))
        .and_then(|content| content.get("guest_access"))
        .and_then(Value::as_str)
        == Some("can_join");
    let mut summary = RoomSummary::new(
        room_id.to_owned(),
        join_rule_summary(&state).await?,
        guest_can_join,
        (stats.joined_members.max(0) as u32).into(),
        world_readable,
    );
    summary.name = stats.name.clone();
    summary.topic = stats.topic.clone();
    summary.canonical_alias = stats
        .canonical_alias
        .as_deref()
        .and_then(|alias| alias.try_into().ok());
    summary.avatar_url = state
        .get(&("m.room.avatar".to_owned(), String::new()))
        .and_then(|content| content.get("url"))
        .and_then(Value::as_str)
        .map(Into::into);
    summary.room_type = state
        .get(&("m.room.create".to_owned(), String::new()))
        .and_then(|content| content.get("type"))
        .and_then(Value::as_str)
        .map(RoomType::from);
    summary.room_version = stats
        .room_version
        .as_deref()
        .and_then(|version| version.try_into().ok())
        .or_else(|| {
            state
                .get(&("m.room.create".to_owned(), String::new()))
                .and_then(|content| content.get("room_version"))
                .and_then(Value::as_str)
                .and_then(|version| version.try_into().ok())
        });
    summary.encryption = state
        .get(&("m.room.encryption".to_owned(), String::new()))
        .and_then(|content| content.get("algorithm"))
        .and_then(Value::as_str)
        .and_then(|algorithm| serde_json::from_value(json!(algorithm)).ok());
    Ok(summary)
}

/// Synapse `_get_child_events` + `_is_suggested_child_event` +
/// `_child_events_comparison_key`: valid-via, optionally suggested-only,
/// sorted stripped `m.space.child` events.
async fn child_events(
    ctx: &Ctx,
    room_id: &str,
    suggested_only: bool,
) -> Result<Vec<Raw<ruma::events::space::child::HierarchySpaceChildEvent>>> {
    let ids = state_repo::get_current_state_ids(&ctx.database, room_id, Default::default())
        .await
        .map_err(db)?;
    let child_ids: Vec<String> = ids
        .iter()
        .filter(|((event_type, _), _)| event_type == "m.space.child")
        .map(|(_, event_id)| event_id.to_string())
        .collect();
    let events = events_repo::get_events_as_list(&ctx.database, &child_ids)
        .await
        .map_err(db)?;

    let mut children = Vec::new();
    for stored in events.into_iter().flatten() {
        let json = crate::message::wire_stored(&stored, &Default::default())?;
        if !has_valid_via(&json) {
            continue;
        }
        if suggested_only && !is_suggested_child(&json) {
            continue;
        }
        children.push((child_order_key(&json), json));
    }
    children.sort_by(|(left, left_json), (right, right_json)| {
        left.cmp(right).then_with(|| {
            let left_room = left_json
                .get("state_key")
                .and_then(Value::as_str)
                .unwrap_or("");
            let right_room = right_json
                .get("state_key")
                .and_then(Value::as_str)
                .unwrap_or("");
            left_room.cmp(right_room)
        })
    });

    let mut out = Vec::with_capacity(children.len());
    for (_, json) in children {
        let mut stripped = Map::new();
        for field in ["type", "state_key", "content", "sender", "origin_server_ts"] {
            if let Some(value) = json.get(field) {
                stripped.insert(field.to_owned(), value.clone());
            }
        }
        let raw = serde_json::value::to_raw_value(&Value::Object(stripped))
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        out.push(Raw::from_json(raw));
    }
    Ok(out)
}

fn has_valid_via(event: &Value) -> bool {
    let Some(via) = event
        .get("content")
        .and_then(|content| content.get("via"))
        .and_then(Value::as_array)
    else {
        return false;
    };
    !via.is_empty() && via.iter().all(|entry| entry.is_string())
}

fn is_suggested_child(event: &Value) -> bool {
    event
        .get("content")
        .and_then(|content| content.get("suggested"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn child_order_key(event: &Value) -> (bool, Option<String>, i64) {
    let order = event
        .get("content")
        .and_then(|content| content.get("order"))
        .and_then(Value::as_str)
        .filter(|order| order.len() <= 50 && order.chars().all(|c| ('\x20'..='\x7e').contains(&c)))
        .map(str::to_owned);
    let origin_server_ts = event
        .get("origin_server_ts")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    (order.is_none(), order, origin_server_ts)
}

/// The requested room's summary plus its (filtered, capped) children events.
async fn room_entry(
    ctx: &Ctx,
    room_id: &RoomId,
    suggested_only: bool,
    include_children: bool,
) -> Result<(
    RoomSummary,
    Vec<Raw<ruma::events::space::child::HierarchySpaceChildEvent>>,
)> {
    let summary = build_room_summary(ctx, room_id).await?;
    let is_space = summary.room_type.as_ref().map(RoomType::as_str) == Some("m.space");
    let children = if is_space && include_children {
        let mut events = child_events(ctx, room_id.as_str(), suggested_only).await?;
        events.truncate(MAX_ROOMS_PER_SPACE);
        events
    } else {
        Vec::new()
    };
    Ok((summary, children))
}

/// `GET /_matrix/federation/v1/hierarchy/{roomId}` — getRoomHierarchy (S2S).
///
/// `origin` is the authenticated requesting server. Unknown/inaccessible root
/// is `404` (Synapse's `Unknown room`); inaccessible children are reported by
/// id instead of failing the request.
pub async fn hierarchy(
    ctx: &Ctx,
    room_id: &str,
    origin: &str,
    suggested_only: bool,
) -> Result<Value> {
    let room_id: OwnedRoomId = room_id
        .parse()
        .map_err(|error| ApiError::invalid_param(format!("Invalid room id: {error}")))?;

    if !hosted_here(ctx, room_id.as_str()).await?
        || !room_accessible(ctx, room_id.as_str(), origin).await?
    {
        return Err(ApiError::not_found(format!("Unknown room: {room_id}")));
    }

    let (root_summary, root_children) = room_entry(ctx, &room_id, suggested_only, true).await?;
    let root = {
        let value = serde_json::to_value(&root_summary)
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        let mut object = value
            .as_object()
            .cloned()
            .ok_or_else(|| ApiError::internal_error("room summary is not an object"))?;
        object.insert("children_state".to_owned(), json!(root_children));
        Value::Object(object)
    };

    let mut children = Vec::new();
    let mut inaccessible_children = Vec::new();
    let mut seen = HashSet::new();
    for entry in root_children.iter().take(MAX_ROOMS_PER_SPACE) {
        let value: Value = serde_json::from_str(entry.json().get())
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        let Some(child_id) = value.get("state_key").and_then(Value::as_str) else {
            continue;
        };
        if !seen.insert(child_id.to_owned()) {
            continue;
        }
        let Ok(child_id) = child_id.parse::<OwnedRoomId>() else {
            continue;
        };
        if hosted_here(ctx, child_id.as_str()).await? {
            if room_accessible(ctx, child_id.as_str(), origin).await? {
                let (summary, _) = room_entry(ctx, &child_id, suggested_only, false).await?;
                children.push(
                    serde_json::to_value(&summary)
                        .map_err(|error| ApiError::internal_error(error.to_string()))?,
                );
            } else {
                inaccessible_children.push(Value::String(child_id.to_string()));
            }
            continue;
        }

        // A space can link to children this server does not host. Detail
        // those over federation too, rather than returning a local-only
        // subset. Failure is isolated to this child; the requester can still
        // retry it directly through the via list in `children_state`.
        let via = value
            .get("content")
            .and_then(|content| content.get("via"))
            .and_then(Value::as_array)
            .map(|servers| {
                servers
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let Some(remote) = crate::directory::remote_hierarchy(
            ctx,
            &child_id,
            &via,
            suggested_only,
            ctx.config.server_name.as_str(),
        )
        .await?
        else {
            continue;
        };
        let mut summary = serde_json::to_value(remote.room)
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        if let Some(object) = summary.as_object_mut() {
            // Only the requested root carries child events in this response;
            // direct-child entries are plain room summaries.
            object.remove("children_state");
        }
        children.push(summary);
    }

    Ok(json!({
        "room": root,
        "children": children,
        "inaccessible_children": inaccessible_children,
    }))
}

/// Re-export for callers that only have an event type string.
#[allow(dead_code)]
pub fn is_member_event(event_type: &str) -> bool {
    "m.room.member" == event_type
}

/// The stored event type of one child, used by tests.
#[allow(dead_code)]
pub fn stored_event_type(event: &StoredEvent) -> String {
    event.event.event_type().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use base64::Engine as _;
    use shitpost_cluster::Cluster;
    use shitpost_cluster::directory::MemoryDirectory;
    use shitpost_cluster::signer::{FederationSigner, KeyMaterial, OldKey, Signature};
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};

    static STREAM: AtomicU64 = AtomicU64::new(1);

    async fn test_ctx() -> Ctx {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let database = Database::connect(options).await.expect("connect");
        for migration in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../shitpost-data/src/migrations/0500_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2500_delayed_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
            include_str!("../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../shitpost-data/src/migrations/3000_state_dags.sql"),
            include_str!("../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../shitpost-data/src/migrations/0900_account_data.sql"),
            include_str!("../../shitpost-data/src/migrations/1400_directory.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
        ] {
            for statement in split_sql(migration) {
                database
                    .execute_unprepared(&statement)
                    .await
                    .expect("migration");
            }
        }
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
            media: MediaConfig {
                max_upload_size: 50 * 1024 * 1024,
                dynamic_thumbnails: false,
                url_preview_enabled: false,
                ..Default::default()
            },
            registration: RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: false,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: Duration::from_secs(60),
            },
            turn: Box::new(TurnConfig::default()),
            ephemeral: EphemeralConfig {
                typing_timeout: Duration::from_secs(60),
                presence_timeout: Duration::from_secs(60),
            },

            ..Default::default()
        };
        Ctx::new(config, database).await.unwrap()
    }

    struct TestSigner(ed25519_dalek::SigningKey);

    impl TestSigner {
        fn new() -> Self {
            Self(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]))
        }

        fn public(&self) -> Vec<u8> {
            self.0.verifying_key().to_bytes().to_vec()
        }
    }

    #[async_trait::async_trait]
    impl FederationSigner for TestSigner {
        fn key_id(&self) -> String {
            "ed25519:test".to_owned()
        }

        async fn sign(&self, bytes: &[u8]) -> anyhow::Result<Signature> {
            use ed25519_dalek::Signer as _;
            let signature = self.0.sign(bytes);
            Ok(Signature {
                key_id: self.key_id(),
                signature: base64::engine::general_purpose::STANDARD_NO_PAD
                    .encode(signature.to_bytes()),
            })
        }

        async fn public_key(&self) -> anyhow::Result<Vec<u8>> {
            Ok(self.public())
        }

        fn verify_keys(&self) -> Vec<KeyMaterial> {
            vec![KeyMaterial {
                key_id: self.key_id(),
                public_key: self.public(),
            }]
        }

        async fn rotate(&self) -> anyhow::Result<KeyMaterial> {
            Ok(self.verify_keys().remove(0))
        }

        async fn activate_rotation(&self) -> anyhow::Result<()> {
            Ok(())
        }

        fn old_keys(&self) -> Vec<OldKey> {
            Vec::new()
        }
    }

    async fn federated_ctx() -> Ctx {
        let mut ctx = test_ctx().await;
        let signer: Arc<dyn FederationSigner> = Arc::new(TestSigner::new());
        let directory = Arc::new(MemoryDirectory::default());
        ctx.cluster = Some(Cluster::from_directory(
            shitpost_core::config::ClusterConfig {
                federation_insecure: true,
                ..Default::default()
            },
            directory,
        ));
        ctx.signer = Some(signer);
        ctx
    }

    type SeenRequests = Arc<Mutex<Vec<(String, String, String)>>>;

    async fn spawn_server(
        responder: impl Fn(&str, &str, &str, &str) -> (u16, String) + Send + Sync + Clone + 'static,
    ) -> (String, SeenRequests) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_name = format!("127.0.0.1:{port}");
        let seen: SeenRequests = Arc::new(Mutex::new(Vec::new()));
        let seen_server = seen.clone();
        let name = server_name.clone();
        let app = axum::Router::new().fallback(move |request: http::Request<axum::body::Body>| {
            let responder = responder.clone();
            let seen = seen_server.clone();
            let name = name.clone();
            async move {
                let method = request.method().to_string();
                let uri = request.uri().to_string();
                let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                    .await
                    .unwrap_or_default();
                let body = String::from_utf8_lossy(&body).into_owned();
                seen.lock()
                    .unwrap()
                    .push((method.clone(), uri.clone(), body.clone()));
                let (status, response) = responder(&name, &method, &uri, &body);
                http::Response::builder()
                    .status(status)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(response))
                    .unwrap()
            }
        });
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        tokio::task::yield_now().await;
        (server_name, seen)
    }

    fn split_sql(sql: &str) -> Vec<String> {
        let mut out = String::new();
        for line in sql.lines() {
            out.push_str(line.split("--").next().unwrap_or_default());
            out.push('\n');
        }
        out.split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    async fn seed_state(
        ctx: &Ctx,
        room_id: &str,
        sender: &str,
        event_type: &str,
        state_key: &str,
        content: Value,
    ) -> String {
        let stream = STREAM.fetch_add(1, Ordering::SeqCst);
        let event_id = format!("$e{stream}:example.org");
        let json = json!({
            "event_id": event_id,
            "type": event_type,
            "room_id": room_id,
            "sender": sender,
            "state_key": state_key,
            "content": content,
            "origin_server_ts": 1_600_000_000_000_u64,
        });
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO events (event_id, room_id, topological_ordering, stream_ordering, \
                 type, state_key, origin_server_ts, received_ts, outlier, rejection_reason) \
                 VALUES ('{event_id}', '{room_id}', {stream}, {stream}, '{event_type}', \
                 '{state_key}', 1600000000000, 1600000000000, 0, NULL)"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO event_json (event_id, room_id, internal_metadata, json, format_version) \
                 VALUES ('{event_id}', '{room_id}', '{{}}', '{}', 4)",
                serde_json::to_string(&json).unwrap().replace('\'', "''")
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "DELETE FROM current_state_events WHERE room_id = '{room_id}' \
                 AND type = '{event_type}' AND state_key = '{state_key}'"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO current_state_events (room_id, type, state_key, event_id) \
                 VALUES ('{room_id}', '{event_type}', '{state_key}', '{event_id}')"
            ))
            .await
            .unwrap();
        event_id
    }

    async fn seed_room(ctx: &Ctx, room_id: &str, rule: &str, room_type: Option<&str>) {
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO rooms (room_id, creator, is_public, room_version) \
                 VALUES ('{room_id}', '@alice:example.org', 1, '10')"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO room_stats_state (room_id, name, join_rules, history_visibility, \
                 guest_access, is_federatable, room_type) \
                 VALUES ('{room_id}', 'Room', '{rule}', 'shared', 'forbidden', 1, {})",
                room_type
                    .map(|ty| format!("'{ty}'"))
                    .unwrap_or("NULL".to_owned())
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO room_stats_current (room_id, current_state_events, joined_members, \
                 invited_members, left_members, banned_members, local_users_in_room, \
                 completed_delta_stream_id) VALUES ('{room_id}', 0, 1, 0, 0, 0, 1, 0)"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO local_current_membership (room_id, user_id, event_id, membership) \
                 VALUES ('{room_id}', '@alice:example.org', '$join-{room_id}', 'join')"
            ))
            .await
            .unwrap();
        seed_state(
            ctx,
            room_id,
            "@alice:example.org",
            "m.room.create",
            "",
            json!({"creator": "@alice:example.org"}),
        )
        .await;
        seed_state(
            ctx,
            room_id,
            "@alice:example.org",
            "m.room.join_rules",
            "",
            json!({"join_rule": rule}),
        )
        .await;
        seed_state(
            ctx,
            room_id,
            "@alice:example.org",
            "m.room.member",
            "@alice:example.org",
            json!({"membership": "join"}),
        )
        .await;
        if let Some(room_type) = room_type {
            seed_state(
                ctx,
                room_id,
                "@alice:example.org",
                "m.room.create",
                "",
                json!({"creator": "@alice:example.org", "type": room_type}),
            )
            .await;
        }
    }

    async fn seed_child(ctx: &Ctx, space: &str, child: &str, suggested: bool, via: Value) {
        seed_state(
            ctx,
            space,
            "@alice:example.org",
            "m.space.child",
            child,
            json!({"via": via, "suggested": suggested}),
        )
        .await;
    }

    #[tokio::test]
    async fn children_are_split_by_access_and_suggested_only_filters() {
        let ctx = test_ctx().await;
        seed_room(&ctx, "!space:example.org", "public", Some("m.space")).await;
        seed_room(&ctx, "!public:example.org", "public", None).await;
        seed_room(&ctx, "!private:example.org", "invite", None).await;
        seed_child(
            &ctx,
            "!space:example.org",
            "!public:example.org",
            true,
            json!(["example.org"]),
        )
        .await;
        seed_child(
            &ctx,
            "!space:example.org",
            "!private:example.org",
            false,
            json!(["example.org"]),
        )
        .await;

        let value = hierarchy(&ctx, "!space:example.org", "remote.example", false)
            .await
            .unwrap();
        assert_eq!(value["children"].as_array().unwrap().len(), 1);
        assert_eq!(value["children"][0]["room_id"], "!public:example.org");
        assert_eq!(
            value["inaccessible_children"],
            json!(["!private:example.org"])
        );
        assert_eq!(value["room"]["children_state"].as_array().unwrap().len(), 2);

        let value = hierarchy(&ctx, "!space:example.org", "remote.example", true)
            .await
            .unwrap();
        assert_eq!(value["room"]["children_state"].as_array().unwrap().len(), 1);
        assert_eq!(value["children"].as_array().unwrap().len(), 1);
        assert_eq!(value["inaccessible_children"], json!([]));
    }

    #[tokio::test]
    async fn remote_children_are_detailed_best_effort() {
        let ctx = federated_ctx().await;
        let (remote, seen) = spawn_server(|name, _method, uri, _body| {
            if uri.contains("available") && !uri.contains("unavailable") {
                (
                    200,
                    json!({
                        "room": {
                            "room_id": format!("!available:{name}"),
                            "name": "Remote child",
                            "num_joined_members": 2,
                            "world_readable": false,
                            "guest_can_join": false,
                            "join_rule": "public",
                            "children_state": []
                        },
                        "children": [],
                        "inaccessible_children": []
                    })
                    .to_string(),
                )
            } else {
                (404, json!({"errcode": "M_NOT_FOUND"}).to_string())
            }
        })
        .await;
        seed_room(&ctx, "!space:example.org", "public", Some("m.space")).await;
        let available = format!("!available:{remote}");
        let unavailable = format!("!unavailable:{remote}");
        seed_child(
            &ctx,
            "!space:example.org",
            &available,
            true,
            json!([remote]),
        )
        .await;
        seed_child(
            &ctx,
            "!space:example.org",
            &unavailable,
            true,
            json!([remote]),
        )
        .await;

        let value = hierarchy(&ctx, "!space:example.org", "requester.example", false)
            .await
            .unwrap();
        let children = value["children"].as_array().unwrap();
        assert_eq!(children.len(), 1, "{value}");
        assert_eq!(children[0]["room_id"], json!(available));
        assert_eq!(children[0]["name"], json!("Remote child"));
        assert!(children[0].get("children_state").is_none());
        assert_eq!(value["room"]["children_state"].as_array().unwrap().len(), 2);
        assert_eq!(value["inaccessible_children"], json!([]));
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn unknown_or_inaccessible_root_is_404() {
        let ctx = test_ctx().await;
        let error = hierarchy(&ctx, "!unknown:example.org", "remote.example", false)
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);

        seed_room(&ctx, "!private:example.org", "invite", None).await;
        let error = hierarchy(&ctx, "!private:example.org", "remote.example", false)
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn server_with_a_joined_user_sees_a_private_root() {
        let ctx = test_ctx().await;
        seed_room(&ctx, "!private:example.org", "invite", None).await;
        seed_state(
            &ctx,
            "!private:example.org",
            "@bob:remote.example",
            "m.room.member",
            "@bob:remote.example",
            json!({"membership": "join"}),
        )
        .await;
        let value = hierarchy(&ctx, "!private:example.org", "remote.example", false)
            .await
            .unwrap();
        assert_eq!(value["room"]["room_id"], "!private:example.org");
    }
}
