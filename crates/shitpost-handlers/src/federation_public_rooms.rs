//! Federation contract slice: the server-server public room directory.
//!
//! `GET/POST /_matrix/federation/v1/publicRooms` is the same listing the
//! client directory serves, minus client-only defaults: rows that are not
//! federatable are ignored and the network selector arrives as
//! `RoomNetwork` (`include_all_networks` / `third_party_instance_id`).
//!
//! Synapse: `rest/federation/room.py:FederationPublicRoomListRestServlet` +
//! `handlers/room_list.py:get_local_public_room_list`. The listed set, the
//! pagination probe and the estimate are the existing `directory` repository
//! functions; nothing here holds state across calls.

use std::collections::BTreeSet;

use base64::Engine as _;
use ruma::directory::{
    Filter, PublicRoomsChunk, PublicRoomsChunkInit, RoomNetwork, RoomTypeFilter,
};
use ruma::room::{JoinRuleKind, RoomType};
use ruma::{OwnedRoomId, UInt};
use serde_json::{Value, json};
use shitpost_core::types::{PublicRoomsFilter, ThirdPartyInstanceID};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo::directory as directory_repo;

use crate::Ctx;

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Synapse `RoomListHandler.MAX_PUBLIC_ROOMS_IN_RESPONSE`.
const MAX_PUBLIC_ROOMS_IN_RESPONSE: u32 = 100;

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

/// The pagination cursor: the last row's member count / room id plus the
/// direction. Opaque to callers; encoded as URL-safe base64 JSON so the
/// handler never needs a process-local session row.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Batch {
    joined_members: i32,
    room_id: String,
    forwards: bool,
}

impl Batch {
    fn encode(&self) -> String {
        let value = json!([self.joined_members, self.room_id, self.forwards]);
        B64.encode(serde_json::to_vec(&value).expect("batch is serialisable"))
    }

    fn decode(token: &str) -> Result<Self> {
        let bytes = B64
            .decode(token)
            .map_err(|_| ApiError::invalid_param("Invalid since token"))?;
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|_| ApiError::invalid_param("Invalid since token"))?;
        let array = value
            .as_array()
            .ok_or_else(|| ApiError::invalid_param("Invalid since token"))?;
        Ok(Self {
            joined_members: i32::try_from(
                array
                    .first()
                    .and_then(Value::as_i64)
                    .ok_or_else(|| ApiError::invalid_param("Invalid since token"))?,
            )
            .map_err(|_| ApiError::invalid_param("Invalid since token"))?,
            room_id: array
                .get(1)
                .and_then(Value::as_str)
                .ok_or_else(|| ApiError::invalid_param("Invalid since token"))?
                .to_owned(),
            forwards: array
                .get(2)
                .and_then(Value::as_bool)
                .ok_or_else(|| ApiError::invalid_param("Invalid since token"))?,
        })
    }
}

/// The repository's network tuple: `None` is every application-service
/// network, `Some(("", ""))` is the Matrix network, and any other pair is one
/// protocol instance.
fn network_tuple(network: &RoomNetwork) -> Result<Option<ThirdPartyInstanceID>> {
    match network {
        RoomNetwork::All => Ok(None),
        RoomNetwork::Matrix => Ok(Some((String::new(), String::new()))),
        RoomNetwork::ThirdParty(instance) => {
            let mut parts = instance.splitn(2, '|');
            let (Some(appservice_id), Some(network_id)) = (parts.next(), parts.next()) else {
                return Err(ApiError::invalid_param(format!(
                    "Invalid third-party instance id {instance:?}"
                )));
            };
            Ok(Some((appservice_id.to_owned(), network_id.to_owned())))
        }
        _ => Ok(Some((String::new(), String::new()))),
    }
}

/// Ruma's filter has no exclusion list; `RoomTypeFilter::Default` maps to the
/// empty string the shared filter uses for "untyped room".
fn convert_filter(filter: Option<&Filter>) -> Option<PublicRoomsFilter> {
    let filter = filter?;
    if filter.is_empty() {
        return None;
    }
    let mut room_types: Vec<String> = Vec::new();
    for ty in &filter.room_types {
        match ty {
            RoomTypeFilter::Default => room_types.push(String::new()),
            other => room_types.push(other.as_str().unwrap_or_default().to_owned()),
        }
    }
    Some(PublicRoomsFilter {
        generic_search_term: filter.generic_search_term.clone(),
        room_types: (!room_types.is_empty()).then_some(room_types),
        not_room_types: None,
    })
}

fn build_chunk(room: &directory_repo::LargestRoomStats) -> PublicRoomsChunk {
    let room_id: OwnedRoomId = room
        .room_id
        .parse()
        .unwrap_or_else(|_| "!invalid:invalid".parse().expect("static room id"));
    let mut chunk = PublicRoomsChunk::from(PublicRoomsChunkInit {
        num_joined_members: (room.joined_members.max(0) as u32).into(),
        room_id,
        world_readable: room.history_visibility.as_deref() == Some("world_readable"),
        guest_can_join: room.guest_access.as_deref() == Some("can_join"),
    });
    chunk.name = room.name.clone();
    chunk.topic = room.topic.clone();
    chunk.canonical_alias = room
        .canonical_alias
        .as_deref()
        .and_then(|alias| alias.try_into().ok());
    chunk.avatar_url = room.avatar.as_deref().map(Into::into);
    chunk.room_type = room.room_type.as_deref().map(RoomType::from);
    chunk.join_rule = room
        .join_rules
        .as_deref()
        .map(JoinRuleKind::from)
        .unwrap_or_default();
    chunk
}

/// `_get_public_room_list` shared by both federation verbs. One extra row is
/// fetched to decide whether another page exists; the count is an estimate
/// over the whole visible list (Synapse does not search-filter it).
async fn public_room_list(
    ctx: &Ctx,
    limit: Option<u32>,
    since: Option<&str>,
    filter: Option<&Filter>,
    network: &RoomNetwork,
) -> Result<Value> {
    let network = network_tuple(network)?;
    let search_filter = convert_filter(filter);

    let capped = match limit {
        Some(0) | None => MAX_PUBLIC_ROOMS_IN_RESPONSE,
        Some(limit) => limit.min(MAX_PUBLIC_ROOMS_IN_RESPONSE),
    };
    let (bounds, forwards, has_token) = match since {
        None => (None, true, false),
        Some(token) => {
            let batch = Batch::decode(token)?;
            (
                Some((batch.joined_members, batch.room_id)),
                batch.forwards,
                true,
            )
        }
    };

    let results = directory_repo::get_largest_public_rooms(
        &ctx.database,
        network.clone(),
        search_filter.as_ref(),
        Some(capped.saturating_add(1)),
        bounds,
        forwards,
        true,
    )
    .await
    .map_err(db)?;

    let mut chunk = Vec::new();
    let mut cut_off = false;
    let mut first: Option<&directory_repo::LargestRoomStats> = None;
    let mut last: Option<&directory_repo::LargestRoomStats> = None;
    for room in results.iter() {
        if chunk.len() >= capped as usize {
            cut_off = true;
            break;
        }
        if first.is_none() {
            first = Some(room);
        }
        last = Some(room);
        chunk.push(build_chunk(room));
    }
    // The repository always returns biggest-first, for both directions.
    let more_from_database = results.len() as u32 == capped.saturating_add(1);

    let mut next_batch = None;
    let mut prev_batch = None;
    if forwards {
        if has_token {
            let (members, room_id) = first
                .map(|room| (room.joined_members, room.room_id.as_str()))
                .unwrap_or((0, ""));
            prev_batch = Some(
                Batch {
                    joined_members: members,
                    room_id: room_id.to_owned(),
                    forwards: false,
                }
                .encode(),
            );
        }
        if (more_from_database || cut_off)
            && let Some(last) = last
        {
            next_batch = Some(
                Batch {
                    joined_members: last.joined_members,
                    room_id: last.room_id.clone(),
                    forwards: true,
                }
                .encode(),
            );
        }
    } else if has_token {
        if let Some(last) = last {
            next_batch = Some(
                Batch {
                    joined_members: last.joined_members,
                    room_id: last.room_id.clone(),
                    forwards: true,
                }
                .encode(),
            );
        }
        if (more_from_database || cut_off)
            && let Some(first) = first
        {
            prev_batch = Some(
                Batch {
                    joined_members: first.joined_members,
                    room_id: first.room_id.clone(),
                    forwards: false,
                }
                .encode(),
            );
        }
    }

    let total =
        directory_repo::count_public_rooms(&ctx.database, network, true, search_filter.as_ref())
            .await
            .map_err(db)?;

    Ok(json!({
        "chunk": chunk,
        "next_batch": next_batch,
        "prev_batch": prev_batch,
        "total_room_count_estimate": UInt::from(u32::try_from(total).unwrap_or(u32::MAX)),
    }))
}

/// `GET /_matrix/federation/v1/publicRooms` — getPublicRooms.
pub async fn get_public_rooms(
    ctx: &Ctx,
    limit: Option<u32>,
    since: Option<&str>,
    network: RoomNetwork,
) -> Result<Value> {
    public_room_list(ctx, limit, since, None, &network).await
}

/// `POST /_matrix/federation/v1/publicRooms` — queryPublicRooms.
pub async fn query_public_rooms(
    ctx: &Ctx,
    limit: Option<u32>,
    since: Option<&str>,
    filter: Option<&Filter>,
    network: RoomNetwork,
) -> Result<Value> {
    public_room_list(ctx, limit, since, filter, &network).await
}

/// Accepted room types in a filter, for callers that only want the set.
#[allow(dead_code)]
pub fn room_types(filter: Option<&Filter>) -> BTreeSet<String> {
    filter
        .map(|filter| {
            filter
                .room_types
                .iter()
                .filter_map(|ty| ty.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};
    use std::time::Duration;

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

    async fn test_ctx() -> Ctx {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let database = Database::connect(options).await.expect("connect");
        for migration in [
            include_str!("../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../shitpost-data/src/migrations/0500_events.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../shitpost-data/src/migrations/2500_delayed_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
            include_str!("../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../shitpost-data/src/migrations/3000_state_dags.sql"),
            include_str!("../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../shitpost-data/src/migrations/1400_directory.sql"),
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

    async fn seed_room(
        ctx: &Ctx,
        room_id: &str,
        name: &str,
        federatable: bool,
        room_type: Option<&str>,
        members: i32,
    ) {
        let value = if federatable { 1 } else { 0 };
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
                 VALUES ('{room_id}', '{name}', 'public', 'shared', 'forbidden', {value}, {})",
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
                 completed_delta_stream_id) VALUES ('{room_id}', 0, {members}, 0, 0, 0, 0, 0)"
            ))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn lists_only_federatable_public_rooms() {
        let ctx = test_ctx().await;
        seed_room(&ctx, "!a:example.org", "Alpha", true, None, 4).await;
        seed_room(&ctx, "!b:example.org", "Beta", false, None, 9).await;

        let value = get_public_rooms(&ctx, None, None, RoomNetwork::Matrix)
            .await
            .unwrap();
        let chunk = value["chunk"].as_array().unwrap();
        assert_eq!(chunk.len(), 1);
        assert_eq!(chunk[0]["room_id"], "!a:example.org");
        assert_eq!(value["total_room_count_estimate"], 1);
    }

    #[tokio::test]
    async fn post_filter_searches_name_and_room_type() {
        let ctx = test_ctx().await;
        seed_room(&ctx, "!a:example.org", "Alpha Room", true, None, 1).await;
        seed_room(
            &ctx,
            "!b:example.org",
            "Beta Space",
            true,
            Some("m.space"),
            1,
        )
        .await;

        let mut filter = Filter::default();
        filter.generic_search_term = Some("space".to_owned());
        let value = query_public_rooms(&ctx, None, None, Some(&filter), RoomNetwork::Matrix)
            .await
            .unwrap();
        let chunk = value["chunk"].as_array().unwrap();
        assert_eq!(chunk.len(), 1);
        assert_eq!(chunk[0]["room_id"], "!b:example.org");

        let mut filter = Filter::default();
        filter.room_types = vec![RoomTypeFilter::Default];
        let value = query_public_rooms(&ctx, None, None, Some(&filter), RoomNetwork::Matrix)
            .await
            .unwrap();
        let chunk = value["chunk"].as_array().unwrap();
        assert_eq!(chunk.len(), 1);
        assert_eq!(chunk[0]["room_id"], "!a:example.org");
    }

    #[tokio::test]
    async fn pagination_round_trips() {
        let ctx = test_ctx().await;
        seed_room(&ctx, "!a:example.org", "Alpha", true, None, 9).await;
        seed_room(&ctx, "!b:example.org", "Beta", true, None, 5).await;

        let first = get_public_rooms(&ctx, Some(1), None, RoomNetwork::Matrix)
            .await
            .unwrap();
        assert_eq!(first["chunk"].as_array().unwrap().len(), 1);
        let token = first["next_batch"].as_str().unwrap();
        let second = get_public_rooms(&ctx, Some(1), Some(token), RoomNetwork::Matrix)
            .await
            .unwrap();
        assert_eq!(second["chunk"].as_array().unwrap().len(), 1);
        assert_ne!(first["chunk"][0]["room_id"], second["chunk"][0]["room_id"]);
    }

    #[tokio::test]
    async fn bad_third_party_instance_is_400() {
        let ctx = test_ctx().await;
        let error = get_public_rooms(
            &ctx,
            None,
            None,
            RoomNetwork::ThirdParty("missing-separator".to_owned()),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_INVALID_PARAM");
    }
}
