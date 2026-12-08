//! Federation contract slice: the Policy Server signing endpoint.
//!
//! `POST /_matrix/policy/v1/sign` is only offered when this host acts as a
//! room's Policy Server. The caller (the event's origin server) has already
//! been authenticated by `X-Matrix`; this module validates the PDU against the
//! room's current `m.room.policy`, then adds the mandatory
//! `ed25519:policy_server` signature over the redacted event form.
//!
//! Synapse: `handlers/room_policy.py` (`_get_policy_server`,
//! `ask_policy_server_to_sign_event`) plus the spec's Policy Server section.
//! Failure shape is the spec's: `400` malformed PDU, `403` this server is not
//! the room's Policy Server / is not joined, `404` unknown room.

use ruma::canonical_json::RedactingSerializer;
use ruma::events::room::policy::RoomPolicyEventContent;
use ruma::{OwnedRoomId, OwnedUserId};
use serde_json::{Value, json};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo::{rooms as rooms_repo, state as state_repo};

use crate::Ctx;

/// The only key id a Policy Server may use (spec, and ruma's verifier).
const POLICY_SERVER_KEY_ID: &str = "ed25519:policy_server";

/// The root fields stripped before signing/verifying a policy signature.
const FIELDS_TO_REMOVE: &[&str] = &["signatures", "unsigned"];

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

fn required_str<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bad_json(format!("Missing `{field}`")))
}

/// The validated policy event content for a room, or `None` when the room does
/// not use this server as its Policy Server.
async fn policy_for_room(ctx: &Ctx, room_id: &str) -> Result<Option<RoomPolicyEventContent>> {
    let Some(event_id) =
        state_repo::get_current_state_event_id(&ctx.database, room_id, "m.room.policy", "")
            .await
            .map_err(db)?
    else {
        return Ok(None);
    };
    let Some(body) = shitpost_data::repo::events::get_event_json(&ctx.database, event_id.as_str())
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    let event: Value = serde_json::from_str(&body)
        .map_err(|error| ApiError::internal_error(format!("stored policy event: {error}")))?;
    let content = event.get("content").cloned().unwrap_or(Value::Null);
    Ok(serde_json::from_value::<RoomPolicyEventContent>(content).ok())
}

/// Whether any joined member belongs to `server`.
async fn server_joined(ctx: &Ctx, room_id: &str, server: &str) -> Result<bool> {
    let ids = state_repo::get_current_state_ids(&ctx.database, room_id, Default::default())
        .await
        .map_err(db)?;
    let members: Vec<String> = ids
        .iter()
        .filter(|((event_type, _), _)| event_type == "m.room.member")
        .map(|((_, state_key), event_id)| format!("{state_key}\u{0}{event_id}"))
        .collect();
    for entry in members {
        let Some((user, event_id)) = entry.split_once('\u{0}') else {
            continue;
        };
        let Ok(user) = user.parse::<OwnedUserId>() else {
            continue;
        };
        if user.server_name().as_str() != server {
            continue;
        }
        let Some(body) = shitpost_data::repo::events::get_event_json(&ctx.database, event_id)
            .await
            .map_err(db)?
        else {
            continue;
        };
        if serde_json::from_str::<Value>(&body).is_ok_and(|event| {
            event
                .get("content")
                .and_then(|content| content.get("membership"))
                .and_then(Value::as_str)
                == Some("join")
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `POST /_matrix/policy/v1/sign` — signEvent.
///
/// `origin` is the server authenticated by the request signature.
pub async fn sign(ctx: &Ctx, origin: &str, pdu: &Value) -> Result<Value> {
    let object = pdu
        .as_object()
        .ok_or_else(|| ApiError::bad_json("PDU must be a JSON object"))?;
    let event_type = required_str(pdu, "type")?;
    let state_key = object.get("state_key").and_then(Value::as_str);
    if event_type == "m.room.policy" && state_key == Some("") {
        return Err(ApiError::bad_json(
            "m.room.policy state events with an empty state key are not signed",
        ));
    }
    required_str(pdu, "sender")?
        .parse::<OwnedUserId>()
        .map_err(|error| ApiError::bad_json(format!("Invalid sender: {error}")))?;
    if !object.get("content").is_some_and(Value::is_object) {
        return Err(ApiError::bad_json("Missing `content` object"));
    }
    let room_id: OwnedRoomId = required_str(pdu, "room_id")?
        .parse()
        .map_err(|error| ApiError::bad_json(format!("Invalid room_id: {error}")))?;

    let room_version = rooms_repo::get_room_version(&ctx.database, room_id.as_str())
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Unknown room"))?;
    let rules = crate::event_auth::room_version_rules(&room_version)?;

    if !server_joined(ctx, room_id.as_str(), origin).await? {
        return Err(ApiError::forbidden(
            "Your server is not allowed to request a signature.",
        ));
    }

    let policy = policy_for_room(ctx, room_id.as_str())
        .await?
        .ok_or_else(|| ApiError::forbidden("Room has no policy server"))?;
    if policy.via.as_str() != ctx.config.server_name.as_str() {
        return Err(ApiError::forbidden(
            "This server is not the room's policy server",
        ));
    }
    if !server_joined(ctx, room_id.as_str(), ctx.config.server_name.as_str()).await? {
        return Err(ApiError::forbidden("Policy server is not in the room"));
    }
    if !policy
        .public_keys
        .contains_key(&ruma::SigningKeyAlgorithm::Ed25519)
    {
        return Err(ApiError::forbidden("Policy event has no ed25519 key"));
    }

    let signer = ctx
        .signer
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no federation signer"))?;

    // The exact bytes a verifier reconstructs: canonical JSON after the room's
    // redaction rules, without the signature envelope.
    let canonical: ruma::canonical_json::CanonicalJsonObject = serde_json::from_value(pdu.clone())
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    let payload = RedactingSerializer::new()
        .rules(&rules.redaction)
        .custom_redacted_root_fields(FIELDS_TO_REMOVE)
        .serialize(&canonical)
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    let signature = signer
        .sign(payload.as_bytes())
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;

    let mut signatures = serde_json::Map::new();
    signatures.insert(
        ctx.config.server_name.to_string(),
        json!({ (POLICY_SERVER_KEY_ID): signature.signature }),
    );
    Ok(Value::Object(signatures))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use base64::Engine as _;
    use ed25519_dalek::{Signer as _, SigningKey};
    use rand_core::OsRng;
    use shitpost_cluster::signer::{KeyMaterial, OldKey, Signature};
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::time::Duration;

    static STREAM: AtomicI64 = AtomicI64::new(1);

    const B64: base64::engine::general_purpose::GeneralPurpose =
        base64::engine::general_purpose::STANDARD_NO_PAD;

    struct TestSigner(SigningKey);

    #[async_trait]
    impl shitpost_cluster::signer::FederationSigner for TestSigner {
        fn key_id(&self) -> String {
            "policy_server".to_owned()
        }

        async fn sign(&self, bytes: &[u8]) -> anyhow::Result<Signature> {
            Ok(Signature {
                key_id: "ed25519:policy_server".to_owned(),
                signature: B64.encode(self.0.sign(bytes).to_bytes()),
            })
        }

        async fn public_key(&self) -> anyhow::Result<Vec<u8>> {
            Ok(self.0.verifying_key().as_bytes().to_vec())
        }

        async fn rotate(&self) -> anyhow::Result<KeyMaterial> {
            anyhow::bail!("no rotation")
        }

        async fn activate_rotation(&self) -> anyhow::Result<()> {
            Ok(())
        }

        fn old_keys(&self) -> Vec<OldKey> {
            Vec::new()
        }

        fn verify_keys(&self) -> Vec<KeyMaterial> {
            vec![KeyMaterial {
                key_id: "ed25519:policy_server".to_owned(),
                public_key: self.0.verifying_key().as_bytes().to_vec(),
            }]
        }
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
            include_str!("../../shitpost-data/src/migrations/0600_state.sql"),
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

    async fn seed_state(
        ctx: &Ctx,
        room_id: &str,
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
            "sender": "@alice:example.org",
            "state_key": state_key,
            "content": content,
            "origin_server_ts": 1,
        });
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO events (event_id, room_id, topological_ordering, stream_ordering, \
                 type, state_key, origin_server_ts, received_ts, outlier, rejection_reason) \
                 VALUES ('{event_id}', '{room_id}', {stream}, {stream}, '{event_type}', '{state_key}', 1, 1, 0, NULL)"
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
                "INSERT INTO current_state_events (room_id, type, state_key, event_id) \
                 VALUES ('{room_id}', '{event_type}', '{state_key}', '{event_id}')"
            ))
            .await
            .unwrap();
        event_id
    }

    async fn seed_room(ctx: &Ctx, room_id: &str, with_policy: bool) {
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO rooms (room_id, creator, is_public, room_version) \
                 VALUES ('{room_id}', '@alice:example.org', 1, '10')"
            ))
            .await
            .unwrap();
        seed_state(
            ctx,
            room_id,
            "m.room.create",
            "",
            json!({"creator": "@alice:example.org"}),
        )
        .await;
        seed_state(
            ctx,
            room_id,
            "m.room.member",
            "@alice:example.org",
            json!({"membership": "join"}),
        )
        .await;
        seed_state(
            ctx,
            room_id,
            "m.room.member",
            "@pol:example.org",
            json!({"membership": "join"}),
        )
        .await;
        seed_state(
            ctx,
            room_id,
            "m.room.member",
            "@bob:remote.example",
            json!({"membership": "join"}),
        )
        .await;
        if with_policy {
            seed_state(
                ctx,
                room_id,
                "m.room.policy",
                "",
                json!({"via": "example.org", "public_keys": {"ed25519": B64.encode([1u8; 32])}}),
            )
            .await;
        }
    }

    fn pdu(room_id: &str) -> Value {
        json!({
            "type": "m.room.message",
            "room_id": room_id,
            "sender": "@bob:remote.example",
            "content": {"body": "hello", "msgtype": "m.text"},
            "event_id": "$e:remote.example",
            "origin_server_ts": 1,
        })
    }

    #[tokio::test]
    async fn signs_a_pdu_for_a_joined_origin() {
        let mut ctx = test_ctx().await;
        let key = SigningKey::generate(&mut OsRng);
        let public = key.verifying_key().as_bytes().to_vec();
        ctx.signer =
            Some(Arc::new(TestSigner(key)) as Arc<dyn shitpost_cluster::signer::FederationSigner>);
        seed_room(&ctx, "!r:example.org", true).await;

        let value = sign(&ctx, "remote.example", &pdu("!r:example.org"))
            .await
            .unwrap();
        let signature = value["example.org"]["ed25519:policy_server"]
            .as_str()
            .unwrap();
        let canonical: ruma::canonical_json::CanonicalJsonObject =
            serde_json::from_value(pdu("!r:example.org")).unwrap();
        let payload = ruma::canonical_json::RedactingSerializer::new()
            .rules(
                &crate::event_auth::room_version_rules("10")
                    .unwrap()
                    .redaction,
            )
            .custom_redacted_root_fields(&["signatures", "unsigned"])
            .serialize(&canonical)
            .unwrap();
        ruma::signatures::verify_canonical_json_bytes(
            &ruma::SigningKeyAlgorithm::Ed25519,
            &public,
            &B64.decode(signature).unwrap(),
            payload.as_bytes(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn error_codes() {
        let mut ctx = test_ctx().await;
        ctx.signer = Some(Arc::new(TestSigner(SigningKey::generate(&mut OsRng)))
            as Arc<dyn shitpost_cluster::signer::FederationSigner>);

        let error = sign(&ctx, "remote.example", &pdu("!missing:example.org"))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);

        seed_room(&ctx, "!none:example.org", false).await;
        let error = sign(&ctx, "remote.example", &pdu("!none:example.org"))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);

        seed_room(&ctx, "!r:example.org", true).await;
        let mut policy = pdu("!r:example.org");
        policy["type"] = json!("m.room.policy");
        policy["state_key"] = json!("");
        let error = sign(&ctx, "remote.example", &policy).await.unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn origin_outside_the_room_is_403() {
        let mut ctx = test_ctx().await;
        ctx.signer = Some(Arc::new(TestSigner(SigningKey::generate(&mut OsRng)))
            as Arc<dyn shitpost_cluster::signer::FederationSigner>);
        seed_room(&ctx, "!r:example.org", true).await;
        let error = sign(&ctx, "stranger.example", &pdu("!r:example.org"))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
    }
}
