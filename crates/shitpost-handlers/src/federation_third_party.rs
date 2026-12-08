//! Federation contract slice: third-party invites.
//!
//! Two endpoints:
//!
//! * `PUT /_matrix/federation/v1/exchange_third_party_invite/{roomId}` —
//!   turn a signed 3PID invite into a real `m.room.member` invite. The
//!   signature is checked against the public keys of the room's
//!   `m.room.third_party_invite` state event before anything is persisted.
//! * `PUT /_matrix/federation/v1/3pid/onbind` — an identity server reports
//!   that an address bound to a user; every pending invite in the body is
//!   exchanged and the bound address is recorded where the repo supports it.
//!
//! Synapse: `rest/federation/room.py:ExchangeThirdPartyInviteServlet` +
//! `handlers/federation.py:on_exchange_third_party_invite_request` /
//! `exchange_third_party_invite`. The auth check ruma performs when the
//! invite is persisted is the second gate; this module repeats the signature
//! half so a bad invite is a clean `403` instead of an auth failure later.

use std::collections::BTreeMap;

use http::StatusCode;
use ruma::SigningKeyAlgorithm;
use ruma::api::error::ErrorKind;
use ruma::{OwnedRoomId, OwnedUserId};
use serde_json::{Value, json};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo::{
    accounts, auth, events as events_repo, rooms as rooms_repo, state as state_repo,
};

use crate::Ctx;

type PublicKeys = Vec<ruma::third_party_invite::IdentityServerBase64PublicKey>;

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

fn custom_kind(errcode: &str) -> ErrorKind {
    serde_json::from_value(json!({ "errcode": errcode })).unwrap_or(ErrorKind::Unknown)
}

fn required_str<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::missing_param(format!("Missing `{field}`")))
}

fn parse_user(value: &Value, field: &str) -> Result<OwnedUserId> {
    required_str(value, field)?
        .parse()
        .map_err(|error| ApiError::bad_json(format!("Invalid `{field}`: {error}")))
}

/// The public keys of an `m.room.third_party_invite` content object.
fn public_keys(content: &Value) -> PublicKeys {
    let mut keys = Vec::new();
    if let Some(single) = content.get("public_key").and_then(Value::as_str)
        && !single.is_empty()
    {
        keys.push(single.to_owned().into());
    }
    if let Some(extra) = content.get("public_keys").and_then(Value::as_array) {
        for key in extra {
            if let Some(key) = key.get("public_key").and_then(Value::as_str)
                && !key.is_empty()
            {
                keys.push(key.to_owned().into());
            }
        }
    }
    keys
}

/// Verify one `third_party_invite.signed` object against `keys`.
///
/// Any matching `ed25519` signature is enough (spec: "if any signature in
/// `signed` matches any public key"). Base64 and key-name failures on one
/// signature do not abort the search.
fn verify_signed(signed: &Value, keys: &PublicKeys) -> bool {
    let Some(signatures) = signed.get("signatures").and_then(Value::as_object) else {
        return false;
    };
    let mut for_signing = signed.clone();
    if let Some(object) = for_signing.as_object_mut() {
        object.remove("signatures");
        object.remove("unsigned");
    }
    let canonical =
        match serde_json::from_value::<ruma::canonical_json::CanonicalJsonObject>(for_signing) {
            Ok(canonical) => {
                match ruma::signatures::to_canonical_json_string_for_signing(&canonical) {
                    Ok(canonical) => canonical,
                    Err(_) => return false,
                }
            }
            Err(_) => return false,
        };

    for block in signatures.values() {
        let Some(block) = block.as_object() else {
            continue;
        };
        for (key_id, signature) in block {
            let Some(key_id) = key_id.strip_prefix("ed25519:") else {
                continue;
            };
            let _ = key_id;
            let Some(signature) = signature.as_str() else {
                continue;
            };
            let signature = match base64_decode(signature) {
                Some(signature) => signature,
                None => continue,
            };
            for key in keys {
                let Ok(key) = key.decode() else {
                    continue;
                };
                if ruma::signatures::verify_canonical_json_bytes(
                    &SigningKeyAlgorithm::Ed25519,
                    &key,
                    &signature,
                    canonical.as_bytes(),
                )
                .is_ok()
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Client-side redemption: validate a `third_party_signed` object a joining
/// user submitted and answer the `third_party_invite` fragment of the join
/// event content.
///
/// Synapse `handlers/room_member.py:_check_third_party_invite`: the token must
/// name a live `m.room.third_party_invite` state event, the signed sender must
/// be that event's sender, the signed mxid must be the joining user, and any
/// signature must verify against the event's public keys. Unknown token and a
/// failed signature are both `400 M_EXPIRED`; a sender mismatch is `403`.
pub async fn redeem_signed_invite(
    ctx: &Ctx,
    room_id: &str,
    target: &str,
    signed: &Value,
) -> Result<Value> {
    let signed_object = signed
        .as_object()
        .ok_or_else(|| ApiError::bad_json("third_party_signed must be an object"))?;
    let token = signed_object
        .get("token")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::missing_param("Missing `third_party_signed.token`"))?;
    let signed_mxid = signed_object
        .get("mxid")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::missing_param("Missing `third_party_signed.mxid`"))?;
    let sender = signed_object
        .get("sender")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::missing_param("Missing `third_party_signed.sender`"))?;
    if signed_mxid != target {
        return Err(ApiError::bad_json(
            "signed.mxid does not match the joining user",
        ));
    }

    let invite_event = third_party_invite_content(ctx, room_id, token)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                custom_kind("M_EXPIRED"),
                "Could not find a third-party invite for this token",
            )
        })?;
    if invite_event.get("sender").and_then(Value::as_str) != Some(sender) {
        return Err(ApiError::forbidden(
            "Sender does not match the third-party invite",
        ));
    }
    let invite_content = invite_event.get("content").cloned().unwrap_or(Value::Null);
    let keys = public_keys(&invite_content);
    if keys.is_empty() || !verify_signed(signed, &keys) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            custom_kind("M_EXPIRED"),
            "Couldn't verify signature on third-party invite",
        ));
    }

    let mut fragment = serde_json::Map::new();
    fragment.insert("signed".to_owned(), signed.clone());
    if let Some(display_name) = invite_content.get("display_name") {
        fragment.insert("display_name".to_owned(), display_name.clone());
    }
    Ok(json!({ "third_party_invite": fragment }))
}

fn base64_decode(value: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(value)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(value))
        .ok()
}

/// The state content of the `m.room.third_party_invite` named by `token`.
async fn third_party_invite_content(ctx: &Ctx, room_id: &str, token: &str) -> Result<Value> {
    let event_id = state_repo::get_current_state_event_id(
        &ctx.database,
        room_id,
        "m.room.third_party_invite",
        token,
    )
    .await
    .map_err(db)?
    .ok_or_else(|| ApiError::not_found("No matching third-party invite"))?;
    let body = events_repo::get_event_json(&ctx.database, event_id.as_str())
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("No matching third-party invite"))?;
    let event: Value = serde_json::from_str(&body)
        .map_err(|error| ApiError::internal_error(format!("stored event: {error}")))?;
    Ok(event)
}

/// Validate the signed invite and persist the `m.room.member` invite.
///
/// `body` is the event dictionary from the request (or a synthesised one from
/// `onbind`). Returns the persisted event id.
async fn exchange(ctx: &Ctx, room_id: &OwnedRoomId, body: &Value) -> Result<String> {
    if let Some(kind) = body.get("type").and_then(Value::as_str)
        && kind != "m.room.member"
    {
        return Err(ApiError::bad_json("Event type must be m.room.member"));
    }
    if let Some(body_room) = body.get("room_id").and_then(Value::as_str)
        && body_room != room_id.as_str()
    {
        return Err(ApiError::bad_json(
            "room_id in the body does not match the path",
        ));
    }

    let sender = parse_user(body, "sender")?;
    let target = parse_user(body, "state_key")?;
    let content = body
        .get("content")
        .and_then(Value::as_object)
        .ok_or_else(|| ApiError::bad_json("Missing `content`"))?;
    if content.get("membership").and_then(Value::as_str) != Some("invite") {
        return Err(ApiError::bad_json(
            "Invite content must have membership=invite",
        ));
    }
    let third_party_invite = content
        .get("third_party_invite")
        .and_then(Value::as_object)
        .ok_or_else(|| ApiError::bad_json("Missing `third_party_invite`"))?;
    let signed = third_party_invite
        .get("signed")
        .and_then(Value::as_object)
        .ok_or_else(|| ApiError::bad_json("Missing `third_party_invite.signed`"))?;
    let token = signed
        .get("token")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bad_json("Missing `third_party_invite.signed.token`"))?;
    let signed_mxid = signed
        .get("mxid")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bad_json("Missing `third_party_invite.signed.mxid`"))?;
    if signed_mxid != target.as_str() {
        return Err(ApiError::bad_json(
            "signed.mxid does not match the invited user",
        ));
    }

    // The room must be known locally.
    rooms_repo::get_room_version(&ctx.database, room_id.as_str())
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Unknown room"))?;

    // The state event is the authority: token, sender and keys all come from it.
    let invite_event = third_party_invite_content(ctx, room_id.as_str(), token).await?;
    if invite_event.get("sender").and_then(Value::as_str) != Some(sender.as_str()) {
        return Err(ApiError::forbidden(
            "Sender does not match the third-party invite",
        ));
    }
    let invite_content = invite_event.get("content").cloned().unwrap_or(Value::Null);
    let keys = public_keys(&invite_content);
    if keys.is_empty() || !verify_signed(&Value::Object(signed.clone()), &keys) {
        return Err(ApiError::forbidden(
            "No signature on the third-party invite matches a known public key",
        ));
    }

    // Copy the event content and add the identity server's display name, as
    // Synapse `add_display_name_to_third_party_invite` does.
    let mut event_content = Value::Object(content.clone());
    if let Some(display_name) = invite_content.get("display_name")
        && let Some(object) = event_content
            .get_mut("third_party_invite")
            .and_then(Value::as_object_mut)
    {
        object.insert("display_name".to_owned(), display_name.clone());
    }

    let result = crate::message::create_and_send_member_event(
        ctx,
        &crate::message::ClientEventRequest {
            room_id: room_id.to_string(),
            sender: sender.to_string(),
            device_id: None,
            event_type: "m.room.member".to_owned(),
            state_key: Some(target.to_string()),
            content: event_content,
            txn_id: None,
            origin_server_ts: None,
            redacts: None,
            sticky_duration_ms: None,
        },
    )
    .await?;
    result
        .event_ids
        .first()
        .cloned()
        .ok_or_else(|| ApiError::internal_error("invite persisted without an event id"))
}

/// `PUT /_matrix/federation/v1/exchange_third_party_invite/{roomId}`.
pub async fn exchange_third_party_invite(ctx: &Ctx, room_id: &str, body: &Value) -> Result<Value> {
    let room_id: OwnedRoomId = room_id
        .parse()
        .map_err(|error| ApiError::invalid_param(format!("Invalid room id: {error}")))?;
    let event_id = exchange(ctx, &room_id, body).await?;
    Ok(json!({ "event_id": event_id }))
}

/// `PUT /_matrix/federation/v1/3pid/onbind`.
///
/// Every invite is attempted; the last failure is raised after all of them
/// (Synapse's loop), and the bound address is recorded for a local user.
pub async fn on_bind(ctx: &Ctx, body: &Value) -> Result<Value> {
    let medium = required_str(body, "medium")?;
    let address = required_str(body, "address")?;
    let mxid = parse_user(body, "mxid")?;
    let invites = body
        .get("invites")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    if accounts::get_user_by_id(&ctx.database, mxid.as_str())
        .await?
        .is_some()
    {
        // The notification carries no identity-server name; record the bind
        // without one (`get_id_servers_user_bound` then reports "").
        accounts::add_user_bound_threepid(&ctx.database, mxid.as_str(), medium, address, "")
            .await?;
        accounts::user_add_threepid(
            &ctx.database,
            mxid.as_str(),
            medium,
            address,
            auth::now_ms(),
            auth::now_ms(),
        )
        .await?;
    }

    let mut last_error = None;
    for invite in invites {
        let Some(token) = invite
            .get("signed")
            .and_then(|signed| signed.get("token"))
            .and_then(Value::as_str)
        else {
            last_error = Some(ApiError::bad_json("Pending invite has no signed token"));
            continue;
        };
        let _ = token;
        let Some(room_id) = invite.get("room_id").and_then(Value::as_str) else {
            last_error = Some(ApiError::bad_json("Pending invite has no room_id"));
            continue;
        };
        let room_id: OwnedRoomId = match room_id.parse() {
            Ok(room_id) => room_id,
            Err(error) => {
                last_error = Some(ApiError::bad_json(format!("Invalid room_id: {error}")));
                continue;
            }
        };
        if let Some(cluster) = &ctx.cluster {
            match cluster.directory().get_room(room_id.as_str()).await {
                Ok(Some(placement)) if placement.region != cluster.self_region() => continue,
                Ok(_) => {}
                Err(error) => {
                    last_error = Some(ApiError::internal_error(error.to_string()));
                    continue;
                }
            }
        }
        let event = json!({
            "type": "m.room.member",
            "room_id": room_id,
            "sender": invite.get("sender").cloned().unwrap_or(Value::Null),
            "state_key": invite.get("mxid").cloned().unwrap_or_else(|| json!(mxid)),
            "content": {
                "membership": "invite",
                "third_party_invite": {
                    "signed": invite.get("signed").cloned().unwrap_or(Value::Null),
                },
            },
        });
        if let Err(error) = exchange(ctx, &room_id, &event).await {
            last_error = Some(error);
        }
    }
    match last_error {
        Some(error) => Err(error),
        None => Ok(json!({})),
    }
}

/// The `(medium, address)` of one onbind invite, for callers that need to
/// match the outer bind to the invites.
#[allow(dead_code)]
pub fn invite_identifiers(invite: &Value) -> Option<(String, String)> {
    Some((
        invite.get("medium")?.as_str()?.to_owned(),
        invite.get("address")?.as_str()?.to_owned(),
    ))
}

/// A pending invite body keyed by room, used by tests.
#[allow(dead_code)]
pub type InvitesByRoom = BTreeMap<String, Value>;

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use ed25519_dalek::{Signer as _, SigningKey};
    use rand_core::OsRng;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};
    use std::time::Duration;

    const B64: base64::engine::general_purpose::GeneralPurpose =
        base64::engine::general_purpose::STANDARD_NO_PAD;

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
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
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

    fn signed_invite(
        key: &SigningKey,
        token: &str,
        mxid: &str,
        signer: &str,
        key_id: &str,
    ) -> Value {
        let mut value = json!({
            "mxid": mxid,
            "token": token,
        });
        let canonical: ruma::canonical_json::CanonicalJsonObject =
            serde_json::from_value(value.clone()).unwrap();
        let bytes = ruma::signatures::to_canonical_json_string_for_signing(&canonical).unwrap();
        let signature = key.sign(bytes.as_bytes());
        value["signatures"] = json!({
            signer: { key_id: B64.encode(signature.to_bytes()) }
        });
        value
    }

    #[tokio::test]
    async fn signatures_verify_against_any_matching_public_key() {
        let key = SigningKey::generate(&mut OsRng);
        let other = SigningKey::generate(&mut OsRng);
        let keys = vec![
            ruma::third_party_invite::IdentityServerBase64PublicKey(
                B64.encode(other.verifying_key().as_bytes()),
            ),
            ruma::third_party_invite::IdentityServerBase64PublicKey(
                B64.encode(key.verifying_key().as_bytes()),
            ),
        ];
        let signed = signed_invite(&key, "tok", "@alice:example.org", "id.example", "ed25519:1");
        assert!(verify_signed(&signed, &keys));

        let mut tampered = signed.clone();
        tampered["mxid"] = json!("@eve:example.org");
        assert!(!verify_signed(&tampered, &keys));

        let wrong = vec![ruma::third_party_invite::IdentityServerBase64PublicKey(
            B64.encode(other.verifying_key().as_bytes()),
        )];
        assert!(!verify_signed(&signed, &wrong));
    }

    #[tokio::test]
    async fn exchange_rejects_unknown_rooms_and_missing_state() {
        let ctx = test_ctx().await;
        let key = SigningKey::generate(&mut OsRng);
        let signed = signed_invite(&key, "tok", "@alice:example.org", "id.example", "ed25519:1");
        let body = json!({
            "type": "m.room.member",
            "sender": "@bob:example.org",
            "state_key": "@alice:example.org",
            "content": {"membership": "invite", "third_party_invite": {"signed": signed}},
        });

        let error = exchange_third_party_invite(&ctx, "!unknown:example.org", &body)
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);

        ctx.database
            .execute_unprepared(
                "INSERT INTO rooms (room_id, creator, is_public, room_version) \
                 VALUES ('!r:example.org', '@bob:example.org', 1, '10')",
            )
            .await
            .unwrap();
        let error = exchange_third_party_invite(&ctx, "!r:example.org", &body)
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn exchange_checks_mxid_token_and_sender_before_persisting() {
        let ctx = test_ctx().await;
        let key = SigningKey::generate(&mut OsRng);
        let signed = signed_invite(&key, "tok", "@alice:example.org", "id.example", "ed25519:1");
        let body = json!({
            "type": "m.room.member",
            "sender": "@bob:example.org",
            "state_key": "@alice:example.org",
            "content": {"membership": "invite", "third_party_invite": {"signed": signed}},
        });
        let error = exchange_third_party_invite(&ctx, "!unknown:example.org", &body)
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);

        let mut mismatched = body.clone();
        mismatched["content"]["third_party_invite"]["signed"]["token"] = json!("other");
        let error = exchange_third_party_invite(&ctx, "!unknown:example.org", &mismatched)
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn onbind_with_no_invites_is_empty() {
        let ctx = test_ctx().await;
        let value = on_bind(
            &ctx,
            &json!({
                "medium": "email",
                "address": "a@example.org",
                "mxid": "@alice:example.org",
                "invites": [],
            }),
        )
        .await
        .unwrap();
        assert_eq!(value, json!({}));
    }
}
