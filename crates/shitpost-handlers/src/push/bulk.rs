//! Bulk push rule evaluation — the port of Synapse
//! `push/bulk_push_rule_evaluator.py`.
//!
//! `evaluate_for_event` answers, for one event being persisted: which local
//! users get which actions (`event_push_actions` rows), whether the event
//! counts as unread (MSC2654), and which thread it belongs to. The caller
//! stages the result and flushes it inside the persist transaction
//! (`message::persist_client_event` → `repo::push::add_push_actions_to_staging`
//! → `repo::push::flush_staging_txn`), exactly the
//! `event_push_actions_staging` flow RESOLVED.md settles on.
//!
//! Everything here is a pure function of (`Ctx`, event, context): rules,
//! members, profiles and power levels are re-read from SQL every call.

use std::collections::HashMap;

use http::Method;
use serde_json::{Value, json};
use shitpost_core::config::InviteRule;
use shitpost_core::types::{EventBase, Session, StateMap, UnpersistedEventContext};
use shitpost_core::{ApiError, Result};

use crate::Ctx;
use crate::event_auth;
use crate::push::base_rules::{self, Rule};
use crate::push::evaluator::{PushRuleEvaluator, flatten_dict};

/// The evaluation result for one event.
pub struct EventPushActions {
    /// `(user_id, actions, count_as_unread)` for every user who must be
    /// notified or counted unread (Synapse filters `dont_notify`/`coalesce`
    /// out; users with no matching rule are absent unless `count_as_unread`).
    /// The unread flag is per user because an unsubscribed thread suppresses
    /// it (MSC4306), while the event-global flag stays on `count_as_unread`.
    pub user_actions: Vec<(String, Vec<Value>, bool)>,
    /// MSC2654 count-as-unread for the event (before thread sub suppression).
    pub count_as_unread: bool,
    /// The event's thread id: the `m.thread` parent, the walked-up thread
    /// root, or `"main"`.
    pub thread_id: String,
}

/// Synapse `bulk_push_rule_evaluator.STATE_EVENT_TYPES_TO_MARK_UNREAD`.
const STATE_EVENT_TYPES_TO_MARK_UNREAD: [&str; 4] = [
    "m.room.topic",
    "m.room.name",
    "m.room.avatar",
    "m.room.tombstone",
];

/// Synapse `_should_count_as_unread`.
///
/// Synapse gates this on `experimental.msc2654_enabled`; the switch lives in
/// `Config` (default off) and the caller applies it.
fn should_count_as_unread(event: &EventBase) -> bool {
    // Notices never count.
    if event.event_type == "m.room.message"
        && event.content.get("msgtype") == Some(&json_str("m.notice"))
    {
        return false;
    }
    // Edits never count.
    if relation_of(event).is_some_and(|(rel_type, _)| rel_type == "m.replace") {
        return false;
    }
    // A non-empty string body counts.
    if event
        .content
        .get("body")
        .and_then(Value::as_str)
        .is_some_and(|body| !body.is_empty())
    {
        return true;
    }
    // A few state events count.
    if event.state_key.is_some()
        && STATE_EVENT_TYPES_TO_MARK_UNREAD.contains(&event.event_type.as_str())
    {
        return true;
    }
    // Encrypted events count.
    if event.state_key.is_none() && event.event_type == "m.room.encrypted" {
        return true;
    }
    false
}

fn json_str(s: &str) -> Value {
    Value::String(s.to_owned())
}

/// The `m.relates_to` relation of an event: `(rel_type, event_id)`.
fn relation_of(event: &EventBase) -> Option<(String, String)> {
    let relates_to = event.content.get("m.relates_to")?;
    let rel_type = relates_to.get("rel_type")?.as_str()?.to_owned();
    let event_id = relates_to.get("event_id")?.as_str()?.to_owned();
    Some((rel_type, event_id))
}

/// Synapse `_get_rules_for_event`'s candidate list, minus the appservice
/// users (which Synapse filters out of the member list in place).
async fn candidates_for_event(ctx: &Ctx, event: &EventBase) -> Result<Vec<String>> {
    let db = &ctx.database;
    let mut local_users: Vec<String> = Vec::new();

    if event.event_type == "m.room.member" {
        // Synapse: for membership events only the target is evaluated ("At
        // the cost of violating the spec a little, we can skip fetching a
        // huge number of push rules in large rooms"), and only when the
        // target is already in the room — no pushes for pre-emptive bans.
        let target = event.state_key.clone().unwrap_or_default();
        if event.sender != target
            && is_local(ctx, &target)
            && shitpost_data::repo::rooms::check_local_user_in_room(db, &target, &event.room_id)
                .await
                .map_err(db_err)?
        {
            local_users.push(target.clone());
        }
        // An invite may push the invitee even though they are not in the room
        // yet (Synapse's `Membership.INVITE` branch). MSC4155 blocked or
        // ignored invites evaluate nobody at all.
        if event.content.get("membership") == Some(&json_str("invite")) && is_local(ctx, &target) {
            if crate::room_membership::invite_rule_for(ctx, &target, &event.sender).await?
                != InviteRule::Allow
            {
                return Ok(Vec::new());
            }
            if !local_users.contains(&target) {
                local_users.push(target);
            }
        }
    } else {
        local_users = shitpost_data::repo::rooms::get_local_users_in_room(db, &event.room_id)
            .await
            .map_err(db_err)?;
    }

    // Appservice users never get push (Synapse's `get_if_app_services_interested_in_user`).
    let mut out = Vec::with_capacity(local_users.len());
    for user_id in local_users {
        if shitpost_data::repo::appservice::get_if_app_services_interested_in_user(db, &user_id)
            .await
            .map_err(db_err)?
        {
            continue;
        }
        out.push(user_id);
    }
    Ok(out)
}

fn is_local(ctx: &Ctx, user_id: &str) -> bool {
    user_id
        .rsplit_once(':')
        .is_some_and(|(_, server)| server == ctx.config.server_name.as_str())
}

pub async fn local_rule_state(ctx: &Ctx, user_id: &str) -> Result<Value> {
    let rows = shitpost_data::repo::push::get_push_rules_rows_for_user(&ctx.database, user_id)
        .await
        .map_err(db_err)?;
    let enabled =
        shitpost_data::repo::push::get_push_rules_enabled_for_user(&ctx.database, user_id)
            .await
            .map_err(db_err)?;
    let msc4306 = crate::experimental_features::enabled(
        &ctx.database,
        user_id,
        "org.matrix.msc4306",
        ctx.config.msc4306_enabled,
    )
    .await?;
    Ok(json!({
        "rules": rows,
        "enabled": enabled,
        "msc4306": msc4306,
    }))
}

async fn remote_rule_state(ctx: &Ctx, user_id: &str, home: &str) -> Result<Value> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let base = cluster
        .region_urls()
        .get(home)
        .ok_or_else(|| ApiError::internal_error("unknown user home"))?;
    let encoded =
        percent_encoding::utf8_percent_encode(user_id, percent_encoding::NON_ALPHANUMERIC);
    let uri = format!("/_internal/push_rules/{encoded}");
    let user = user_id
        .parse()
        .map_err(|_| ApiError::internal_error("user id"))?;
    let session = Session::user(user, "".into());
    let body = b"{}".to_vec();
    let header = crate::internal::assertion(
        ctx,
        &session,
        crate::internal::AssertionTarget::new(user_id, 0, home),
        &Method::POST,
        &uri,
        &body,
    )
    .await?;
    let response = ctx
        .internal
        .post(format!("{}{uri}", base.trim_end_matches('/')))
        .header(crate::internal::ASSERTION, header)
        .header(crate::internal::FENCE, "0")
        .header(crate::internal::REGION, cluster.self_region())
        .header(crate::internal::HOP, "1")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("push rules: {error}")))?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(ApiError::internal_error(format!("push rules: {text}")));
    }
    serde_json::from_str(&text).map_err(|error| ApiError::internal_error(error.to_string()))
}

/// The user's merged rules in evaluation order (Synapse
/// `bulk_get_push_rules` + `FilteredPushRules`; one query pair per user is
/// the same set, and `merged_rules` is the shared merge with the base rules).
async fn rules_by_user(
    ctx: &Ctx,
    user_ids: &[String],
) -> Result<HashMap<String, (Vec<(Rule, bool)>, bool)>> {
    let mut out = HashMap::with_capacity(user_ids.len());
    for user_id in user_ids {
        let home = match ctx.cluster.as_ref() {
            Some(cluster) => cluster
                .user_home(user_id)
                .await
                .map_err(|error| ApiError::internal_error(error.to_string()))?
                .filter(|placement| placement.region != cluster.self_region())
                .map(|placement| placement.region),
            None => None,
        };
        let state = match home {
            Some(home) => remote_rule_state(ctx, user_id, &home).await?,
            None => local_rule_state(ctx, user_id).await?,
        };
        let rows: Vec<shitpost_data::repo::push::PushRuleRow> =
            serde_json::from_value(state["rules"].clone())
                .map_err(|error| ApiError::internal_error(error.to_string()))?;
        let enabled: HashMap<String, bool> = serde_json::from_value(state["enabled"].clone())
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        let msc4306 = state["msc4306"].as_bool().unwrap_or(false);
        out.insert(
            user_id.clone(),
            (base_rules::merged_rules(&rows, &enabled, msc4306), msc4306),
        );
    }
    Ok(out)
}

/// The `notifications` map of the room's power levels (Synapse reads it off
/// the power-levels event it fetched for `get_user_power_level`).
async fn notification_power_levels(
    ctx: &Ctx,
    state: &StateMap<String>,
) -> Result<std::collections::BTreeMap<String, i64>> {
    let mut out = std::collections::BTreeMap::new();
    let Some(pl_id) = state.get(&("m.room.power_levels".to_owned(), String::new())) else {
        return Ok(out);
    };
    let Some(event) = shitpost_data::repo::events::get_event(&ctx.database, pl_id)
        .await
        .map_err(db_err)?
    else {
        return Ok(out);
    };
    let wire = crate::message::wire_stored(&event, &Default::default()).map_err(db_err)?;
    if let Some(map) = wire
        .get("content")
        .and_then(|content| content.get("notifications"))
        .and_then(Value::as_object)
    {
        for (key, value) in map {
            if let Some(level) = value.as_i64() {
                out.insert(key.clone(), level);
            }
        }
    }
    Ok(out)
}

/// The event's thread id (Synapse's relation handling in
/// `action_for_event_by_user`): an `m.thread` relation names its parent as
/// the root; any other relation walks up to its thread; no relation is
/// `"main"`.
async fn thread_id_for_event(ctx: &Ctx, event: &EventBase) -> Result<String> {
    match relation_of(event) {
        Some((rel_type, parent)) if rel_type == "m.thread" => Ok(parent),
        Some((_, parent)) => shitpost_data::repo::relations::get_thread_id(&ctx.database, &parent)
            .await
            .map_err(db_err),
        None => Ok("main".to_owned()),
    }
}

/// Synapse `filter_event_for_clients_with_state` on the local-send path: the
/// candidates are the users joined *now* (and `context.state_before` is the
/// state at the event — a live send has no history between the two), so a
/// joined user sees the event and an invitee sees their own invite. The
/// historical-message case Synapse's filter exists for (a user joining after
/// the event, e.g. out of a delayed event) cannot occur here: delayed events
/// and backfill are out of scope.
fn visible_to(event: &EventBase, user_id: &str, state_before: &StateMap<String>) -> bool {
    if event.state_key.as_deref() == Some(user_id) {
        // The target of a membership event always sees it.
        return true;
    }
    state_before
        .get(&("m.room.member".to_owned(), user_id.to_owned()))
        .is_some()
}

/// Synapse `BulkPushRuleEvaluator.action_for_event_by_user`: evaluate the
/// event for every candidate and collect the per-user actions.
pub async fn evaluate_for_event(
    ctx: &Ctx,
    event: &EventBase,
    context: &UnpersistedEventContext,
) -> Result<EventPushActions> {
    // Local sends are never outliers, so Synapse's `is_notifiable()` is
    // always true here; historical (backfilled) messages never take this
    // path.
    let count_as_unread = ctx.config.msc2654_enabled && should_count_as_unread(event);
    let thread_id = thread_id_for_event(ctx, event).await?;

    let candidates = candidates_for_event(ctx, event).await?;
    if candidates.is_empty() {
        return Ok(EventPushActions {
            user_actions: Vec::new(),
            count_as_unread,
            thread_id,
        });
    }

    let rules = rules_by_user(ctx, &candidates).await?;
    let room_member_count =
        shitpost_data::repo::rooms::get_number_joined_users_in_room(&ctx.database, &event.room_id)
            .await
            .map_err(db_err)?
            .max(0) as u64;
    let sender_power_level =
        event_auth::user_power_level(ctx, &event.sender, &context.state_before).await?;
    let notification_power_levels = notification_power_levels(ctx, &context.state_before).await?;
    let profiles = shitpost_data::repo::rooms::get_subset_users_in_room_with_profiles(
        &ctx.database,
        &event.room_id,
        &candidates,
    )
    .await
    .map_err(db_err)?;

    // Synapse flattens the event dict, whose keys are the wire names —
    // `type`, not the Rust field name `event_type`; push conditions read
    // those exact keys (`type`, `content.body`, `sender`, `state_key`, …).
    let wire = json!({
        "event_id": event.event_id,
        "room_id": event.room_id,
        "sender": event.sender,
        "type": event.event_type,
        "state_key": event.state_key,
        "origin_server_ts": event.origin_server_ts,
        "content": event.content,
    });
    let flattened_keys = flatten_dict(&wire);
    let body = event
        .content
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let has_mentions = event.content.get("m.mentions").is_some();

    // Thread subscriptions (MSC4306): one query for every candidate, only for
    // events inside a thread. The per-user feature switch decides below
    // whether a user's rows are consulted; no row is the default unsubscribed
    // state.
    let in_thread = thread_id != "main";
    let subscribed_users = if in_thread {
        shitpost_data::repo::thread_subscriptions::subscribed_users(
            &ctx.database,
            &event.room_id,
            &thread_id,
            &candidates,
        )
        .await
        .map_err(db_err)?
    } else {
        HashMap::new()
    };

    // MSC3664 (related_event_match) and MSC3931 (room_version_supports) are
    // experimental in Synapse and default to off. Synapse's defaults, applied
    // here.
    let evaluator = PushRuleEvaluator {
        flattened_keys,
        body,
        has_mentions,
        room_member_count,
        notification_power_levels,
        sender_power_level: Some(sender_power_level),
        related_events_flattened: Default::default(),
        related_event_match_enabled: false,
        room_version_feature_flags: Vec::new(),
        msc3931_enabled: false,
        msc4210_enabled: false,
        msc4306_enabled: ctx.config.msc4306_enabled,
        in_thread,
        thread_subscription: None,
    };

    let mut user_actions: Vec<(String, Vec<Value>, bool)> = Vec::new();
    for user_id in &candidates {
        // Synapse: "We never notify a user about their own actions."
        if user_id == &event.sender {
            continue;
        }
        if !visible_to(event, user_id, &context.state_before) {
            continue;
        }
        let Some((rules, msc4306)) = rules.get(user_id) else {
            continue;
        };

        // The display name is the profile one; for a membership event the
        // target's own displayname may not be in the profile yet.
        let display_name = profiles
            .iter()
            .find(|profile| profile.user_id == *user_id)
            .and_then(|profile| profile.display_name.clone())
            .or_else(|| {
                if event.event_type == "m.room.member"
                    && event.state_key.as_deref() == Some(user_id.as_str())
                {
                    event
                        .content
                        .get("displayname")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                } else {
                    None
                }
            });

        let mut evaluator = evaluator.clone();
        evaluator.msc4306_enabled = *msc4306;
        evaluator.thread_subscription = subscribed_users.get(user_id).copied();
        let actions = evaluator.run(rules, Some(user_id), display_name.as_deref());
        // An unsubscribed thread produces no activity at all: mentions still
        // notify (their row exists), but they do not count as unread.
        let thread_managed = in_thread && *msc4306;
        let count_as_unread =
            count_as_unread && (!thread_managed || subscribed_users.contains_key(user_id));
        if actions.iter().any(|action| action == &json_str("notify")) {
            user_actions.push((user_id.clone(), actions, count_as_unread));
        } else if count_as_unread {
            // Synapse seeds an empty actions list so the row still lands in
            // `event_push_actions` with `unread = 1`.
            user_actions.push((user_id.clone(), Vec::new(), count_as_unread));
        }
    }

    Ok(EventPushActions {
        user_actions,
        count_as_unread,
        thread_id,
    })
}

fn db_err(error: impl std::fmt::Display) -> ApiError {
    ApiError::internal_error(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(event_type: &str, state_key: Option<&str>, content: Value) -> EventBase {
        EventBase {
            event_id: "$e".to_owned(),
            room_id: "!r:example.org".to_owned(),
            sender: "@alice:example.org".to_owned(),
            event_type: event_type.to_owned(),
            state_key: state_key.map(str::to_owned),
            content,
            origin_server_ts: 1,
        }
    }

    #[test]
    fn count_as_unread_decision_table() {
        // A message with a body counts…
        assert!(should_count_as_unread(&event(
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "hi"})
        )));
        // …unless it is a notice, an edit, or bodyless.
        assert!(!should_count_as_unread(&event(
            "m.room.message",
            None,
            json!({"msgtype": "m.notice", "body": "hi"})
        )));
        assert!(!should_count_as_unread(&event(
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "hi", "m.relates_to": {"rel_type": "m.replace", "event_id": "$x"}})
        )));
        assert!(!should_count_as_unread(&event(
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": ""})
        )));
        // The unread-marked state events count…
        for state_type in STATE_EVENT_TYPES_TO_MARK_UNREAD {
            assert!(
                should_count_as_unread(&event(state_type, Some(""), json!({}))),
                "{state_type} must count as unread"
            );
        }
        assert!(!should_count_as_unread(&event(
            "m.room.member",
            Some("@bob:example.org"),
            json!({"membership": "join"})
        )));
        // …and so do encrypted messages.
        assert!(should_count_as_unread(&event(
            "m.room.encrypted",
            None,
            json!({"ciphertext": "x"})
        )));
    }

    #[test]
    fn thread_id_from_relation_shapes() {
        assert_eq!(
            relation_of(&event(
                "m.room.message",
                None,
                json!({"m.relates_to": {"rel_type": "m.thread", "event_id": "$root"}})
            )),
            Some(("m.thread".to_owned(), "$root".to_owned()))
        );
        assert_eq!(
            relation_of(&event("m.room.message", None, json!({"body": "hi"}))),
            None
        );
    }

    // -- the full evaluation -> staging -> flush path -----------------------

    use std::time::Duration;

    use shitpost_data::sea_orm::{
        ConnectOptions, ConnectionTrait, Database, DatabaseConnection, TransactionTrait,
    };

    /// In-memory SQLite through the real migration DDL (one connection: each
    /// pooled `sqlite::memory:` connection would get its own empty database).
    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:".to_owned());
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect");
        for sql in [
            include_str!("../../../shitpost-data/src/migrations/0000-reserved.sql"),
            include_str!("../../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../../shitpost-data/src/migrations/0150_accounts_experimental.sql"),
            include_str!("../../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../../shitpost-data/src/migrations/0300_devices.sql"),
            include_str!("../../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../../shitpost-data/src/migrations/0500_events.sql"),
            include_str!("../../../shitpost-data/src/migrations/2500_delayed_events.sql"),
            include_str!("../../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
            include_str!("../../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../../shitpost-data/src/migrations/3000_state_dags.sql"),
            include_str!("../../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../../shitpost-data/src/migrations/0800_ephemeral.sql"),
            include_str!("../../../shitpost-data/src/migrations/0900_account_data.sql"),
            include_str!("../../../shitpost-data/src/migrations/1000_to_device.sql"),
            include_str!("../../../shitpost-data/src/migrations/1100_keys.sql"),
            include_str!("../../../shitpost-data/src/migrations/1200_media.sql"),
            include_str!("../../../shitpost-data/src/migrations/1300_push.sql"),
            include_str!("../../../shitpost-data/src/migrations/1400_directory.sql"),
            include_str!("../../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
            include_str!("../../../shitpost-data/src/migrations/1600_moderation.sql"),
            include_str!("../../../shitpost-data/src/migrations/1700_threads.sql"),
            include_str!("../../../shitpost-data/src/migrations/1800_sticky.sql"),
        ] {
            let stripped: String = sql
                .lines()
                .map(|line| match line.find("--") {
                    Some(idx) => &line[..idx],
                    None => line,
                })
                .collect::<Vec<_>>()
                .join("\n");
            for statement in stripped.split(';') {
                let statement = statement.trim();
                if statement.is_empty() {
                    continue;
                }
                db.execute_unprepared(statement)
                    .await
                    .unwrap_or_else(|err| panic!("statement failed: {err}: {statement}"));
            }
        }
        db
    }

    async fn test_ctx() -> Ctx {
        let config = shitpost_core::Config {
            public_base_url: None,
            ldap: shitpost_core::config::LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            idp: shitpost_core::config::IdpConfig::default(),
            threepid: shitpost_core::config::ThreepidConfig::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: Default::default(),
            registration: shitpost_core::config::RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: false,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: Duration::from_secs(24 * 60 * 60),
            },
            turn: Box::default(),
            ephemeral: shitpost_core::config::EphemeralConfig {
                typing_timeout: Duration::from_secs(2 * 60),
                presence_timeout: Duration::from_secs(60),
            },
            msc4306_enabled: true,
            msc2654_enabled: true,

            ..Default::default()
        };
        Ctx::new(config, test_db().await).await.unwrap()
    }

    /// Membership fixture: `local_current_membership` + `room_memberships`
    /// rows sharing one membership event id.
    async fn join(db: &DatabaseConnection, room_id: &str, user_id: &str, display_name: &str) {
        let event_id = format!("$join-{user_id}");
        db.execute_unprepared(&format!(
            "INSERT INTO local_current_membership \
             (room_id, user_id, event_id, membership) VALUES \
             ('{room_id}', '{user_id}', '{event_id}', 'join')"
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO room_memberships \
             (event_id, user_id, sender, room_id, membership, display_name) VALUES \
             ('{event_id}', '{user_id}', '{user_id}', '{room_id}', 'join', '{display_name}')"
        ))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn evaluation_stages_and_flushes_event_push_actions() {
        let mut ctx = test_ctx().await;
        let db = &ctx.database;
        let room = "!r:example.org";
        db.execute_unprepared(&format!(
            "INSERT INTO rooms (room_id, creator, room_version) VALUES ('{room}', '@alice:example.org', '10')"
        ))
        .await
        .unwrap();
        for user in ["@alice:example.org", "@bob:example.org"] {
            shitpost_data::repo::accounts::register_user(
                db, user, None, false, false, None, None, false,
            )
            .await
            .unwrap();
        }
        join(db, room, "@alice:example.org", "Alice").await;
        join(db, room, "@bob:example.org", "Bob").await;

        // Alice sends a plain message; Bob is the only other member.
        let message = event(
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "hello bob"}),
        );
        // `state_before` is the state at the event — the member events that
        // make the two users current members.
        let mut state_before = std::collections::BTreeMap::new();
        state_before.insert(
            ("m.room.member".to_owned(), "@alice:example.org".to_owned()),
            "$join-@alice:example.org".to_owned(),
        );
        state_before.insert(
            ("m.room.member".to_owned(), "@bob:example.org".to_owned()),
            "$join-@bob:example.org".to_owned(),
        );
        let context = UnpersistedEventContext {
            state_group: None,
            state_before,
            app_service_requests: Vec::new(),
        };
        // MSC2654 is off: nothing counts as unread.
        ctx.config.msc2654_enabled = false;
        let off = evaluate_for_event(&ctx, &message, &context).await.unwrap();
        assert!(!off.count_as_unread);
        ctx.config.msc2654_enabled = true;
        let evaluated = evaluate_for_event(&ctx, &message, &context).await.unwrap();

        // The default rules notify Bob and never the sender (Synapse: "We
        // never notify a user about their own actions").
        assert!(evaluated.count_as_unread);
        assert_eq!(evaluated.thread_id, "main");
        assert!(
            evaluated
                .user_actions
                .iter()
                .all(|(user_id, _, _)| user_id == "@bob:example.org"),
            "unexpected recipients: {:?}",
            evaluated.user_actions
        );
        let (_, bob_actions, _) = &evaluated.user_actions[0];
        assert!(
            bob_actions.iter().any(|action| action == &json!("notify")),
            "bob's actions: {bob_actions:?}"
        );

        // Stage + flush in one transaction (the persist path's shape); the
        // events row is what persist_events_txn would have written.
        db.execute_unprepared(&format!(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, sender, stream_ordering, depth)              VALUES (7, '{}', 'm.room.message', '{room}', '@alice:example.org', 42, 7)",
            message.event_id
        ))
        .await
        .unwrap();
        let txn = db.begin().await.unwrap();
        shitpost_data::repo::push::add_push_actions_to_staging(
            &txn,
            &message.event_id,
            &evaluated.user_actions,
            evaluated.count_as_unread,
            &evaluated.thread_id,
            1,
        )
        .await
        .unwrap();
        shitpost_data::repo::push::flush_staging_txn(&txn, room, &message.event_id, 42, 7)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // The row is what /notifications and the /sync unread counts read.
        let rows = shitpost_data::repo::push::get_push_actions_for_user(
            db,
            "@bob:example.org",
            None,
            10,
            false,
        )
        .await
        .unwrap();
        assert_eq!(rows.len(), 1, "bob must have exactly one push action row");
        assert_eq!(rows[0].event_id, message.event_id);
        let counts = shitpost_data::repo::push::get_unread_event_push_actions_by_room_for_user(
            db,
            "@bob:example.org",
            room,
        )
        .await
        .unwrap();
        assert_eq!(counts.notify_count, 1);
        assert_eq!(counts.unread_count, 1);
        // Alice has nothing.
        let rows = shitpost_data::repo::push::get_push_actions_for_user(
            db,
            "@alice:example.org",
            None,
            10,
            false,
        )
        .await
        .unwrap();
        assert!(rows.is_empty());
    }

    #[tokio::test]
    async fn thread_subscription_rule_controls_notification_and_unread() {
        let ctx = test_ctx().await;
        let db = &ctx.database;
        let room = "!r:example.org";
        db.execute_unprepared(&format!(
            "INSERT INTO rooms (room_id, creator, room_version) VALUES ('{room}', '@alice:example.org', '10')"
        ))
        .await
        .unwrap();
        for user in ["@alice:example.org", "@bob:example.org"] {
            shitpost_data::repo::accounts::register_user(
                db, user, None, false, false, None, None, false,
            )
            .await
            .unwrap();
        }
        join(db, room, "@alice:example.org", "Alice").await;
        join(db, room, "@bob:example.org", "Bob").await;
        db.execute_unprepared(&format!(
            "INSERT INTO threads (room_id, thread_id, latest_event_id, topological_ordering, \
             stream_ordering) VALUES ('{room}', '$root', '$tip', 1, 1)"
        ))
        .await
        .unwrap();

        let mut state_before = std::collections::BTreeMap::new();
        for user in ["@alice:example.org", "@bob:example.org"] {
            state_before.insert(
                ("m.room.member".to_owned(), user.to_owned()),
                format!("$join-{user}"),
            );
        }
        let context = UnpersistedEventContext {
            state_group: None,
            state_before,
            app_service_requests: Vec::new(),
        };
        let reply = |body: &str| {
            event(
                "m.room.message",
                None,
                json!({
                    "msgtype": "m.text",
                    "body": body,
                    "m.relates_to": {"rel_type": "m.thread", "event_id": "$root"},
                }),
            )
        };

        // Default state is unsubscribed: the empty `.m.rule.unsubscribed_thread`
        // wins before room rules, so no row and no unread.
        let evaluated = evaluate_for_event(&ctx, &reply("hello"), &context)
            .await
            .unwrap();
        assert!(
            evaluated.user_actions.is_empty(),
            "{:?}",
            evaluated.user_actions
        );
        assert!(evaluated.count_as_unread);

        // Subscribed: always notify, and count the event unread.
        let txn = db.begin().await.unwrap();
        shitpost_data::repo::thread_subscriptions::put(
            &txn,
            "@bob:example.org",
            room,
            "$root",
            None,
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
        let evaluated = evaluate_for_event(&ctx, &reply("hello"), &context)
            .await
            .unwrap();
        let bob = evaluated
            .user_actions
            .iter()
            .find(|(user, _, _)| user == "@bob:example.org")
            .expect("subscribed bob notified");
        assert!(bob.1.iter().any(|action| action == &json!("notify")));
        assert!(bob.2, "subscribed thread counts unread");

        // Mention beats the unsubscribed rule but the event still does not
        // become activity: notification row, unread suppressed.
        let txn = db.begin().await.unwrap();
        shitpost_data::repo::thread_subscriptions::delete(&txn, "@bob:example.org", room, "$root")
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let evaluated = evaluate_for_event(&ctx, &reply("bob hi"), &context)
            .await
            .unwrap();
        let bob = evaluated
            .user_actions
            .iter()
            .find(|(user, _, _)| user == "@bob:example.org")
            .expect("mention still notifies in an unsubscribed thread");
        assert!(bob.1.iter().any(|action| action == &json!("notify")));
        assert!(!bob.2, "unsubscribed thread suppresses unread");
    }

    #[tokio::test]
    async fn thread_subscription_suppression_follows_the_per_user_switch() {
        let mut ctx = test_ctx().await;
        let db = &ctx.database;
        let room = "!r:example.org";
        db.execute_unprepared(&format!(
            "INSERT INTO rooms (room_id, creator, room_version) VALUES ('{room}', '@alice:example.org', '10')"
        ))
        .await
        .unwrap();
        for user in ["@alice:example.org", "@bob:example.org"] {
            shitpost_data::repo::accounts::register_user(
                db, user, None, false, false, None, None, false,
            )
            .await
            .unwrap();
        }
        join(db, room, "@alice:example.org", "Alice").await;
        join(db, room, "@bob:example.org", "Bob").await;

        let mut state_before = std::collections::BTreeMap::new();
        for user in ["@alice:example.org", "@bob:example.org"] {
            state_before.insert(
                ("m.room.member".to_owned(), user.to_owned()),
                format!("$join-{user}"),
            );
        }
        let context = UnpersistedEventContext {
            state_group: None,
            state_before,
            app_service_requests: Vec::new(),
        };
        let reply = event(
            "m.room.message",
            None,
            json!({
                "msgtype": "m.text",
                "body": "bob hi",
                "m.relates_to": {"rel_type": "m.thread", "event_id": "$root"},
            }),
        );

        // Global off, per-user TRUE row: MSC4306 applies for bob, so the
        // default-unsubscribed thread notifies (mention) without unread.
        ctx.config.msc4306_enabled = false;
        db.execute_unprepared(
            "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
             VALUES ('@bob:example.org', 'org.matrix.msc4306', TRUE)",
        )
        .await
        .unwrap();
        let evaluated = evaluate_for_event(&ctx, &reply, &context).await.unwrap();
        let bob = evaluated
            .user_actions
            .iter()
            .find(|(user, _, _)| user == "@bob:example.org")
            .expect("mention still notifies under the per-user switch");
        assert!(bob.1.iter().any(|action| action == &json!("notify")));
        assert!(!bob.2, "unsubscribed thread suppresses unread");

        // Global on, per-user FALSE row: the postcontent rules disappear, so
        // the ordinary message rule notifies and counts unread.
        ctx.config.msc4306_enabled = true;
        db.execute_unprepared(
            "UPDATE per_user_experimental_features SET enabled = FALSE \
             WHERE user_id = '@bob:example.org' AND feature = 'org.matrix.msc4306'",
        )
        .await
        .unwrap();
        let evaluated = evaluate_for_event(&ctx, &reply, &context).await.unwrap();
        let bob = evaluated
            .user_actions
            .iter()
            .find(|(user, _, _)| user == "@bob:example.org")
            .expect("the ordinary message rule notifies");
        assert!(bob.1.iter().any(|action| action == &json!("notify")));
        assert!(bob.2, "without MSC4306 the thread event counts unread");
    }

    #[tokio::test]
    async fn member_events_evaluate_only_the_target() {
        let ctx = test_ctx().await;
        let db = &ctx.database;
        let room = "!r:example.org";
        db.execute_unprepared(&format!(
            "INSERT INTO rooms (room_id, creator, room_version) VALUES ('{room}', '@alice:example.org', '10')"
        ))
        .await
        .unwrap();
        for user in [
            "@alice:example.org",
            "@bob:example.org",
            "@carol:example.org",
        ] {
            shitpost_data::repo::accounts::register_user(
                db, user, None, false, false, None, None, false,
            )
            .await
            .unwrap();
        }
        join(db, room, "@alice:example.org", "Alice").await;
        join(db, room, "@bob:example.org", "Bob").await;

        // Alice bans Bob. Synapse evaluates membership events for the target
        // alone, and `.m.rule.member_event` deliberately carries *no* actions —
        // a plain membership change never notifies.
        let ban = event(
            "m.room.member",
            Some("@bob:example.org"),
            json!({"membership": "ban"}),
        );
        let mut state_before = std::collections::BTreeMap::new();
        state_before.insert(
            ("m.room.member".to_owned(), "@alice:example.org".to_owned()),
            "$join-@alice:example.org".to_owned(),
        );
        state_before.insert(
            ("m.room.member".to_owned(), "@bob:example.org".to_owned()),
            "$join-@bob:example.org".to_owned(),
        );
        let context = UnpersistedEventContext {
            state_group: None,
            state_before,
            app_service_requests: Vec::new(),
        };
        let evaluated = evaluate_for_event(&ctx, &ban, &context).await.unwrap();
        assert!(
            evaluated.user_actions.is_empty(),
            "a ban matches .m.rule.member_event (no actions) and must not notify: {:?}",
            evaluated.user_actions
        );

        // A member event that *does* notify — an invite — reaches only the
        // invitee (`.m.rule.invite_for_me`), never the other members.

        // An invite to a user who is not in the room is evaluated for the
        // invitee (they are not in `get_local_users_in_room` at all).
        let invite = event(
            "m.room.member",
            Some("@carol:example.org"),
            json!({"membership": "invite"}),
        );
        let evaluated = evaluate_for_event(&ctx, &invite, &context).await.unwrap();
        let recipients: Vec<&str> = evaluated
            .user_actions
            .iter()
            .map(|(user_id, _, _)| user_id.as_str())
            .collect();
        assert_eq!(recipients, ["@carol:example.org"], "invitee only");
        assert!(
            evaluated.user_actions[0]
                .1
                .iter()
                .any(|action| action == &json!("notify")),
            "invite_for_me must notify: {:?}",
            evaluated.user_actions
        );

        // A pre-emptive ban (target not in the room) evaluates nobody.
        let pre_emptive = event(
            "m.room.member",
            Some("@dave:example.org"),
            json!({"membership": "ban"}),
        );
        let evaluated = evaluate_for_event(&ctx, &pre_emptive, &context)
            .await
            .unwrap();
        assert!(evaluated.user_actions.is_empty());
    }

    #[tokio::test]
    async fn msc4155_filtered_invites_evaluate_no_push_candidates() {
        let mut ctx = test_ctx().await;
        ctx.config.msc4155_enabled = true;
        let invite = event(
            "m.room.member",
            Some("@carol:example.org"),
            json!({"membership": "invite"}),
        );
        let context = UnpersistedEventContext {
            state_group: None,
            state_before: Default::default(),
            app_service_requests: Vec::new(),
        };

        for field in ["ignored_users", "blocked_users"] {
            shitpost_data::repo::account_data::add_account_data_for_user(
                &ctx.database,
                "@carol:example.org",
                shitpost_core::config::INVITE_PERMISSION_CONFIG_TYPE,
                &json!({(field): ["@alice:example.org"]}),
            )
            .await
            .unwrap();
            let evaluated = evaluate_for_event(&ctx, &invite, &context).await.unwrap();
            assert!(
                evaluated.user_actions.is_empty(),
                "{field} must suppress invite push: {:?}",
                evaluated.user_actions
            );
        }
    }
}
