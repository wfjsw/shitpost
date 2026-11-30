//! Pusher delivery loop — the port of Synapse `push/httppusher.py` (the
//! `HttpPusher` delivery half) driven the way RESOLVED.md's
//! `background-workers` prescribes.
//!
//! The Synapse shape is a process-local `PusherPool` dict of per-pusher
//! objects with in-memory wakeup timers and an in-memory `backoff_delay`;
//! that dict is exactly the stateless contract forbids. The replacement:
//!
//! * every cycle re-reads the enabled pushers from SQL (`get_enabled_pushers`)
//!   — no pusher object survives a cycle;
//! * the durable cursor is `pushers.last_stream_ordering` (advanced only after
//!   a notification is delivered or given up on);
//! * failure state is `pushers.failing_since` (SQL), and the backoff delay is
//!   derived deterministically from it — Synapse's in-memory doubling becomes
//!   `delay(elapsed) = min(2^k, MAX_BACKOFF_SEC)` seconds, `k` counted in
//!   `BACKOFF_STEP_SEC` slices of failure age;
//! * a `worker_locks` advisory lease per pushkey keeps two processes from
//!   delivering the same notification twice.
//!
//! Transport: the notification is `POST`ed as JSON to the push gateway
//! (`data.url`, `/_matrix/push/v1/notify`) over plain HTTP/1.1 — the same
//! stance `appservice::outbound` takes (`https://` push gateways need a TLS
//! client, which the workspace has no dependency for; an `https://` gateway is
//! treated as an unreachable endpoint: delivery fails, `failing_since` is
//! recorded, and the cursor does not move — no notification is lost).

use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use shitpost_core::types::StateFilter;
use shitpost_core::types::{HttpPushAction, PusherConfig};
use shitpost_data::repo;
use shitpost_data::sea_orm::{DbErr, TransactionTrait};

use crate::Ctx;
use crate::auth::login as credentials;
use crate::message::wire_json;

/// How often the loop wakes up and re-reads the pushers. The timer is a wake
/// hint only — the cursor and `failing_since` are the correctness-bearing
/// state (RESOLVED.md: "never a correctness-bearing timer").
pub const POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Synapse `HttpPusher.INITIAL_BACKOFF_SEC` / `MAX_BACKOFF_SEC`.
const INITIAL_BACKOFF_SEC: u64 = 1;
const MAX_BACKOFF_SEC: u64 = 3600;

/// Synapse `HttpPusher.GIVE_UP_AFTER_MS` (24h).
const GIVE_UP_AFTER_MS: i64 = 24 * 60 * 60 * 1000;

/// Backoff ages count in this many seconds (see [`backoff_elapsed`]).
const BACKOFF_STEP_SEC: i64 = 10;

/// Synapse's per-batch limit for
/// `get_unread_push_actions_for_user_in_range_for_http` (`limit: int = 20`).
const ACTION_BATCH: i64 = 20;

const LOCK_NAME: &str = "pusher_delivery";

/// The loop: sleep, sweep, repeat. Started from the push binary's `main()`.
pub async fn run(ctx: Ctx) {
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        if let Err(error) = run_once(&ctx).await {
            tracing::warn!("pusher delivery sweep failed: {error}");
        }
    }
}

/// One sweep: every enabled pusher, re-read from SQL, gets its pending
/// notifications delivered.
pub async fn run_once(ctx: &Ctx) -> Result<(), DbErr> {
    for pusher in repo::push::get_enabled_pushers(&ctx.database).await? {
        // `kind == "email"` pushers are the account group's mailer surface
        // (`RESOLVED.md`: "account_validity mailer"); there is no mail
        // transport in this tree, so their cursor is deliberately left where
        // it is rather than advanced past undelivered mail.
        if pusher.kind != "http" {
            continue;
        }
        let lock_key = format!("{}|{}|{}", pusher.app_id, pusher.pushkey, pusher.user_name);
        let instance = format!("pusher-delivery:{}", std::process::id());
        let token = credentials::random_token(&ctx.database, 16).await?;
        let acquired = {
            let txn = ctx.database.begin().await?;
            let acquired = repo::streams::worker_locks::try_acquire_lock(
                &txn,
                LOCK_NAME,
                &lock_key,
                &instance,
                &token,
                repo::auth::now_ms(),
            )
            .await?;
            txn.commit().await?;
            acquired
        };
        if !acquired {
            // Another process owns this pushkey's queue. Not an error.
            continue;
        }

        let result = deliver_pusher(ctx, &pusher).await;

        if let Ok(txn) = ctx.database.begin().await {
            let _ =
                repo::streams::worker_locks::release_lock(&txn, LOCK_NAME, &lock_key, &token).await;
            let _ = txn.commit().await;
        }
        result?;
    }
    Ok(())
}

/// Synapse `HttpPusher._unsafe_process`: walk the unprocessed push actions in
/// stream order until one fails to deliver (or the pusher disappears).
async fn deliver_pusher(ctx: &Ctx, pusher: &PusherConfig) -> Result<(), DbErr> {
    let now = repo::auth::now_ms();
    let failing_since = repo::push::get_pusher_failing_since(
        &ctx.database,
        &pusher.app_id,
        &pusher.pushkey,
        &pusher.user_name,
    )
    .await?;
    if let Some(failing_since) = failing_since {
        let elapsed = now - failing_since;
        // Synapse's in-memory `backoff_delay` doubles per failed send; the
        // stateless derivation doubles per `BACKOFF_STEP_SEC` of failure age.
        if elapsed < backoff_ms(failing_since, now) {
            return Ok(());
        }
    }

    let max_stream_ordering =
        repo::streams::stream_positions::get_current_token(&ctx.database, "events").await?;
    let last_stream_ordering = pusher.last_stream_ordering.unwrap_or(0);
    let actions = repo::push::get_unread_push_actions_for_user_in_range_for_http(
        &ctx.database,
        &pusher.user_name,
        last_stream_ordering,
        max_stream_ordering,
        ACTION_BATCH,
    )
    .await?;

    for action in &actions {
        if process_one(ctx, pusher, action, now).await? {
            // Delivered (or given up on): the cursor moves.
            let pusher_still_exists = repo::push::update_pusher_last_stream_ordering_and_success(
                &ctx.database,
                &pusher.app_id,
                &pusher.pushkey,
                &pusher.user_name,
                action.stream_ordering,
                repo::auth::now_ms(),
            )
            .await?;
            if !pusher_still_exists {
                // Deleted mid-flight; stop (Synapse `on_stop`).
                return Ok(());
            }
            if failing_since.is_some() {
                repo::push::update_pusher_failing_since(
                    &ctx.database,
                    &pusher.app_id,
                    &pusher.pushkey,
                    &pusher.user_name,
                    None,
                )
                .await?;
            }
        } else {
            // Delivery failed: record/keep `failing_since` and stop the walk.
            if failing_since.is_none() {
                repo::push::update_pusher_failing_since(
                    &ctx.database,
                    &pusher.app_id,
                    &pusher.pushkey,
                    &pusher.user_name,
                    Some(now),
                )
                .await?;
            }
            return Ok(());
        }
    }
    Ok(())
}

/// Synapse's `backoff_delay` doubling, as a function of failure age: the
/// `k`-th `BACKOFF_STEP_SEC` slice of a failure waits `2^k` seconds (capped
/// at [`MAX_BACKOFF_SEC`]). A process restart re-derives the same delay from
/// `failing_since` — nothing is remembered in memory.
fn backoff_ms(failing_since: i64, now: i64) -> i64 {
    let elapsed_sec = ((now - failing_since) / 1000).max(0);
    let steps = (elapsed_sec / BACKOFF_STEP_SEC).min(12);
    let delay_sec = INITIAL_BACKOFF_SEC
        .saturating_mul(1u64 << steps)
        .min(MAX_BACKOFF_SEC);
    delay_sec as i64 * 1000
}

/// Synapse `HttpPusher._process_one`: `true` when the notification is done
/// with (delivered, redacted away, or given up on) and the cursor may move;
/// `false` when delivery failed and the batch must stop.
async fn process_one(
    ctx: &Ctx,
    pusher: &PusherConfig,
    action: &HttpPushAction,
    now: i64,
) -> Result<bool, DbErr> {
    // Only `notify` actions produce a push (Synapse's first check).
    if !action
        .actions
        .iter()
        .any(|value| value == &Value::String("notify".to_owned()))
    {
        return Ok(true);
    }
    let tweaks = tweaks_for_actions(&action.actions);
    let badge = get_badge_count(ctx, &pusher.user_name).await?;

    let Some(event) = repo::events::get_event(&ctx.database, &action.event_id).await? else {
        // Redacted away since the action was staged (Synapse: "It's been
        // redacted") — done with it.
        return Ok(true);
    };

    match dispatch_push_event(ctx, pusher, &event, &tweaks, badge).await {
        Ok(rejected) => {
            for pushkey in rejected {
                if pushkey != pusher.pushkey {
                    // Synapse: only remove the pushkey we actually sent to.
                    tracing::warn!(
                        "ignoring rejected pushkey {pushkey} (sent {})",
                        pusher.pushkey
                    );
                    continue;
                }
                tracing::info!("pushkey {pushkey} was rejected: removing");
                repo::push::delete_pusher_by_app_id_pushkey_user_id(
                    &ctx.database,
                    &pusher.app_id,
                    &pushkey,
                    &pusher.user_name,
                    repo::push::allocate_pushers_stream_ids(&ctx.database, 1)
                        .await?
                        .first()
                        .copied()
                        .unwrap_or_default(),
                )
                .await?;
            }
            Ok(true)
        }
        Err(error) => {
            tracing::warn!(
                "push to {} for {} failed: {error}",
                pusher.pushkey,
                pusher.user_name
            );
            let failing_since = repo::push::get_pusher_failing_since(
                &ctx.database,
                &pusher.app_id,
                &pusher.pushkey,
                &pusher.user_name,
            )
            .await?;
            let failing_since = match failing_since {
                Some(existing) => existing,
                None => {
                    repo::push::update_pusher_failing_since(
                        &ctx.database,
                        &pusher.app_id,
                        &pusher.pushkey,
                        &pusher.user_name,
                        Some(now),
                    )
                    .await?;
                    now
                }
            };
            if now - failing_since > GIVE_UP_AFTER_MS {
                // Synapse: "we really only give up so that if the URL gets
                // fixed, we don't suddenly deliver a load of old
                // notifications."
                tracing::warn!(
                    "giving up on a notification to user {}, pushkey {}",
                    pusher.user_name,
                    pusher.pushkey
                );
                repo::push::update_pusher_failing_since(
                    &ctx.database,
                    &pusher.app_id,
                    &pusher.pushkey,
                    &pusher.user_name,
                    None,
                )
                .await?;
                Ok(true)
            } else {
                Ok(false)
            }
        }
    }
}

/// Synapse `httppusher.tweaks_for_actions`: the `set_tweak` actions as a
/// `tweaks` map, absent `value`s meaning `true`.
pub fn tweaks_for_actions(actions: &[Value]) -> Value {
    let mut tweaks = serde_json::Map::new();
    for action in actions {
        let Some(object) = action.as_object() else {
            continue;
        };
        if let Some(set_tweak) = object.get("set_tweak").and_then(Value::as_str) {
            tweaks.insert(
                set_tweak.to_owned(),
                object.get("value").cloned().unwrap_or(Value::Bool(true)),
            );
        }
    }
    Value::Object(tweaks)
}

/// Synapse `push_tools.get_badge_count` with `group_by_room = false`
/// (Synapse's default `push.push_group_unread_count_by_room`): invites plus
/// the per-room notification counts of rooms the user is still in.
pub async fn get_badge_count(ctx: &Ctx, user_id: &str) -> Result<i64, DbErr> {
    let invites = repo::rooms::get_invited_rooms_for_local_user(&ctx.database, user_id).await?;
    let joins = repo::rooms::get_rooms_for_user(&ctx.database, user_id).await?;
    let counts = repo::push::get_unread_counts_by_room_for_user(&ctx.database, user_id).await?;
    let mut badge = invites.len() as i64;
    for (room_id, notify_count) in counts {
        if notify_count > 0 && joins.iter().any(|room| room == &room_id) {
            badge += notify_count;
        }
    }
    Ok(badge)
}

/// Synapse `HttpPusher.dispatch_push_event`: the `notification` content.
/// `format: "event_id_only"` (Synapse's default) sends just ids and counts.
pub async fn dispatch_push_event(
    ctx: &Ctx,
    pusher: &PusherConfig,
    event: &shitpost_core::types::StoredEvent,
    tweaks: &Value,
    badge: i64,
) -> Result<Vec<String>, String> {
    let wire = wire_json(&event.event, &Default::default())
        .map_err(|error| format!("event does not serialise: {error}"))?;
    let event_id = wire["event_id"].as_str().unwrap_or_default().to_owned();
    let room_id = wire["room_id"].as_str().unwrap_or_default().to_owned();
    let event_type = wire["type"].as_str().unwrap_or_default().to_owned();
    let sender = wire["sender"].as_str().unwrap_or_default().to_owned();

    // Synapse: high priority only for encrypted events and sound/highlight
    // tweaks.
    let priority = if event_type == "m.room.encrypted"
        || tweaks.get("highlight").and_then(Value::as_bool) == Some(true)
        || tweaks.get("sound").is_some()
    {
        "high"
    } else {
        "low"
    };

    let data = pusher.data.clone().unwrap_or_else(|| json!({}));
    let mut content = if data.get("format").and_then(Value::as_str) == Some("event_id_only") {
        json!({
            "event_id": event_id,
            "room_id": room_id,
            "prio": priority,
            "counts": { "unread": badge },
        })
    } else {
        let mut content = json!({
            "id": event_id,  // deprecated: remove soon
            "event_id": event_id,
            "room_id": room_id,
            "type": event_type,
            "sender": sender,
            "prio": priority,
            "counts": { "unread": badge },
        });
        if event_type == "m.room.member"
            && let Some(state_key) = wire.get("state_key").and_then(Value::as_str)
        {
            content["membership"] = wire["content"]["membership"].clone();
            content["user_is_target"] = json!(state_key == pusher.user_name);
        }
        // Synapse `push.push_include_content` defaults to false.
        let context = event_context(ctx, &wire).await;
        if let Some(name) = context.get("name") {
            content["room_name"] = name.clone();
        }
        if let Some(display_name) = context.get("sender_display_name") {
            content["sender_display_name"] = display_name.clone();
        }
        content
    };
    content["counts"]["unread"] = json!(badge);

    dispatch_push(pusher, &content, tweaks).await
}

/// Synapse `push_tools.get_context_for_event` (the non-outlier arm): the
/// sender's display name and the room's human-readable name.
async fn event_context(ctx: &Ctx, wire: &Value) -> Value {
    let mut context = serde_json::Map::new();
    let (Some(room_id), Some(sender)) = (wire["room_id"].as_str(), wire["sender"].as_str()) else {
        return Value::Object(context);
    };
    if let Ok(Some(profile)) =
        repo::rooms::get_user_in_room_with_profile(&ctx.database, room_id, sender).await
        && let Some(display_name) = profile.display_name.filter(|name| !name.is_empty())
    {
        context.insert("sender_display_name".to_owned(), json!(display_name));
    }
    // `m.room.name`, else `m.room.canonical_alias` (Synapse's
    // `calculate_room_name` then falls back to a member list; the name and
    // alias cover the named-room case).
    let mut name = state_event_content(ctx, room_id, "m.room.name")
        .await
        .and_then(|content| {
            content
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    if name.is_none() {
        name = state_event_content(ctx, room_id, "m.room.canonical_alias")
            .await
            .and_then(|content| {
                content
                    .get("alias")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
    }
    if let Some(name) = name.filter(|name| !name.is_empty()) {
        context.insert("name".to_owned(), json!(name));
    }
    Value::Object(context)
}

/// The `content` of a current state event of `event_type`, if any.
async fn state_event_content(ctx: &Ctx, room_id: &str, event_type: &str) -> Option<Value> {
    let filter = StateFilter {
        types: vec![(Some(event_type.to_owned()), Some(String::new()))],
    };
    let state = repo::state::get_current_state_ids(&ctx.database, room_id, filter)
        .await
        .ok()?;
    let event_id = state.get(&(event_type.to_owned(), String::new()))?;
    let event = repo::events::get_event(&ctx.database, event_id.as_str())
        .await
        .ok()??;
    let wire = wire_json(&event.event, &Default::default()).ok()?;
    Some(wire.get("content")?.clone())
}

/// Synapse `HttpPusher.dispatch_push`: `{"notification": content}` with the
/// `devices[0]` block, `POST`ed to the gateway. Returns the `rejected`
/// pushkeys the gateway reported (empty on success).
async fn dispatch_push(
    pusher: &PusherConfig,
    content: &Value,
    tweaks: &Value,
) -> Result<Vec<String>, String> {
    let mut device = json!({
        "app_id": pusher.app_id,
        "pushkey": pusher.pushkey,
        "pushkey_ts": pusher.ts / 1000,
        "data": data_minus_url(pusher),
    });
    if tweaks.as_object().is_some_and(|map| !map.is_empty()) {
        device["tweaks"] = tweaks.clone();
    }
    let mut content = content.clone();
    content["devices"] = json!([device]);
    let body = json!({ "notification": content });

    let url = pusher
        .data
        .as_ref()
        .and_then(|data| data.get("url"))
        .and_then(Value::as_str)
        .ok_or("pusher has no url")?;
    let response = post_json(url, &body).await?;
    let rejected = response
        .get("rejected")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|value| value.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    Ok(rejected)
}

/// The device `data` block: the pusher's `data` minus the `url` key (Synapse's
/// `data_minus_url`).
fn data_minus_url(pusher: &PusherConfig) -> Value {
    let mut data = pusher
        .data
        .clone()
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default();
    data.remove("url");
    Value::Object(data)
}

/// `POST {url}` with a JSON body over plain HTTP/1.1.
///
/// `https://` is treated as unreachable (the workspace has no TLS client —
/// the same documented stance as `appservice::outbound`): the call fails and
/// the caller records `failing_since`, so nothing is silently dropped.
pub async fn post_json(url: &str, body: &Value) -> Result<Value, String> {
    let (host, port, path) = split_url(url)?;
    let payload = serde_json::to_string(body).map_err(|error| error.to_string())?;
    let mut stream = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|error| format!("cannot connect to {host}:{port}: {error}"))?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .map_err(|error| error.to_string())?;
    let response = String::from_utf8_lossy(&response);
    let (head, body) = response
        .split_once("\r\n\r\n")
        .ok_or("gateway response has no header/body split")?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(format!("gateway returned HTTP {status}"));
    }
    if body.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(body).map_err(|error| format!("gateway body is not JSON: {error}"))
}

/// `(host, port, path)` of a push-gateway URL. `https://` is rejected here —
/// no TLS transport exists in this build (see the module docs).
fn split_url(url: &str) -> Result<(String, u16, String), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("pusher url has no scheme: {url}"))?;
    if scheme != "http" {
        return Err(format!(
            "unsupported pusher url scheme {scheme} (https push gateways need a TLS client)"
        ));
    }
    let (authority, path) = match rest.find('/') {
        Some(slash) => (&rest[..slash], rest[slash..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host.to_owned(),
            port.parse::<u16>()
                .map_err(|error| format!("bad port in {url}: {error}"))?,
        ),
        None => (authority.to_owned(), 80),
    };
    Ok((host, port, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tweaks_for_actions_matches_synapse() {
        assert_eq!(
            tweaks_for_actions(&[
                json!("notify"),
                json!({"set_tweak": "a", "value": "AAA"}),
                json!({"set_tweak": "b", "value": "BBB"}),
                json!({"set_tweak": "highlight"}),
            ]),
            json!({"a": "AAA", "b": "BBB", "highlight": true})
        );
        assert_eq!(tweaks_for_actions(&[json!("notify")]), json!({}));
    }

    #[test]
    fn split_url_parses_like_urlparse() {
        assert_eq!(
            split_url("http://push.example.org/_matrix/push/v1/notify").unwrap(),
            (
                "push.example.org".to_owned(),
                80,
                "/_matrix/push/v1/notify".to_owned()
            )
        );
        assert_eq!(
            split_url("http://127.0.0.1:8080/_matrix/push/v1/notify").unwrap(),
            (
                "127.0.0.1".to_owned(),
                8080,
                "/_matrix/push/v1/notify".to_owned()
            )
        );
        assert!(split_url("https://push.example.org/_matrix/push/v1/notify").is_err());
        assert!(split_url("push.example.org/x").is_err());
    }

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(backoff_ms(0, 0), 1000);
        assert_eq!(backoff_ms(0, 10_000), 2000);
        assert_eq!(backoff_ms(0, 20_000), 4000);
        assert_eq!(backoff_ms(0, 3_600_000), 3_600_000);
    }

    fn pusher_with(url: &str) -> PusherConfig {
        PusherConfig {
            user_name: "@alice:example.org".to_owned(),
            profile_tag: "".to_owned(),
            kind: "http".to_owned(),
            app_id: "com.example.app".to_owned(),
            app_display_name: "App".to_owned(),
            device_display_name: "Phone".to_owned(),
            pushkey: "a-pushkey".to_owned(),
            ts: 1_700_000_000_000,
            lang: Some("en".to_owned()),
            data: Some(json!({"url": url, "format": "event_id_only"})),
            enabled: true,
            device_id: None,
            last_stream_ordering: Some(0),
        }
    }

    #[tokio::test]
    async fn dispatch_push_sends_the_gateway_notification_shape() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                let n = stream.read(&mut chunk).unwrap();
                buf.extend_from_slice(&chunk[..n]);
                if n == 0 {
                    break;
                }
                if let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..head_end]);
                    let content_length: usize = head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|value| value.trim().parse().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if buf.len() >= head_end + 4 + content_length {
                        break;
                    }
                }
            }
            let request = String::from_utf8_lossy(&buf).into_owned();
            tx.send(request).unwrap();
            let response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}";
            stream.write_all(response).unwrap();
        });

        let pusher = pusher_with(&format!("http://{addr}/_matrix/push/v1/notify"));
        let content = json!({
            "event_id": "$e",
            "room_id": "!r:example.org",
            "prio": "low",
            "counts": { "unread": 3 },
        });
        let rejected = dispatch_push(&pusher, &content, &json!({"highlight": true}))
            .await
            .unwrap();
        assert!(rejected.is_empty());

        let request = rx.recv().unwrap();
        // The request is a POST to the notify path with a `notification`
        // envelope carrying the device block (Synapse `dispatch_push`).
        assert!(request.starts_with("POST /_matrix/push/v1/notify HTTP/1.1"));
        let body = request.split_once("\r\n\r\n").unwrap().1;
        let body: Value = serde_json::from_str(body).unwrap();
        assert_eq!(body["notification"]["event_id"], json!("$e"));
        assert_eq!(body["notification"]["counts"]["unread"], json!(3));
        let device = &body["notification"]["devices"][0];
        assert_eq!(device["app_id"], json!("com.example.app"));
        assert_eq!(device["pushkey"], json!("a-pushkey"));
        // `data` is the pusher's data minus the gateway `url`.
        assert!(device["data"].get("url").is_none());
        assert_eq!(device["data"]["format"], json!("event_id_only"));
        assert_eq!(device["tweaks"], json!({"highlight": true}));
    }

    #[tokio::test]
    async fn post_json_delivers_and_reads_rejected() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            // Read the request until the body is complete.
            loop {
                let n = stream.read(&mut chunk).unwrap();
                buf.extend_from_slice(&chunk[..n]);
                if n == 0 {
                    break;
                }
                if let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..head_end]);
                    let content_length: usize = head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|value| value.trim().parse().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if buf.len() >= head_end + 4 + content_length {
                        break;
                    }
                }
            }
            let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"rejected\": [\"rejected-key\"]}";
            stream.write_all(response).unwrap();
        });

        let response = post_json(
            &format!("http://{addr}/_matrix/push/v1/notify"),
            &json!({"notification": {}}),
        )
        .await
        .unwrap();
        assert_eq!(response["rejected"], json!(["rejected-key"]));
    }
}
