//! Typing notifications.
//!
//! Synapse keeps the typing map in process memory and replicates it over Redis
//! (`handlers/typing.py`). We cannot do the first half: every process serves
//! `/typing` and `/sync`, so a process-local map would be wrong half the time.
//! The whole map lives in Redis instead, with a TTL on every entry so a client
//! that vanishes stops appearing as "typing" without anybody saying so.
//!
//! Redis layout, per room:
//!
//! ```text
//! typing:serial                  STRING int   monotonically increasing stream id
//! typing:room:{room_id}          ZSET         user_id -> expires_at_ms
//! typing:room:{room_id}:serial   STRING int   serial of the last change to the room
//! ```
//!
//! The serials come from `INCR`, not from a process-local counter. They are
//! positions in a temporary stream and only need to be monotonic — a reader
//! that sees a serial move forwards re-reads the room.

use std::sync::LazyLock;
use std::time::Duration;

use redis::Script;

use crate::clock::now_ms;
use crate::temp::{Result, Temp};

/// Floor on how long a room's typing keys survive.
///
/// Synapse's `FORGET_TIMEOUT` in `handlers/typing.py`: a room can only be
/// considered typing-free once nobody has poked it for this long, and a reader
/// must be able to distinguish "nobody typing" from "the key is gone".
const FORGET_TIMEOUT_MS: u64 = 10 * 60 * 1000;

/// Synapse `DEFAULT_TYPING_TIMEOUT_MS` (handlers/typing.py): the timeout a
/// typing notification lives for when the client omits one.
pub const DEFAULT_TYPING_TIMEOUT_MS: u64 = 30_000;

/// Synapse `MAX_TYPING_TIMEOUT_MS` (handlers/typing.py): a client-supplied
/// timeout is clamped here.
pub const MAX_TYPING_TIMEOUT_MS: u64 = 120_000;

/// The timeout a `m.typing` notification is written with: the request's
/// (optional) value, defaulted and capped exactly as Synapse does.
pub fn normalize_typing_timeout(timeout_ms: Option<u64>) -> Duration {
    Duration::from_millis(
        timeout_ms
            .unwrap_or(DEFAULT_TYPING_TIMEOUT_MS)
            .min(MAX_TYPING_TIMEOUT_MS),
    )
}

/// The set of users currently typing in one room, at one point in the stream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypingUpdate {
    /// The room's last-change serial. A room with no change has serial 0.
    pub serial: i64,
    /// Users currently typing, sorted by user id.
    pub user_ids: Vec<String>,
}

/// One `ZADD`/`ZREM` plus a serial bump, applied atomically.
///
/// `KEYS[1]` room zset · `KEYS[2]` room serial · `KEYS[3]` global serial
/// `ARGV[1]` user id · `ARGV[2]` expires at ms (`0` to clear) · `ARGV[3]` key ttl ms
static SET_TYPING: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
local serial = redis.call('INCR', KEYS[3])
if tonumber(ARGV[2]) <= 0 then
  redis.call('ZREM', KEYS[1], ARGV[1])
else
  redis.call('ZADD', KEYS[1], tonumber(ARGV[2]), ARGV[1])
end
redis.call('SET', KEYS[2], serial)
redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[3]))
redis.call('PEXPIRE', KEYS[2], tonumber(ARGV[3]))
return serial
",
    )
});

/// Read the room's serial and its currently-typing users in one step, so a
/// concurrent update cannot leave the serial ahead of the set it describes.
///
/// `KEYS[1]` room zset · `KEYS[2]` room serial · `ARGV[1]` now ms
static GET_TYPING: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
local serial = tonumber(redis.call('GET', KEYS[2]) or '0')
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
local live = redis.call('ZRANGE', KEYS[1], 0, -1)
return {serial, live}
",
    )
});

fn room_key(room_id: &str) -> String {
    format!("typing:room:{room_id}")
}

fn room_serial_key(room_id: &str) -> String {
    format!("typing:room:{room_id}:serial")
}

/// The global typing counter key (the stream id every room serial is drawn
/// from).
fn global_serial_key() -> &'static str {
    "typing:serial"
}

/// Bump the global counter past `floor` when it is not already there
/// (`SET`-style `INCRBY`), so a counter that lost its value (Redis flush) can
/// never leave `StreamToken.typing_key` pointing backwards.
///
/// `KEYS[1]` global serial · `ARGV[1]` floor
static ADVANCE_PAST: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
local current = tonumber(redis.call('GET', KEYS[1]) or '0')
if current <= tonumber(ARGV[1]) then
  redis.call('INCRBY', KEYS[1], tonumber(ARGV[1]) - current + 1)
end
return tonumber(redis.call('GET', KEYS[1]) or '0')
",
    )
});

/// The clamped typing slot (RESOLVED.md `typing-presence-reset`):
/// `current = max(redis_counter, token.typing_key)`. The slot therefore never
/// moves backwards, even when Redis loses its counter.
pub fn clamp_typing_key(redis_counter: i64, token_typing_key: i64) -> i64 {
    redis_counter.max(token_typing_key)
}

/// Has the temporary stream been reset under a live token? A Redis flush makes
/// the counter restart from 0, which is only observable as the counter reading
/// strictly *behind* the token the client already holds (a counter equal to the
/// token is the ordinary "nothing new" case, not a reset).
pub fn typing_stream_reset(redis_counter: i64, token_typing_key: i64) -> bool {
    redis_counter < token_typing_key
}

/// Should one room's `m.typing` EDU be emitted for a reader at
/// `token_typing_key`?
///
/// Mirrors Synapse `TypingNotificationEventSource.get_new_events`
/// (`handlers/typing.py:578+`): a room whose serial has not moved past the
/// reader's key is unchanged and is skipped. A stream reset forces a full
/// refresh of every room (CS-visible as "typing cleared").
pub fn should_emit_typing(room_serial: i64, token_typing_key: i64, stream_reset: bool) -> bool {
    stream_reset || room_serial > token_typing_key
}

/// The same decisions, reachable through [`Temp`] (the typing module is
/// crate-private; `Ctx` hands handlers a `Temp`, not the module).
impl Temp {
    /// [`clamp_typing_key`].
    pub fn clamp_typing_key(redis_counter: i64, token_typing_key: i64) -> i64 {
        clamp_typing_key(redis_counter, token_typing_key)
    }

    /// [`typing_stream_reset`].
    pub fn typing_stream_reset(redis_counter: i64, token_typing_key: i64) -> bool {
        typing_stream_reset(redis_counter, token_typing_key)
    }

    /// [`should_emit_typing`].
    pub fn should_emit_typing(room_serial: i64, token_typing_key: i64, stream_reset: bool) -> bool {
        should_emit_typing(room_serial, token_typing_key, stream_reset)
    }
}

impl Temp {
    /// Record that `user_id` is typing in `room_id` until `timeout` elapses.
    ///
    /// Returns the room's new serial, which is what `/sync` must not have seen
    /// yet for this update to reach the client.
    pub async fn set_typing(&self, room_id: &str, user_id: &str, timeout: Duration) -> Result<i64> {
        let now_ms = now_ms();
        let expires_at_ms = now_ms.saturating_add(timeout.as_millis() as u64);
        let ttl_ms = (timeout.as_millis() as u64).max(FORGET_TIMEOUT_MS);
        self.write_typing(room_id, user_id, expires_at_ms, ttl_ms)
            .await
    }

    /// Record that `user_id` has stopped typing in `room_id`.
    pub async fn clear_typing(&self, room_id: &str, user_id: &str) -> Result<i64> {
        self.write_typing(room_id, user_id, 0, FORGET_TIMEOUT_MS)
            .await
    }

    /// Drop every typing user in `room_id`. Called when the room is forgotten
    /// and the room's typing must not outlive membership.
    pub async fn clear_typing_in_room(&self, room_id: &str) -> Result<()> {
        let mut redis = self.redis("typing")?.clone();
        let _: () = redis::cmd("DEL")
            .arg(room_key(room_id))
            .arg(room_serial_key(room_id))
            .query_async(&mut redis)
            .await?;
        Ok(())
    }

    /// The users currently typing in `room_id`, with the room's serial.
    ///
    /// Expired entries are dropped as part of the read, so a room whose typers
    /// have all gone quiet reads back as empty rather than as a stale set.
    pub async fn typing_in_room(&self, room_id: &str) -> Result<TypingUpdate> {
        let mut redis = self.redis("typing")?.clone();
        let now_ms = now_ms();
        let (serial, mut user_ids): (i64, Vec<String>) = GET_TYPING
            .key(room_key(room_id))
            .key(room_serial_key(room_id))
            .arg(now_ms)
            .invoke_async(&mut redis)
            .await?;
        user_ids.sort_unstable();
        Ok(TypingUpdate { serial, user_ids })
    }

    /// The current value of the global typing counter — the
    /// `StreamToken.typing_key` slot's source of truth. A missing key reads as
    /// `0` (fresh store), which is what makes a flush observable as a reset.
    pub async fn typing_stream_id(&self) -> Result<i64> {
        let mut redis = self.redis("typing")?.clone();
        let value: Option<String> = redis::cmd("GET")
            .arg(global_serial_key())
            .query_async(&mut redis)
            .await?;
        Ok(value
            .and_then(|raw| raw.parse::<i64>().ok())
            .unwrap_or_default())
    }

    /// Move the global counter to `floor + 1` when it is at or below `floor`.
    ///
    /// Called once per sync when a reset is observed, so the next `next_batch`
    /// token carries a typing key strictly greater than the token the client
    /// already holds (RESOLVED.md `typing-presence-reset`: the slot never moves
    /// backwards). Returns the counter's value after the bump.
    pub async fn advance_typing_stream_id_past(&self, floor: i64) -> Result<i64> {
        let mut redis = self.redis("typing")?.clone();
        let serial = ADVANCE_PAST
            .key(global_serial_key())
            .arg(floor)
            .invoke_async(&mut redis)
            .await?;
        Ok(serial)
    }

    async fn write_typing(
        &self,
        room_id: &str,
        user_id: &str,
        expires_at_ms: u64,
        ttl_ms: u64,
    ) -> Result<i64> {
        let mut redis = self.redis("typing")?.clone();
        let serial = SET_TYPING
            .key(room_key(room_id))
            .key(room_serial_key(room_id))
            .key("typing:serial")
            .arg(user_id)
            .arg(expires_at_ms)
            .arg(ttl_ms)
            .invoke_async(&mut redis)
            .await?;
        Ok(serial)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typing_key_is_clamped_to_never_move_backwards() {
        // A fresh counter behind a live token must not rewind the token.
        assert_eq!(clamp_typing_key(0, 12), 12);
        // An ordinary advance reads the new counter.
        assert_eq!(clamp_typing_key(13, 12), 13);
        // Equality is "nothing new", not a reset.
        assert_eq!(clamp_typing_key(12, 12), 12);
    }

    #[test]
    fn a_reset_is_the_counter_reading_strictly_behind_the_token() {
        // The ordinary "nothing new" case must NOT read as a reset — otherwise
        // every idle /sync would force a full typing refresh and INCR the
        // counter, breaking long-poll.
        assert!(!typing_stream_reset(12, 12));
        assert!(!typing_stream_reset(13, 12));
        // A Redis flush restarts the counter at 0 under a live token.
        assert!(typing_stream_reset(0, 12));
        assert!(typing_stream_reset(4, 12));
    }

    #[test]
    fn rooms_emit_only_when_their_serial_moves_past_the_reader() {
        // Synapse TypingNotificationEventSource.get_new_events: a room whose
        // serial is still <= the reader's key is unchanged.
        assert!(!should_emit_typing(5, 5, false));
        assert!(!should_emit_typing(4, 5, false));
        assert!(should_emit_typing(6, 5, false));
        // A stream reset forces a full refresh of every room, including one
        // whose serial never moved (CS-visible as "typing cleared").
        assert!(should_emit_typing(0, 5, true));
        assert!(should_emit_typing(3, 5, true));
    }

    #[test]
    fn typing_timeout_defaults_and_caps() {
        // Absent -> Synapse's 30 s default.
        assert_eq!(normalize_typing_timeout(None), Duration::from_secs(30));
        // A supplied timeout is honoured up to the 120 s ceiling.
        assert_eq!(
            normalize_typing_timeout(Some(5_000)),
            Duration::from_secs(5)
        );
        assert_eq!(
            normalize_typing_timeout(Some(120_000)),
            Duration::from_secs(120)
        );
        assert_eq!(
            normalize_typing_timeout(Some(999_000)),
            Duration::from_secs(120)
        );
    }
}
