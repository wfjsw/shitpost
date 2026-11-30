//! Rate-limit buckets.
//!
//! Synapse keeps these in a process-local dict (`api/ratelimiting.py`) and so
//! rate-limits per worker. Ours are in Redis and rate-limit across the whole
//! deployment, which is what a client actually experiences.
//!
//! The algorithm is Synapse's, unchanged: a leaky bucket used as a meter. A key
//! holds `(action_count, time_start, rate_hz)`; the performed count decays at
//! `rate_hz` per second from `time_start`. Compare with `burst_count`, and only
//! record the action when it is allowed.

use std::sync::LazyLock;
use std::time::Duration;

use redis::Script;

use crate::clock::now_ms;
use crate::temp::{Result, Temp};

/// One key's bucket. `rate_hz` is the long-term rate and `burst_count` the
/// depth of the bucket, as in Synapse's `RatelimitSettings`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RateLimit {
    /// How many actions may be performed before the bucket is full.
    pub burst_count: u32,
    /// The long-term number of actions allowed per second.
    pub rate_hz: f64,
}

/// The verdict for one attempt to consume the bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimitOutcome {
    /// Whether the action fits in the bucket.
    pub allowed: bool,
    /// Seconds until the action would be allowed.
    ///
    /// `None` when `rate_hz <= 0`, which in Synapse's code is a `time_allowed`
    /// of `-1` — a rate of zero means "never, and the clock is not the reason".
    pub retry_after: Option<Duration>,
}

/// Leak the bucket, decide, and optionally record, all atomically.
///
/// Two concurrent requests must not both fit into the last slot of a burst,
/// so this cannot be a read followed by a write.
///
/// `KEYS[1]` bucket hash
/// `ARGV[1]` n_actions · `ARGV[2]` burst_count · `ARGV[3]` rate_hz
/// `ARGV[4]` now_s · `ARGV[5]` update · `ARGV[6]` default rate_hz
static CONSUME: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
local n = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local rate = tonumber(ARGV[3])
local now = tonumber(ARGV[4])
local update = ARGV[5] == '1'
local default_rate = tonumber(ARGV[6])
local data = redis.call('HMGET', KEYS[1], 'action_count', 'time_start', 'rate_hz')
local action_count = tonumber(data[1]) or 0
local time_start = tonumber(data[2]) or now
local rate_hz = tonumber(data[3]) or default_rate
local performed = action_count - (now - time_start) * rate
if performed < 0 then
  performed = 0
  action_count = 0
  time_start = now
end
local allowed = 0
if performed <= burst - n then
  allowed = 1
  action_count = action_count + n
end
if allowed == 1 and update then
  redis.call('HSET', KEYS[1], 'action_count', action_count, 'time_start', time_start, 'rate_hz', rate)
  local ttl_ms = 3600000
  if rate > 0 then
    ttl_ms = math.ceil(action_count / rate * 1000)
    if ttl_ms < 1000 then ttl_ms = 1000 end
  end
  redis.call('PEXPIRE', KEYS[1], ttl_ms)
end
local time_allowed = -1
if rate > 0 then
  time_allowed = time_start + (action_count - burst + 1) / rate
  if time_allowed < now then time_allowed = now end
end
return {allowed, time_allowed}
",
    )
});

/// Adjust a bucket by `n_actions`, which may be negative to refund a burst.
///
/// Used by `record_action` in Synapse's limiter, where the caller has already
/// decided the action is happening and only wants the books kept.
static RECORD: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
local n = tonumber(ARGV[1])
local default_rate = tonumber(ARGV[2])
local data = redis.call('HMGET', KEYS[1], 'action_count', 'time_start', 'rate_hz')
local action_count = (tonumber(data[1]) or 0) + n
local time_start = tonumber(data[2]) or 0
local rate = tonumber(data[3]) or default_rate
if action_count < 0 then action_count = 0 end
redis.call('HSET', KEYS[1], 'action_count', action_count, 'time_start', time_start, 'rate_hz', rate)
return 1
",
    )
});

fn bucket_key(key: &str) -> String {
    format!("rl:{key}")
}

impl Temp {
    /// Check, and optionally consume, `n_actions` from `key`'s bucket.
    ///
    /// `n_actions = 0` peeks without consuming, matching Synapse's `update =
    /// False` path. `rate_hz` and `burst_count` here are what the caller wants
    /// applied; a key's stored `rate_hz` is only a default for the first call.
    pub async fn rate_limit(
        &self,
        key: &str,
        limit: RateLimit,
        n_actions: u32,
        update: bool,
    ) -> Result<RateLimitOutcome> {
        let mut redis = self.redis("rate limiting")?.clone();
        let now_s = now_ms() as f64 / 1000.0;
        let (allowed, time_allowed): (i32, f64) = CONSUME
            .key(bucket_key(key))
            .arg(n_actions)
            .arg(limit.burst_count)
            .arg(limit.rate_hz)
            .arg(now_s)
            .arg(if update { "1" } else { "0" })
            .arg(limit.rate_hz)
            .invoke_async(&mut redis)
            .await?;
        Ok(RateLimitOutcome {
            allowed: allowed != 0,
            retry_after: retry_after(time_allowed),
        })
    }

    /// Add `n_actions` to `key`'s bucket without checking whether it fits.
    ///
    /// `n_actions` may be negative, which refunds a previously consumed
    /// action. Synapse uses this when an action was allowed and then rolled
    /// back, so the client is not charged for something that did not happen.
    pub async fn record_action(&self, key: &str, limit: RateLimit, n_actions: i32) -> Result<()> {
        let mut redis = self.redis("rate limiting")?.clone();
        let _: i64 = RECORD
            .key(bucket_key(key))
            .arg(n_actions)
            .arg(limit.rate_hz)
            .invoke_async(&mut redis)
            .await?;
        Ok(())
    }
}

fn retry_after(time_allowed: f64) -> Option<Duration> {
    if time_allowed < 0.0 {
        return None;
    }
    // `time_allowed` is already clamped to at least "now" by the script.
    let seconds = (time_allowed - (now_ms() as f64 / 1000.0)).max(0.0);
    Some(Duration::from_secs_f64(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_is_none_for_a_non_positive_rate() {
        assert_eq!(retry_after(-1.0), None);
    }

    #[test]
    fn retry_after_clamps_a_time_allowed_in_the_past() {
        assert_eq!(retry_after(0.0), Some(Duration::ZERO));
    }
}
