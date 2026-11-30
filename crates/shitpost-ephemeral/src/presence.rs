//! Presence liveness.
//!
//! Synapse splits presence across two places: the `presence` table is the
//! durable presence *event*, and process-local timers decide when a quiet user
//! flips to unavailable. We take the same split with the timer half moved to
//! Redis — see `docs/ARCHITECTURE.md`, "Storage tiers".
//!
//! This module holds only the liveness half (`last_active_ago` bookkeeping,
//! and the `currently_active` bit). The presence event itself is durable and
//! lives in SQL, because `/sync` has to show it after a restart.

use std::sync::LazyLock;
use std::time::Duration;

use redis::Script;

use crate::temp::{Result, Temp};

/// One user's live presence, as opposed to their persisted presence event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PresenceLive {
    /// Milliseconds since the Unix epoch of the user's last activity.
    pub last_active_ts: u64,
    /// Whether the user is actively syncing right now.
    pub currently_active: bool,
}

/// Set liveness and its TTL in one round trip.
///
/// `KEYS[1]` presence hash · `ARGV[1]` last_active_ts · `ARGV[2]` currently_active
/// `ARGV[3]` ttl ms
static SET_PRESENCE: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
redis.call('HSET', KEYS[1], 'last_active_ts', ARGV[1], 'currently_active', ARGV[2])
redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[3]))
return 1
",
    )
});

fn presence_key(user_id: &str) -> String {
    format!("presence:user:{user_id}")
}

impl Temp {
    /// Read a user's liveness, if the record has not already expired.
    pub async fn presence_live(&self, user_id: &str) -> Result<Option<PresenceLive>> {
        let mut redis = self.redis("presence")?.clone();
        let (last_active_ts, currently_active): (Option<u64>, Option<u8>) = redis::pipe()
            .cmd("HMGET")
            .arg(presence_key(user_id))
            .arg("last_active_ts")
            .arg("currently_active")
            .query_async(&mut redis)
            .await?;
        let Some(last_active_ts) = last_active_ts else {
            return Ok(None);
        };
        Ok(Some(PresenceLive {
            last_active_ts,
            currently_active: currently_active.unwrap_or(0) != 0,
        }))
    }

    /// Overwrite a user's liveness and start its TTL counting down again.
    ///
    /// The TTL is the whole point of this record: a user who stops syncing
    /// stops being live on their own, without a process noticing they left.
    pub async fn set_presence_live(
        &self,
        user_id: &str,
        live: PresenceLive,
        ttl: Duration,
    ) -> Result<()> {
        let mut redis = self.redis("presence")?.clone();
        let _: i64 = SET_PRESENCE
            .key(presence_key(user_id))
            .arg(live.last_active_ts)
            .arg(u8::from(live.currently_active))
            .arg(ttl.as_millis() as u64)
            .invoke_async(&mut redis)
            .await?;
        Ok(())
    }

    /// Drop a user's liveness.
    ///
    /// The durable presence event is untouched — a user who logs out is
    /// offline, but a user who merely stops syncing is only no longer *live*.
    pub async fn clear_presence_live(&self, user_id: &str) -> Result<()> {
        let mut redis = self.redis("presence")?.clone();
        let _: () = redis::cmd("DEL")
            .arg(presence_key(user_id))
            .query_async(&mut redis)
            .await?;
        Ok(())
    }
}
