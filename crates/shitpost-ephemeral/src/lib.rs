//! Temporary and cached storage.
//!
//! This is the only module allowed to talk to Redis or memcached. Nothing here
//! is a source of truth: the Redis keys hold state that expires or can be
//! recomputed from SQL, and the memcached entries hold lookups that are
//! invalidated on write. See `docs/ARCHITECTURE.md`, "Storage tiers".
//!
//! The two stores are shared across every process, which is exactly why the
//! stateless contract permits them — a handler that reaches for temporary state
//! reaches here and goes over the wire, never into a process-local map.
//!
//! Synapse keeps the same state in memory and replicates it over Redis; we cut
//! out the middle layer and let every process read the store directly. That is
//! why the typing and presence stream ids come from Redis `INCR` rather than
//! from Synapse's in-memory `IdGenerator` counters.

mod cache;
mod clock;
mod memcached;
mod notify;
mod presence;
mod rate_limit;
mod temp;
mod typing;

pub use cache::Cache;
pub use notify::Notify;
pub use presence::PresenceLive;
pub use rate_limit::{RateLimit, RateLimitOutcome};
pub use temp::{Error, Result, Temp};
pub use typing::{
    DEFAULT_TYPING_TIMEOUT_MS, MAX_TYPING_TIMEOUT_MS, TypingUpdate, normalize_typing_timeout,
};
