//! Cross-process "a stream may have moved" hints.
//!
//! Every process that serves `/sync` long-polls by re-reading the durable
//! frontier. Without a hint that is a 500 ms poll per waiting client — 20k
//! concurrent waits cost 40k DB queries per second to learn "nothing changed".
//! The write side instead publishes the name of the stream it just committed to
//! a Redis channel; every process forwards those payloads into a process-local
//! [`tokio::sync::broadcast`] and every waiter races its receive against a slow
//! fallback poll.
//!
//! The hint is NOT authoritative:
//!
//! * publishes happen after the transaction commits, outside it, and are dropped
//!   on any Redis error — the writer is never failed by the hint;
//! * pub/sub has no persistence, so a Redis restart, an eviction, or a wait that
//!   subscribes a moment too late loses the message;
//! * the broadcast keeps a bounded ring, so a slow waiter sees [`Lagged`] instead
//!   of a payload.
//!
//! All three degrade the same way: the waiter re-reads the frontier — on the
//! fallback deadline, or immediately on `Lagged` — and correctness never depends
//! on a hint arriving. See `docs/design/scale-100k.md`.
//!
//! The channel name and the fan-out capacity are constants here rather than
//! configuration: they are wire format shared by every process, not a per-
//! deployment knob.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use redis::aio::{ConnectionManager, PubSub};
use tokio::sync::broadcast;

use crate::temp::{Error, Result, Temp};

/// The single Redis channel every stream hint travels on. One channel, not one
/// per stream: a waiter re-reads the whole frontier, so the payload is only
/// diagnostic and a subscriber never has to enumerate stream names.
pub const STREAM_CHANNEL: &str = "shitpost:streams";

/// Per-process ring size for the fan-out. A waiter that falls further behind
/// than this gets [`broadcast::error::RecvError::Lagged`], which it treats as
/// "something may have changed" — the hint's whole point.
///
/// Sized well above the publishes a busy 100k-user process sees between two
/// 5 s fallback polls, so `Lagged` stays exceptional.
const FANOUT_CAPACITY: usize = 4096;

/// First delay before re-subscribing after the Redis connection drops.
const MIN_BACKOFF: Duration = Duration::from_millis(200);

/// Ceiling on the reconnect backoff. A dead Redis must not spin the process.
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// One process's view of the hint channel.
///
/// Holds its own publisher connection (a `ConnectionManager`, so a broken
/// connection heals behind the handler) and a local broadcast hub that fans one
/// received payload out to every waiting `/sync`.
pub struct Notify {
    client: Option<redis::Client>,
    publisher: Option<ConnectionManager>,
    hub: broadcast::Sender<Arc<str>>,
    /// Whether the proxy task has been started; subscribe() may race, and only
    /// one task may own the Redis subscription.
    started: AtomicBool,
}

impl Notify {
    /// Build a handle. `url` of `None` yields a hub with no Redis behind it:
    /// readers keep working (the fallback poll is the only wake-up source) and
    /// publishers still wake waiters in their own process, which is exactly the
    /// degraded-but-correct mode.
    pub async fn connect(url: Option<&str>) -> Result<Self> {
        let Some(url) = url else {
            let (hub, _) = broadcast::channel(FANOUT_CAPACITY);
            return Ok(Self {
                client: None,
                publisher: None,
                hub,
                started: AtomicBool::new(false),
            });
        };
        let client = redis::Client::open(url)
            .map_err(|error| Error::Store(format!("redis url: {error}")))?;
        let publisher = ConnectionManager::new(client.clone())
            .await
            .map_err(|error| Error::Store(format!("cannot connect to redis: {error}")))?;
        let (hub, _) = broadcast::channel(FANOUT_CAPACITY);
        Ok(Self {
            client: Some(client),
            publisher: Some(publisher),
            hub,
            started: AtomicBool::new(false),
        })
    }

    /// Whether a Redis channel is behind this handle. Callers use it to pick
    /// their fallback interval: with no channel there is nothing to wake them.
    pub fn is_available(&self) -> bool {
        self.client.is_some()
    }

    /// Get a receiver for stream hints, starting the Redis forwarding task on
    /// first use.
    ///
    /// Callers subscribe BEFORE reading the frontier: a write that commits
    /// between the read and the wait otherwise wakes nobody (lost wakeup), and
    /// the subscribe-then-read order closes that window.
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<str>> {
        if let Some(client) = self.client.clone()
            && !self.started.swap(true, Ordering::SeqCst)
        {
            let hub = self.hub.clone();
            tokio::spawn(async move { forward_forever(client, hub).await });
        }
        self.hub.subscribe()
    }

    /// Announce that `stream` may have moved.
    ///
    /// Never fails the caller: the local fan-out is synchronous and the Redis
    /// `PUBLISH` runs in a detached task whose errors are logged and dropped. A
    /// lost publish costs one fallback poll at every waiter, never correctness.
    pub fn publish(&self, stream: &str) {
        forward(&self.hub, stream);
        let Some(publisher) = self.publisher.clone() else {
            return;
        };
        let stream = stream.to_owned();
        tokio::spawn(async move {
            let mut publisher = publisher;
            if let Err(error) = redis::cmd("PUBLISH")
                .arg(STREAM_CHANNEL)
                .arg(&stream)
                .query_async::<i64>(&mut publisher)
                .await
            {
                tracing::debug!(%error, stream, "stream hint publish failed");
            }
        });
    }
}

impl Temp {
    /// Publish a stream hint through the shared Redis connection.
    ///
    /// Simpler than [`Notify::publish`] and available to callers that only hold
    /// a [`Temp`]; it waits for the round trip and reports failures, so a caller
    /// on the request path should still ignore the error.
    pub async fn notify_stream(&self, stream: &str) -> Result<()> {
        let mut redis = self.redis("stream hints")?.clone();
        redis::cmd("PUBLISH")
            .arg(STREAM_CHANNEL)
            .arg(stream)
            .query_async::<i64>(&mut redis)
            .await?;
        Ok(())
    }
}

/// Fan one payload out to the subscribers. Split from the Redis loop so the
/// fan-out (and the `Lagged` contract) is testable without a server.
fn forward(hub: &broadcast::Sender<Arc<str>>, payload: &str) {
    let payload = payload.trim();
    if payload.is_empty() {
        return;
    }
    // SendError only means nobody is waiting; the payload is still consumed.
    let _ = hub.send(Arc::from(payload));
}

/// Hold the Redis subscription open for the life of the process, re-subscribing
/// with an exponential backoff after every loss.
async fn forward_forever(client: redis::Client, hub: broadcast::Sender<Arc<str>>) {
    let mut backoff = MIN_BACKOFF;
    loop {
        match forward_until_lost(&client, &hub).await {
            Ok(()) => backoff = MIN_BACKOFF,
            Err(error) => tracing::warn!(%error, "stream hint subscription lost"),
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// One subscription lifetime: subscribe, then forward messages until the
/// connection closes or Redis errors.
async fn forward_until_lost(
    client: &redis::Client,
    hub: &broadcast::Sender<Arc<str>>,
) -> Result<()> {
    use futures_util::StreamExt;

    let mut pubsub: PubSub = client.get_async_pubsub().await?;
    pubsub.subscribe(STREAM_CHANNEL).await?;
    let mut messages = pubsub.on_message();
    while let Some(message) = messages.next().await {
        let payload: String = message.get_payload()?;
        forward(hub, &payload);
    }
    Err(Error::Store("pubsub closed".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_subscriber_gets_the_payload() {
        let (hub, _) = broadcast::channel(FANOUT_CAPACITY);
        let mut first = hub.subscribe();
        let mut second = hub.subscribe();

        forward(&hub, "events");
        forward(&hub, "receipts");

        for receiver in [&mut first, &mut second] {
            assert_eq!(receiver.try_recv().unwrap().as_ref(), "events");
            assert_eq!(receiver.try_recv().unwrap().as_ref(), "receipts");
        }
    }

    #[test]
    fn a_subscriber_that_fell_behind_reads_lagged_then_the_rest() {
        let (hub, _) = broadcast::channel(2);
        let mut receiver = hub.subscribe();

        forward(&hub, "a");
        forward(&hub, "b");
        forward(&hub, "c");

        // One payload fell out of the ring: the waiter is told, not silently
        // skipped. `Lagged` is what the sync loop turns into an immediate
        // frontier re-read.
        match receiver.try_recv().unwrap_err() {
            broadcast::error::TryRecvError::Lagged(dropped) => assert_eq!(dropped, 1),
            other => panic!("expected a lag report, got {other:?}"),
        }
        assert_eq!(receiver.try_recv().unwrap().as_ref(), "b");
        assert_eq!(receiver.try_recv().unwrap().as_ref(), "c");
    }

    #[test]
    fn a_blank_payload_is_not_a_hint() {
        let (hub, _) = broadcast::channel(FANOUT_CAPACITY);
        let mut receiver = hub.subscribe();

        forward(&hub, "  ");
        assert!(matches!(
            receiver.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn publish_without_redis_still_wakes_a_local_waiter() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let notify = Notify::connect(None).await.unwrap();
            assert!(!notify.is_available());
            let mut receiver = notify.subscribe();
            notify.publish("events");
            assert_eq!(receiver.recv().await.unwrap().as_ref(), "events");
        });
    }
}
