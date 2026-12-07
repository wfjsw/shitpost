//! Process-local federation counters and queue gauges.

use std::sync::atomic::{AtomicU64, Ordering};

use shitpost_data::repo;
use shitpost_data::sea_orm::ConnectionTrait;

use crate::Ctx;

pub static FEDERATION_REQUESTS: AtomicU64 = AtomicU64::new(0);
pub static FEDERATION_REJECTED: AtomicU64 = AtomicU64::new(0);
pub static FEDERATION_RATE_LIMITED: AtomicU64 = AtomicU64::new(0);
pub static OUTBOX_SENT: AtomicU64 = AtomicU64::new(0);
pub static OUTBOX_FAILED: AtomicU64 = AtomicU64::new(0);

pub fn federation_request() {
    FEDERATION_REQUESTS.fetch_add(1, Ordering::Relaxed);
}

pub fn federation_rejected() {
    FEDERATION_REJECTED.fetch_add(1, Ordering::Relaxed);
}

pub fn federation_rate_limited() {
    FEDERATION_RATE_LIMITED.fetch_add(1, Ordering::Relaxed);
}

pub fn outbox_sent() {
    OUTBOX_SENT.fetch_add(1, Ordering::Relaxed);
}

pub fn outbox_failed() {
    OUTBOX_FAILED.fetch_add(1, Ordering::Relaxed);
}

pub fn edge_metrics(region: &str) -> String {
    format!(
        "# HELP shitpost_federation_requests_total Verified federation requests.\n\
         # TYPE shitpost_federation_requests_total counter\n\
         shitpost_federation_requests_total{{region=\"{region}\"}} {}\n\
         # HELP shitpost_federation_rejected_total Verification rejections.\n\
         # TYPE shitpost_federation_rejected_total counter\n\
         shitpost_federation_rejected_total{{region=\"{region}\"}} {}\n\
         # HELP shitpost_federation_rate_limited_total Rate-limited requests.\n\
         # TYPE shitpost_federation_rate_limited_total counter\n\
         shitpost_federation_rate_limited_total{{region=\"{region}\"}} {}\n",
        FEDERATION_REQUESTS.load(Ordering::Relaxed),
        FEDERATION_REJECTED.load(Ordering::Relaxed),
        FEDERATION_RATE_LIMITED.load(Ordering::Relaxed),
    )
}

pub async fn outbox_metrics(ctx: &Ctx, region: &str) -> String {
    let row = ctx
        .database
        .query_one_raw(repo::sql_stmt(
            ctx.database.get_database_backend(),
            "SELECT \
               COUNT(*) FILTER (WHERE kind = 'pdu'), \
               COUNT(*) FILTER (WHERE kind = 'edu') \
             FROM federation_outbox",
            Vec::new(),
        ))
        .await
        .ok()
        .flatten();
    let pdus = row
        .as_ref()
        .and_then(|row| row.try_get_by_index::<i64>(0).ok())
        .unwrap_or(0);
    let edus = row
        .as_ref()
        .and_then(|row| row.try_get_by_index::<i64>(1).ok())
        .unwrap_or(0);
    format!(
        "# HELP shitpost_outbox_pending Pending outbox rows.\n\
         # TYPE shitpost_outbox_pending gauge\n\
         shitpost_outbox_pending{{kind=\"pdu\"}} {pdus}\n\
         shitpost_outbox_pending{{kind=\"edu\"}} {edus}\n\
         # TYPE shitpost_outbox_sent_total counter\n\
         shitpost_outbox_sent_total{{region=\"{region}\"}} {}\n\
         # TYPE shitpost_outbox_failed_total counter\n\
         shitpost_outbox_failed_total{{region=\"{region}\"}} {}\n",
        OUTBOX_SENT.load(Ordering::Relaxed),
        OUTBOX_FAILED.load(Ordering::Relaxed),
    )
}
