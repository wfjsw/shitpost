//! Process-local federation counters and queue gauges.

use std::fmt::Write as _;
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

/// Region health and promotion state for edge and directory scrapes.
pub fn cluster_metrics(
    healthy: &[String],
    regions: &[String],
    promotions: &[(String, Option<String>, i64, i64)],
) -> String {
    let mut out = String::new();
    writeln!(
        out,
        "# HELP shitpost_region_healthy One when the region is healthy."
    )
    .unwrap();
    writeln!(out, "# TYPE shitpost_region_healthy gauge").unwrap();
    for region in regions {
        writeln!(
            out,
            "shitpost_region_healthy{{region=\"{region}\"}} {}",
            u8::from(healthy.contains(region))
        )
        .unwrap();
    }
    writeln!(
        out,
        "# HELP shitpost_promotion_state Current promotion journal state."
    )
    .unwrap();
    writeln!(out, "# TYPE shitpost_promotion_state gauge").unwrap();
    writeln!(
        out,
        "# HELP shitpost_promotion_rpo_ms Recorded promotion RPO."
    )
    .unwrap();
    writeln!(out, "# TYPE shitpost_promotion_rpo_ms gauge").unwrap();
    writeln!(
        out,
        "# HELP shitpost_promotion_age_seconds Seconds since the promotion journal update."
    )
    .unwrap();
    writeln!(out, "# TYPE shitpost_promotion_age_seconds gauge").unwrap();
    for (source, state, rpo, age) in promotions {
        let state = state.as_deref().unwrap_or("idle");
        for candidate in ["idle", "promoting", "done", "error"] {
            writeln!(
                out,
                "shitpost_promotion_state{{source=\"{source}\",state=\"{candidate}\"}} {}",
                u8::from(state == candidate)
            )
            .unwrap();
        }
        writeln!(
            out,
            "shitpost_promotion_rpo_ms{{source=\"{source}\"}} {rpo}"
        )
        .unwrap();
        writeln!(
            out,
            "shitpost_promotion_age_seconds{{source=\"{source}\"}} {age}"
        )
        .unwrap();
    }
    out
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
    let oldest_ms = row
        .as_ref()
        .and_then(|row| row.try_get_by_index::<i64>(2).ok())
        .unwrap_or(0);
    format!(
        "# HELP shitpost_outbox_pending Pending outbox rows.\n\
         # TYPE shitpost_outbox_pending gauge\n\
         shitpost_outbox_pending{{kind=\"pdu\"}} {pdus}\n\
         shitpost_outbox_pending{{kind=\"edu\"}} {edus}\n\
         # HELP shitpost_outbox_oldest_age_seconds Age of the oldest pending row.\n\
         # TYPE shitpost_outbox_oldest_age_seconds gauge\n\
         shitpost_outbox_oldest_age_seconds {}\n\
         # HELP shitpost_outbox_sent_total Outbox rows delivered.\n\
         # TYPE shitpost_outbox_sent_total counter\n\
         shitpost_outbox_sent_total{{region=\"{region}\"}} {}\n\
         # TYPE shitpost_outbox_failed_total counter\n\
         shitpost_outbox_failed_total{{region=\"{region}\"}} {}\n",
        oldest_ms / 1000,
        OUTBOX_SENT.load(Ordering::Relaxed),
        OUTBOX_FAILED.load(Ordering::Relaxed),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_metrics_render_health_and_promotion() {
        let output = cluster_metrics(
            &["fra1".to_owned()],
            &["fra1".to_owned(), "iad1".to_owned()],
            &[("fra1".to_owned(), Some("promoting".to_owned()), 900, 12)],
        );
        assert!(output.contains("shitpost_region_healthy{region=\"fra1\"} 1"));
        assert!(output.contains("shitpost_region_healthy{region=\"iad1\"} 0"));
        assert!(output.contains("shitpost_promotion_state{source=\"fra1\",state=\"promoting\"} 1"));
        assert!(output.contains("shitpost_promotion_rpo_ms{source=\"fra1\"} 900"));
        assert!(output.contains("shitpost_promotion_age_seconds{source=\"fra1\"} 12"));
    }
}
