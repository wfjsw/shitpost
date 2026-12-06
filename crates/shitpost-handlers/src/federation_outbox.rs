//! Outbound federation sender. Only the placement region drains a room's
//! rows (`docs/design/adr-federation.md`, "Outbound").

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use shitpost_cluster::federation::FederationVerifier;
use shitpost_cluster::signer::sign_request;
use shitpost_core::{ApiError, Result};

use crate::Ctx;

const INTERVAL: Duration = Duration::from_secs(2);
const BATCH: usize = 50;
const MAX_ATTEMPTS: i32 = 10;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

fn random_token() -> String {
    let mut bytes = [0u8; 8];
    let _ = getrandom::fill(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn spawn(ctx: Arc<Ctx>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            if let Err(error) = drain_once(&ctx).await {
                tracing::warn!(%error, "federation outbox");
            }
        }
    })
}

async fn retire_or_fail(
    ctx: &Ctx,
    row: &shitpost_data::repo::federation_outbox::OutboxRow,
    delivered: bool,
) {
    if delivered {
        crate::metrics::outbox_sent();
    } else {
        crate::metrics::outbox_failed();
    }
    if delivered || row.attempts >= MAX_ATTEMPTS {
        let _ = shitpost_data::repo::federation_outbox::delete(
            &ctx.database,
            &row.destination,
            &row.id,
        )
        .await;
    } else {
        let _ = shitpost_data::repo::federation_outbox::fail(
            &ctx.database,
            &row.destination,
            &row.id,
            row.attempts,
        )
        .await;
    }
}

pub async fn drain_once(ctx: &Ctx) -> Result<()> {
    let Some(cluster) = &ctx.cluster else {
        return Ok(());
    };
    let Some(signer) = &ctx.signer else {
        return Ok(());
    };
    let region = cluster.self_region();
    let rows = shitpost_data::repo::federation_outbox::claim(&ctx.database, region, 200)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let mut by_destination: BTreeMap<String, Vec<_>> = BTreeMap::new();
    for row in rows {
        by_destination
            .entry(row.destination.clone())
            .or_default()
            .push(row);
    }
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| ctx.http.clone());
    let verifier = FederationVerifier::new(
        client,
        cluster.directory().clone(),
        ctx.config.server_name.to_string(),
        cluster.config().federation_allowlist.clone(),
        cluster.config().federation_insecure,
    );
    for (destination, mut rows) in by_destination {
        rows.truncate(BATCH);
        let mut pending = vec![rows];
        while let Some(rows) = pending.pop() {
            if rows.is_empty() {
                continue;
            }
            let mut pdus = Vec::with_capacity(rows.len());
            let mut edus = Vec::new();
            for row in &rows {
                let Ok(payload) = serde_json::from_str::<Value>(&row.payload_json) else {
                    continue;
                };
                match row.kind.as_str() {
                    "pdu" => pdus.push(payload),
                    "edu" => {
                        if let Some(edu_type) = &row.edu_type {
                            edus.push(json!({"edu_type": edu_type, "content": payload}));
                        }
                    }
                    _ => {}
                }
            }
            if pdus.is_empty() && edus.is_empty() {
                continue;
            }
            let transaction = format!("{}-{}", now_ms(), random_token());
            let uri = format!("/_matrix/federation/v1/send/{transaction}");
            let content = json!({
                "origin": ctx.config.server_name,
                "origin_server_ts": now_ms(),
                "pdus": pdus,
                "edus": edus,
            });
            let header = match sign_request(
                signer.as_ref(),
                ctx.config.server_name.as_str(),
                &destination,
                "PUT",
                &uri,
                &content,
            )
            .await
            {
                Ok(header) => header,
                Err(error) => {
                    tracing::warn!(%error, %destination, "sign outbound transaction");
                    for row in &rows {
                        retire_or_fail(ctx, row, false).await;
                    }
                    continue;
                }
            };
            let url = match verifier.destination_url(&destination, &uri).await {
                Ok(url) => url,
                Err(error) => {
                    tracing::warn!(%error, %destination, "resolve outbound destination");
                    for row in &rows {
                        retire_or_fail(ctx, row, false).await;
                    }
                    continue;
                }
            };
            let body = match serde_json::to_vec(&content) {
                Ok(body) => body,
                Err(error) => {
                    tracing::warn!(%error, "serialize outbound transaction");
                    for row in &rows {
                        retire_or_fail(ctx, row, false).await;
                    }
                    continue;
                }
            };
            match verifier.post(&url, &header, body).await {
                Ok((status, bytes)) if (200..300).contains(&status) => {
                    let value: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
                    for row in &rows {
                        let failed = value["pdus"][&row.id]["error"].is_string();
                        retire_or_fail(ctx, row, !failed).await;
                    }
                }
                Ok((status, _)) if rows.len() > 1 && matches!(status, 400 | 413) => {
                    let mut rows = rows;
                    let right = rows.split_off(rows.len() / 2);
                    pending.push(rows);
                    pending.push(right);
                }
                Ok((status, bytes)) => {
                    tracing::warn!(%status, %destination, body = %String::from_utf8_lossy(&bytes), "outbound transaction rejected");
                    for row in &rows {
                        retire_or_fail(ctx, row, false).await;
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, %destination, "outbound transaction failed");
                    for row in &rows {
                        retire_or_fail(ctx, row, false).await;
                    }
                }
            }
        }
    }
    Ok(())
}
