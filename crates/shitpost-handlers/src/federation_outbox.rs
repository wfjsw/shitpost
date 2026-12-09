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
const CLAIM: u64 = 200;
const LEASE_MS: i64 = 120_000;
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
        tracing::info!(id = %row.id, %row.attempts, %delivered, "outbox retire");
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
            row.lease,
        )
        .await;
    }
}

#[tracing::instrument(skip(ctx), level = "debug")]
pub async fn drain_once(ctx: &Ctx) -> Result<()> {
    let Some(cluster) = &ctx.cluster else {
        return Ok(());
    };
    let Some(signer) = &ctx.signer else {
        return Ok(());
    };
    if crate::in_recovery(ctx).await? {
        return Ok(());
    }
    let region = cluster.self_region();
    let rows =
        shitpost_data::repo::federation_outbox::claim(&ctx.database, region, CLAIM, LEASE_MS)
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
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_else(|_| {
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_else(|_| ctx.http.clone())
        });
    let verifier = FederationVerifier::new(
        client,
        cluster.directory().clone(),
        ctx.config.server_name.to_string(),
        cluster.config().federation_allowlist.clone(),
        cluster.config().federation_insecure,
    );
    for (destination, mut rows) in by_destination {
        if !cluster.config().federation_allowed(&destination) {
            tracing::debug!(%destination, "outbound destination not allowlisted");
            for chunk in rows.chunks_mut(BATCH) {
                for row in chunk.iter() {
                    crate::metrics::outbox_failed();
                    if let Err(error) = shitpost_data::repo::federation_outbox::fail(
                        &ctx.database,
                        &destination,
                        &row.id,
                        row.attempts,
                        row.lease,
                    )
                    .await
                    {
                        tracing::warn!(%error, %destination, "retry allowlist row");
                    }
                }
            }
            continue;
        }
        let mut pending = rows
            .chunks(BATCH)
            .map(|chunk| chunk.to_vec())
            .collect::<Vec<_>>();
        while let Some(mut rows) = pending.pop() {
            if rows.is_empty() {
                continue;
            }
            if let Err(error) =
                shitpost_data::repo::federation_outbox::renew(&ctx.database, &mut rows, LEASE_MS)
                    .await
            {
                tracing::warn!(%error, %destination, "renew outbound lease");
            }
            for chunk in &mut pending {
                if let Err(error) =
                    shitpost_data::repo::federation_outbox::renew(&ctx.database, chunk, LEASE_MS)
                        .await
                {
                    tracing::warn!(%error, %destination, "renew pending lease");
                }
            }
            let mut pdus = Vec::with_capacity(rows.len());
            let mut edus = Vec::new();
            let mut valid = Vec::with_capacity(rows.len());
            for row in rows.drain(..) {
                let payload = match serde_json::from_str::<Value>(&row.payload_json) {
                    Ok(payload) => payload,
                    Err(error) => {
                        tracing::warn!(%error, id = %row.id, "malformed outbox payload");
                        let _ = shitpost_data::repo::federation_outbox::delete(
                            &ctx.database,
                            &row.destination,
                            &row.id,
                        )
                        .await;
                        continue;
                    }
                };
                match row.kind.as_str() {
                    "pdu" => {
                        pdus.push(payload);
                        valid.push(row);
                    }
                    "edu" => match &row.edu_type {
                        Some(edu_type) => {
                            edus.push(json!({"edu_type": edu_type, "content": payload}));
                            valid.push(row);
                        }
                        None => {
                            tracing::warn!(id = %row.id, "outbox edu missing type");
                            let _ = shitpost_data::repo::federation_outbox::delete(
                                &ctx.database,
                                &row.destination,
                                &row.id,
                            )
                            .await;
                        }
                    },
                    _ => {
                        tracing::warn!(id = %row.id, kind = %row.kind, "unknown outbox kind");
                        let _ = shitpost_data::repo::federation_outbox::delete(
                            &ctx.database,
                            &row.destination,
                            &row.id,
                        )
                        .await;
                    }
                }
            }
            if valid.is_empty() {
                continue;
            }
            let mut rows = valid;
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
            let (url, srv_target) = match verifier.destination_route(&destination, &uri).await {
                Ok(route) => route,
                Err(error) => {
                    tracing::warn!(%error, %destination, "resolve outbound destination");
                    for row in &rows {
                        retire_or_fail(ctx, row, false).await;
                    }
                    continue;
                }
            };
            let resolved = reqwest::Url::parse(&url).ok().and_then(|url| {
                let host = url.host_str()?;
                let host = if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]")
                } else {
                    host.to_owned()
                };
                Some(format!("{}:{}", host, url.port().unwrap_or(8448)))
            });
            match resolved {
                Some(host) if cluster.config().federation_allowed(&host) => {}
                Some(host) => {
                    tracing::warn!(%destination, %host, "resolved route not allowlisted");
                    for _ in &rows {
                        crate::metrics::outbox_failed();
                    }
                    if let Err(error) = shitpost_data::repo::federation_outbox::renew(
                        &ctx.database,
                        &mut rows,
                        LEASE_MS,
                    )
                    .await
                    {
                        tracing::warn!(%error, %destination, "renew resolved lease");
                    }
                    continue;
                }
                None => {
                    tracing::warn!(%destination, url = %url, "resolved route has no host");
                    for row in &rows {
                        retire_or_fail(ctx, row, false).await;
                    }
                    continue;
                }
            }
            if let Some((target, port)) = srv_target {
                let target = if target.contains(':') && !target.starts_with('[') {
                    format!("[{target}]")
                } else {
                    target
                };
                let host = format!("{target}:{port}");
                if !cluster.config().federation_allowed(&host) {
                    tracing::warn!(%destination, %host, "SRV target not allowlisted");
                    for _ in &rows {
                        crate::metrics::outbox_failed();
                    }
                    if let Err(error) = shitpost_data::repo::federation_outbox::renew(
                        &ctx.database,
                        &mut rows,
                        LEASE_MS,
                    )
                    .await
                    {
                        tracing::warn!(%error, %destination, "renew SRV lease");
                    }
                    continue;
                }
            }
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
            match verifier.put(&url, &header, body).await {
                Ok((status, bytes)) if (200..300).contains(&status) => {
                    let value = match serde_json::from_slice::<Value>(&bytes) {
                        Ok(value) => value,
                        Err(error) => {
                            tracing::warn!(%status, %error, %destination, "outbound success body");
                            for row in &rows {
                                retire_or_fail(ctx, row, false).await;
                            }
                            continue;
                        }
                    };
                    let results = value.get("pdus").and_then(Value::as_object);
                    let Some(results) = results else {
                        tracing::warn!(%status, %destination, "outbound success missing pdus");
                        for row in &rows {
                            retire_or_fail(ctx, row, false).await;
                        }
                        continue;
                    };
                    for row in &rows {
                        let failed = match row.kind.as_str() {
                            "pdu" => results
                                .get(&row.id)
                                .map(|result| result.get("error").is_some())
                                .unwrap_or(true),
                            _ => false,
                        };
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
                    tracing::warn!(%status, %destination, body = %String::from_utf8_lossy(&bytes[..bytes.len().min(1024)]), "outbound transaction rejected");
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
