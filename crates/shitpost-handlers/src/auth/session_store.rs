//! Global UIAA session storage: Redis with SQL mirror.
//!
//! Contract: `docs/design/adr-cs-multiregion.md`. SQL stays the reaper's
//! source; reads prefer the global value so a continuation can land anywhere.

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;

use crate::Ctx;

const PREFIX: &str = "/uia/";

#[derive(Clone, Serialize, Deserialize)]
struct Stored {
    data: repo::auth::UIAuthSessionData,
    creds: HashMap<String, Value>,
}

fn key(id: &str) -> String {
    format!("{PREFIX}{id}")
}

fn ttl(created: i64) -> Duration {
    let left = created + super::uia::SESSION_EXPIRE_MS - repo::auth::now_ms();
    Duration::from_millis(left.max(1) as u64)
}

fn unavailable(error: impl std::fmt::Display) -> ApiError {
    ApiError::internal_error(format!("session store: {error}"))
}

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

pub async fn create(
    ctx: &Ctx,
    clientdict: &Value,
    uri: &str,
    method: &str,
    description: &str,
) -> Result<repo::auth::UIAuthSessionData> {
    let data =
        repo::auth::create_ui_auth_session(&ctx.database, clientdict, uri, method, description)
            .await
            .map_err(db)?;
    if !ctx.temp.is_available() {
        return Ok(data);
    }
    let stored = Stored {
        data: data.clone(),
        creds: HashMap::new(),
    };
    ctx.temp
        .session_set(&key(&data.session_id), &stored, ttl(data.creation_time))
        .await
        .map_err(unavailable)?;
    Ok(data)
}

/// A session past `SESSION_EXPIRE_MS` is invisible. Checked before the Redis
/// write in [`get`], so an expired session is not re-cached with a fresh
/// lease that would outlive its own deadline.
fn live(data: repo::auth::UIAuthSessionData) -> Option<repo::auth::UIAuthSessionData> {
    if data.creation_time <= repo::auth::now_ms() - super::uia::SESSION_EXPIRE_MS {
        None
    } else {
        Some(data)
    }
}

pub async fn get(ctx: &Ctx, id: &str) -> Result<Option<repo::auth::UIAuthSessionData>> {
    if !ctx.temp.is_available() {
        return Ok(repo::auth::get_ui_auth_session(&ctx.database, id)
            .await
            .map_err(db)?
            .and_then(live));
    }
    if let Some(stored) = ctx
        .temp
        .session_get::<Stored>(&key(id))
        .await
        .map_err(unavailable)?
    {
        return Ok(live(stored.data));
    }
    let Some(data) = repo::auth::get_ui_auth_session(&ctx.database, id)
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    let Some(data) = live(data) else {
        return Ok(None);
    };
    let creds = repo::auth::get_completed_ui_auth_stages(&ctx.database, id)
        .await
        .map_err(db)?;
    let stored = Stored {
        data: data.clone(),
        creds,
    };
    ctx.temp
        .session_set(&key(id), &stored, ttl(data.creation_time))
        .await
        .map_err(unavailable)?;
    Ok(Some(data))
}

async fn update<F>(ctx: &Ctx, id: &str, change: F) -> Result<()>
where
    F: FnOnce(&mut Stored),
{
    if !ctx.temp.is_available() {
        return Ok(());
    }
    let mut stored = match ctx
        .temp
        .session_get::<Stored>(&key(id))
        .await
        .map_err(unavailable)?
    {
        Some(stored) => stored,
        None => {
            let Some(data) = get(ctx, id).await? else {
                return Ok(());
            };
            let creds = repo::auth::get_completed_ui_auth_stages(&ctx.database, id)
                .await
                .map_err(db)?;
            Stored { data, creds }
        }
    };
    change(&mut stored);
    ctx.temp
        .session_set(&key(id), &stored, ttl(stored.data.creation_time))
        .await
        .map_err(unavailable)
}

pub async fn set_clientdict(ctx: &Ctx, id: &str, clientdict: &Value) -> Result<()> {
    repo::auth::set_ui_auth_clientdict(&ctx.database, id, clientdict)
        .await
        .map_err(db)?;
    update(ctx, id, |stored| {
        stored.data.clientdict = clientdict.clone();
    })
    .await
}

pub async fn add_user_agent(ctx: &Ctx, id: &str, user_agent: &str) -> Result<()> {
    repo::auth::add_user_agent_ip_to_ui_auth_session(&ctx.database, id, "", user_agent)
        .await
        .map_err(db)?;
    Ok(())
}

pub async fn mark_complete(ctx: &Ctx, id: &str, stage: &str, result: &Value) -> Result<()> {
    repo::auth::mark_ui_auth_stage_complete(&ctx.database, id, stage, result)
        .await
        .map_err(db)?;
    update(ctx, id, |stored| {
        stored.creds.insert(stage.to_owned(), result.clone());
    })
    .await
}

pub async fn completed(ctx: &Ctx, id: &str) -> Result<HashMap<String, Value>> {
    if !ctx.temp.is_available() {
        return repo::auth::get_completed_ui_auth_stages(&ctx.database, id)
            .await
            .map_err(db);
    }
    if let Some(stored) = ctx
        .temp
        .session_get::<Stored>(&key(id))
        .await
        .map_err(unavailable)?
    {
        return Ok(stored.creds);
    }
    repo::auth::get_completed_ui_auth_stages(&ctx.database, id)
        .await
        .map_err(db)
}

pub async fn set_data_key(ctx: &Ctx, id: &str, name: &str, value: &Value) -> Result<()> {
    repo::auth::set_ui_auth_session_data_key(&ctx.database, id, name, value)
        .await
        .map_err(db)?;
    update(ctx, id, |stored| {
        if let Some(object) = stored.data.serverdict.as_object_mut() {
            object.insert(name.to_owned(), value.clone());
        }
    })
    .await
}

pub async fn data_key(ctx: &Ctx, id: &str, name: &str) -> Result<Option<Value>> {
    if !ctx.temp.is_available() {
        return repo::auth::get_ui_auth_session_data_key(&ctx.database, id, name)
            .await
            .map_err(db);
    }
    if let Some(stored) = ctx
        .temp
        .session_get::<Stored>(&key(id))
        .await
        .map_err(unavailable)?
    {
        return Ok(stored.data.serverdict.get(name).cloned());
    }
    repo::auth::get_ui_auth_session_data_key(&ctx.database, id, name)
        .await
        .map_err(db)
}

/// One in-flight SSO authorization. Keyed by `state`, one-shot.
#[derive(Clone, Serialize, Deserialize)]
pub struct IdpStored {
    pub provider: String,
    pub nonce: String,
    pub code_verifier: String,
    pub redirect_url: String,
}

fn idp_key(state: &str) -> String {
    format!("/idp/{state}")
}

#[allow(clippy::too_many_arguments)]
pub async fn create_idp(
    ctx: &Ctx,
    id: &str,
    provider: &str,
    state: &str,
    nonce: &str,
    code_verifier: &str,
    redirect_url: &str,
    ttl_ms: i64,
) -> Result<()> {
    repo::identity::create_idp_session(
        &ctx.database,
        id,
        provider,
        state,
        nonce,
        code_verifier,
        redirect_url,
        ttl_ms,
    )
    .await?;
    if !ctx.temp.is_available() {
        return Ok(());
    }
    let stored = IdpStored {
        provider: provider.to_owned(),
        nonce: nonce.to_owned(),
        code_verifier: code_verifier.to_owned(),
        redirect_url: redirect_url.to_owned(),
    };
    ctx.temp
        .session_set(
            &idp_key(state),
            &stored,
            Duration::from_millis(ttl_ms.max(1) as u64),
        )
        .await
        .map_err(unavailable)
}

pub async fn consume_idp(ctx: &Ctx, state: &str) -> Result<Option<IdpStored>> {
    if !ctx.temp.is_available() {
        let Some(row) = repo::identity::consume_idp_session(&ctx.database, state).await? else {
            return Ok(None);
        };
        return Ok(Some(IdpStored {
            provider: row.provider,
            nonce: row.nonce,
            code_verifier: row.code_verifier,
            redirect_url: row.redirect_url,
        }));
    }
    if let Some(stored) = ctx
        .temp
        .session_take::<IdpStored>(&idp_key(state))
        .await
        .map_err(unavailable)?
    {
        // Mark the SQL mirror used where it exists; another region's shard has
        // no row, and the Redis take is the authority.
        let _ = repo::identity::consume_idp_session(&ctx.database, state).await;
        return Ok(Some(stored));
    }
    let Some(row) = repo::identity::consume_idp_session(&ctx.database, state).await? else {
        return Ok(None);
    };
    Ok(Some(IdpStored {
        provider: row.provider,
        nonce: row.nonce,
        code_verifier: row.code_verifier,
        redirect_url: row.redirect_url,
    }))
}
