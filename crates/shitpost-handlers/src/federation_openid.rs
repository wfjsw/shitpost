//! Federation contract slice: `GET /_matrix/federation/v1/openid/userinfo`.
//!
//! Synapse: `rest/federation/openid.py` (the userinfo servlet) over
//! `storage/databases/main/openid.py:get_user_id_for_open_id_token`. The
//! OpenID access token is the whole authority — it is minted by the client
//! `/user/{userId}/openid/request_token` endpoint and only ever looks a user
//! up, never authorises another API.
//!
//! An unknown, expired, remote-only or deleted user is `401 M_UNKNOWN_TOKEN`
//! (Synapse's `SynapseError(401)`).

use ruma::OwnedUserId;
use serde_json::{Value, json};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo::{accounts, auth};

use crate::Ctx;

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

/// `GET /_matrix/federation/v1/openid/userinfo?access_token=…` — userinfo.
pub async fn userinfo(ctx: &Ctx, access_token: &str) -> Result<Value> {
    let user_id = auth::get_user_id_for_open_id_token(&ctx.database, access_token, auth::now_ms())
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::unknown_token(false))?;

    let parsed: OwnedUserId = user_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("open_id_tokens.user_id: {error}")))?;
    // Only a local account can answer this endpoint; a token naming a remote
    // user (or a local user whose row is gone) is not a valid subject.
    if parsed.server_name() != ctx.config.server_name
        || accounts::get_user_by_id(&ctx.database, parsed.as_str())
            .await?
            .is_none()
    {
        return Err(ApiError::unknown_token(false));
    }

    Ok(json!({ "sub": parsed }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};
    use std::time::Duration;

    fn split_sql(sql: &str) -> Vec<String> {
        let mut out = String::new();
        for line in sql.lines() {
            out.push_str(line.split("--").next().unwrap_or_default());
            out.push('\n');
        }
        out.split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    async fn test_ctx() -> Ctx {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let database = Database::connect(options).await.expect("connect");
        for migration in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
        ] {
            for statement in split_sql(migration) {
                database
                    .execute_unprepared(&statement)
                    .await
                    .expect("migration");
            }
        }
        let config = shitpost_core::Config {
            public_base_url: None,
            ldap: shitpost_core::config::LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            idp: IdpConfig::default(),
            threepid: ThreepidConfig::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: MediaConfig {
                max_upload_size: 50 * 1024 * 1024,
                dynamic_thumbnails: false,
                url_preview_enabled: false,
                ..Default::default()
            },
            registration: RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: false,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: Duration::from_secs(60),
            },
            turn: Box::new(TurnConfig::default()),
            ephemeral: EphemeralConfig {
                typing_timeout: Duration::from_secs(60),
                presence_timeout: Duration::from_secs(60),
            },

            ..Default::default()
        };
        Ctx::new(config, database).await.unwrap()
    }

    #[tokio::test]
    async fn valid_token_returns_the_local_subject() {
        let ctx = test_ctx().await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO users (name, is_guest, deactivated) VALUES ('@alice:example.org', 0, 0)",
            )
            .await
            .unwrap();
        auth::insert_open_id_token(
            &ctx.database,
            "tok",
            auth::now_ms() + 60_000,
            "@alice:example.org",
        )
        .await
        .unwrap();
        let value = userinfo(&ctx, "tok").await.unwrap();
        assert_eq!(value["sub"], "@alice:example.org");
    }

    #[tokio::test]
    async fn unknown_expired_remote_and_deleted_users_are_401() {
        let ctx = test_ctx().await;
        auth::insert_open_id_token(
            &ctx.database,
            "expired",
            auth::now_ms() - 1,
            "@alice:example.org",
        )
        .await
        .unwrap();
        for token in ["unknown", "expired"] {
            let error = userinfo(&ctx, token).await.unwrap_err();
            assert_eq!(error.0.status_code, http::StatusCode::UNAUTHORIZED);
            assert_eq!(error.errcode().as_str(), "M_UNKNOWN_TOKEN");
        }

        auth::insert_open_id_token(
            &ctx.database,
            "remote",
            auth::now_ms() + 60_000,
            "@bob:remote.example",
        )
        .await
        .unwrap();
        let error = userinfo(&ctx, "remote").await.unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::UNAUTHORIZED);

        auth::insert_open_id_token(
            &ctx.database,
            "deleted",
            auth::now_ms() + 60_000,
            "@gone:example.org",
        )
        .await
        .unwrap();
        let error = userinfo(&ctx, "deleted").await.unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::UNAUTHORIZED);
    }
}
