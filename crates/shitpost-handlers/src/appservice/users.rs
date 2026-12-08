//! Homeserver -> application-service user existence query.
//!
//! Matrix Application Service API `GET /_matrix/app/v1/users/{userId}`
//! (Synapse `ApplicationServiceApi.query_user` +
//! `ApplicationServiceHandler.query_user_exists`). The homeserver only asks
//! services whose user namespace contains the ID, and stops at the first
//! `200`: the service vouches for the user. A `404` — or a service that
//! cannot be reached — is a "no". The service's own sender is a registered
//! identity rather than a namespace user, so it is never asked.

use ruma::UserId;
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;

use crate::Ctx;

/// Ask every appservice whose user namespace contains `user_id` whether it
/// knows the user. `Some(true)` as soon as one answers `200`; `Some(false)`
/// when at least one interested service was eligible but none vouched for the
/// user; `None` when no registered service is interested.
pub(crate) async fn user_exists(ctx: &Ctx, user_id: &UserId) -> Result<Option<bool>> {
    let services = repo::appservice::list_app_services(&ctx.database)
        .await
        .map_err(|error| ApiError::internal_error(format!("database error: {error}")))?;
    let mut asked = false;
    for service in &services {
        if service.sender == user_id.as_str()
            || !repo::appservice::is_user_in_namespace(service, user_id.as_str())
        {
            continue;
        }
        asked = true;
        let Some(url) = service.url.as_deref().filter(|url| !url.trim().is_empty()) else {
            continue;
        };
        let Some(hs_token) = service.hs_token.as_deref() else {
            continue;
        };
        let endpoint = crate::appservice::outbound::as_endpoint(
            url,
            &format!(
                "/users/{}",
                crate::directory::encode_component(user_id.as_str())
            ),
        );
        match crate::appservice::outbound::get_json(&ctx.http, &endpoint, hs_token).await {
            Ok(crate::appservice::outbound::AsReply::Ok) => return Ok(Some(true)),
            Ok(crate::appservice::outbound::AsReply::BadStatus { status, body }) => {
                tracing::info!(%user_id, ?status, ?body, "appservice says the user does not exist");
            }
            Err(error) => {
                tracing::warn!(%user_id, %error, "appservice user query failed");
            }
        }
    }
    Ok(asked.then_some(false))
}
