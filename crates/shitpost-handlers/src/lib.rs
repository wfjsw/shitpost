//! Domain business logic: one module per service group.
//!
//! Generated `operations/` route tables end in `ServiceState::handle`, which
//! calls [`dispatch`]. Dispatch is a single `match` over the OpenAPI
//! `operationId` and calls one function per operation.
//!
//! Dispatch is per-binary. Each of the 16 executables has its own route table
//! and its own `match`, covering exactly the operations in its service group.
//! There is no fallthrough to "some other process knows this operation" — an
//! unknown `operationId` in a binary is a 501 from that binary.
//!
//! Merged endpoints (`inviteUser`/`inviteBy3PID`, `getEvents`/`peekEvents`) are
//! already triaged by the generated code before dispatch; each `operationIds`
//! slice dispatch sees is exactly one id.

use bytes::Bytes;
use http::Request as HttpRequest;

use axum::response::Response;
use shitpost_core::{ApiError, Config, GeneratedEndpoint, Result};
use shitpost_data::DatabaseConnection;
use shitpost_data::prelude::ConnectionTrait;
use shitpost_ephemeral::{Cache, Notify, Temp};

pub mod account;
pub mod appservice;
pub mod auth;
pub mod authentication;
pub mod batch_send;
pub mod cluster_gc;
pub mod dehydrated_devices;
pub mod delayed_events;
pub mod directory;
pub mod discovery;
pub mod event_auth;
pub mod experimental_features;
pub mod federation;
pub mod federation_acl;
pub mod federation_media;
pub mod federation_openid;
pub mod federation_outbox;
pub mod federation_policy;
pub mod federation_public_rooms;
pub mod federation_space;
pub mod federation_third_party;
pub mod idp;
pub mod internal;
pub mod keys;
pub mod media;
pub mod membership_projection;
pub mod message;
pub mod metrics;
pub mod moderation;
pub mod profile;
pub mod push;
pub mod region_failover;
pub mod room_events;
pub mod room_membership;
pub mod room_migration;
pub mod rooms;
pub mod sliding_sync;
pub mod sync;
pub mod third_party;
pub mod thread_subscriptions;
pub mod threepid;
pub mod user_migration;
pub mod user_migration_copy;
pub mod visibility;
pub mod voip;

/// What an operation is allowed to see.
///
/// This is the stateless contract applied to the notion of "server context": a
/// handler receives a `Ctx` (and nothing else) and reaches shared durable or
/// temporary state through it. There is no process-local map, because a
/// process-local map is wrong half the time — see `docs/ARCHITECTURE.md`,
/// "Storage tiers".
pub struct Ctx {
    pub config: Box<Config>,
    pub database: DatabaseConnection,
    pub temp: Temp,
    /// Stream wake-up hints (Redis pub/sub → process-local broadcast). A hint
    /// is never authoritative; see `docs/design/scale-100k.md`.
    pub notify: Notify,
    pub cache: Cache,
    /// Outbound HTTP (validation gateways, identity server). Holds the pool
    /// only; no response is cached here.
    pub http: reqwest::Client,
    /// Placement directory; `None` on a single-region deployment.
    pub cluster: Option<std::sync::Arc<shitpost_cluster::Cluster>>,
    /// mTLS client for the internal second hop.
    pub internal: reqwest::Client,
    /// Federation signer, also used for internal session assertions.
    pub signer: Option<std::sync::Arc<dyn shitpost_cluster::signer::FederationSigner>>,
    /// Content-addressed media byte store.
    pub objects: std::sync::Arc<dyn crate::media::store::ObjectStore>,
}

fn internal_client(
    config: &shitpost_core::config::ClusterConfig,
) -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(10));
    if let Some(ca) = &config.peer_ca {
        builder =
            builder.add_root_certificate(reqwest::Certificate::from_pem(&std::fs::read(ca)?)?);
    }
    if let (Some(cert), Some(key)) = (&config.node_cert, &config.node_key) {
        let mut pem = std::fs::read(cert)?;
        pem.extend_from_slice(&std::fs::read(key)?);
        builder = builder.identity(reqwest::Identity::from_pem(&pem)?);
    }
    Ok(builder.build()?)
}

/// Whether this shard is a PostgreSQL hot standby. Workers that use
/// `SELECT FOR UPDATE` should pause until promotion makes it writable.
pub async fn in_recovery(ctx: &Ctx) -> Result<bool> {
    let row = ctx
        .database
        .query_one_raw(shitpost_data::repo::sql_stmt(
            shitpost_data::sea_orm::DatabaseBackend::Postgres,
            "SELECT pg_is_in_recovery()",
            Vec::new(),
        ))
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    Ok(row
        .and_then(|row| row.try_get_by_index::<bool>(0).ok())
        .unwrap_or(false))
}

/// The stream-writer map tokens encode against. Local names are allocated in
/// the directory first, so every region agrees on one id per writer.
pub(crate) async fn stream_instances(ctx: &Ctx) -> Result<shitpost_core::StreamInstances> {
    let mut instances = shitpost_core::StreamInstances::default();
    let Some(cluster) = &ctx.cluster else {
        let rows = shitpost_data::repo::streams::stream_positions::get_all_instances(&ctx.database)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        for (id, name) in rows {
            instances.insert(name, id);
        }
        return Ok(instances);
    };
    let legacy = shitpost_data::repo::streams::stream_positions::get_all_instances(&ctx.database)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    for (id, name) in legacy {
        match cluster.ensure_stream_instance(&name, id as u64).await {
            Ok(directory_id) => {
                if instances.id_for(&name) != Some(directory_id as i64) {
                    shitpost_data::repo::streams::stream_positions::record_instance(
                        &ctx.database,
                        &name,
                        directory_id as i64,
                    )
                    .await
                    .map_err(|error| ApiError::internal_error(error.to_string()))?;
                }
                instances.insert(name, directory_id as i64);
            }
            Err(error) => {
                tracing::warn!(%error, %name, "stream directory unavailable; using SQL writer id");
                instances.insert(name, id);
            }
        }
    }
    let names = shitpost_data::repo::streams::stream_positions::get_instance_names(&ctx.database)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    for name in names {
        match cluster.stream_instance(&name).await {
            Ok(id) => {
                if instances.id_for(&name) != Some(id as i64) {
                    shitpost_data::repo::streams::stream_positions::record_instance(
                        &ctx.database,
                        &name,
                        id as i64,
                    )
                    .await
                    .map_err(|error| ApiError::internal_error(error.to_string()))?;
                }
                instances.insert(name, id as i64);
            }
            Err(error) if instances.id_for(&name).is_some() => {
                tracing::warn!(%error, %name, "stream directory unavailable; using cached SQL writer id");
            }
            Err(error) => {
                let id = shitpost_data::repo::streams::stream_positions::get_id_for_instance(
                    &ctx.database,
                    &name,
                )
                .await
                .map_err(|db_error| {
                    ApiError::internal_error(format!(
                        "stream directory: {error}; SQL instance map: {db_error}"
                    ))
                })?;
                instances.insert(name, id);
            }
        }
    }
    match cluster.directory().list_stream_instances().await {
        Ok(rows) => {
            for (id, name) in rows {
                if instances.id_for(&name) != Some(id as i64) {
                    shitpost_data::repo::streams::stream_positions::record_instance(
                        &ctx.database,
                        &name,
                        id as i64,
                    )
                    .await
                    .map_err(|error| ApiError::internal_error(error.to_string()))?;
                }
                instances.insert(name, id as i64);
            }
        }
        Err(error) => {
            tracing::warn!(%error, "stream instance directory unavailable; using SQL writers");
        }
    }
    Ok(instances)
}

impl Ctx {
    /// Build a context from the process configuration.
    ///
    /// `Temp` and `Cache` connect optionally: an unconfigured store produces a
    /// handle whose operations fail loudly (`Temp`) or miss (`Cache`) rather
    /// than keeping state in process memory.
    pub fn new(
        config: Config,
        database: DatabaseConnection,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Self>> + Send + 'static>>
    {
        Box::pin(async move {
            let temp = Temp::connect(config.redis_url.as_deref()).await?;
            let cache = Cache::connect(config.memcached_url.as_deref()).await?;
            let objects = crate::media::store::from_env(config.media.media_store_path.clone())?;
            // The hint hub is optional exactly like `Temp`: no Redis gives a
            // process-local hub that only hears its own writes, and `/sync` falls
            // back to the plain 500 ms poll.
            let notify = Notify::connect(config.redis_url.as_deref()).await?;
            let cluster = shitpost_cluster::connect_optional(&config.cluster).await?;
            let internal = internal_client(&config.cluster)?;
            let signer = if cluster.is_some() || config.cluster.signer.kind.is_some() {
                Some(
                    shitpost_cluster::signer::build_signer(
                        &config.cluster.signer,
                        config.cluster.node_cert.as_deref(),
                        config.cluster.node_key.as_deref(),
                    )
                    .await?,
                )
            } else {
                None
            };
            Ok(Self {
                objects,
                config: Box::new(config),
                database,
                temp,
                notify,
                cache,
                http: reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(60))
                    .build()
                    .expect("HTTP client"),
                cluster,
                internal,
                signer,
            })
        })
    }

    /// Bind a user to this region. No-op without a cluster.
    pub async fn place_user(&self, user_id: &str) -> Result<()> {
        if let Some(cluster) = &self.cluster {
            cluster
                .place_user(user_id)
                .await
                .map_err(|error| ApiError::internal_error(error.to_string()))?;
        }
        Ok(())
    }

    /// Record a room's placement before it is exposed. No-op without a
    /// cluster.
    pub async fn place_room(&self, room_id: &str) -> Result<()> {
        if let Some(cluster) = &self.cluster {
            cluster
                .place_room_created(room_id)
                .await
                .map_err(|error| ApiError::internal_error(error.to_string()))?;
        }
        Ok(())
    }

    /// Existing placement, or the fallback for a room first seen remotely.
    pub async fn ensure_room(&self, room_id: &str) -> Result<()> {
        if let Some(cluster) = &self.cluster {
            cluster
                .ensure_room(room_id)
                .await
                .map_err(|error| ApiError::internal_error(error.to_string()))?;
        }
        Ok(())
    }
}

/// Hand a generated route to the one function that implements its operation.
///
/// The body is already collected — ruma's `IncomingRequest` types want the
/// whole thing as bytes, and the HTTP edge is where a body limit belongs.
///
/// One arm per operationId in `docs/design/operation-catalog.json`. An
/// operation this binary does not serve falls through to a 501 naming the
/// ids it was asked for.
pub async fn dispatch(
    ctx: &Ctx,
    endpoint: GeneratedEndpoint,
    request: HttpRequest<Bytes>,
) -> Result<Response, ApiError> {
    if let Some(response) = internal::maybe_forward(ctx, &endpoint, &request).await? {
        return Ok(response);
    }
    match endpoint.operation_ids {
        ["deleteDevice"] => account::delete_device(ctx, request).await,
        ["getAccount3PIDs"] => account::get_account_3pids(ctx, request).await,
        ["getTokenOwner"] => account::get_token_owner(ctx, request).await,
        ["getDevices"] => account::get_devices(ctx, request).await,
        ["getDevice"] => account::get_device(ctx, request).await,
        ["getAccountData"] => account::get_account_data(ctx, request).await,
        ["getAccountDataPerRoom"] => account::get_account_data_per_room(ctx, request).await,
        ["post3PIDs"] => account::post_3pids(ctx, request).await,
        ["add3PID"] => account::add_3pid(ctx, request).await,
        ["bind3PID"] => account::bind_3pid(ctx, request).await,
        ["delete3pidFromAccount"] => account::delete_3pid_from_account(ctx, request).await,
        ["requestTokenTo3PIDEmail"] => account::request_token_to_3pid_email(ctx, request).await,
        ["requestTokenTo3PIDMSISDN"] => account::request_token_to_3pid_msisdn(ctx, request).await,
        ["unbind3pidFromAccount"] => account::unbind_3pid_from_account(ctx, request).await,
        ["deactivateAccount"] => account::deactivate_account(ctx, request).await,
        ["changePassword"] => account::change_password(ctx, request).await,
        ["requestTokenToResetPasswordEmail"] => {
            account::request_token_to_reset_password_email(ctx, request).await
        }
        ["requestTokenToResetPasswordMSISDN"] => {
            account::request_token_to_reset_password_msisdn(ctx, request).await
        }
        ["deleteDevices"] => account::delete_devices(ctx, request).await,
        ["updateDevice"] => account::update_device(ctx, request).await,
        ["setAccountData"] => account::set_account_data(ctx, request).await,
        ["setAccountDataPerRoom"] => account::set_account_data_per_room(ctx, request).await,
        ["pingAppservice"] => appservice::ping_appservice(ctx, request).await,
        ["updateAppserviceRoomDirectoryVisibility"] => {
            appservice::update_appservice_room_directory_visibility(ctx, request).await
        }
        ["getAuthMetadata"] => authentication::get_auth_metadata(ctx, request).await,
        ["registrationTokenValidity"] => {
            authentication::registration_token_validity(ctx, request).await
        }
        ["generateLoginToken"] => authentication::generate_login_token(ctx, request).await,
        ["getLoginFlows"] => authentication::get_login_flows(ctx, request).await,
        ["redirectToSSO"] => authentication::redirect_to_sso(ctx, request).await,
        ["redirectToIdP"] => authentication::redirect_to_id_p(ctx, request).await,
        ["checkUsernameAvailability"] => {
            authentication::check_username_availability(ctx, request).await
        }
        ["login"] => authentication::login(ctx, request).await,
        ["logout"] => authentication::logout(ctx, request).await,
        ["logout_all"] => authentication::logout_all(ctx, request).await,
        ["refresh"] => authentication::refresh(ctx, request).await,
        ["register"] => authentication::register(ctx, request).await,
        ["requestTokenToRegisterEmail"] => {
            authentication::request_token_to_register_email(ctx, request).await
        }
        ["requestTokenToRegisterMSISDN"] => {
            authentication::request_token_to_register_msisdn(ctx, request).await
        }
        ["requestOpenIdToken"] => authentication::request_openid_token(ctx, request).await,
        ["getSpaceHierarchy"] => directory::get_space_hierarchy(ctx, request).await,
        ["deleteRoomAlias"] => directory::delete_room_alias(ctx, request).await,
        ["getRoomVisibilityOnDirectory"] => {
            directory::get_room_visibility_on_directory(ctx, request).await
        }
        ["getRoomIdByAlias"] => directory::get_room_id_by_alias(ctx, request).await,
        ["getPublicRooms"] => directory::get_public_rooms(ctx, request).await,
        ["getLocalAliases"] => directory::get_local_aliases(ctx, request).await,
        ["queryPublicRooms"] => directory::query_public_rooms(ctx, request).await,
        ["search"] => directory::search(ctx, request).await,
        ["searchUserDirectory"] => directory::search_user_directory(ctx, request).await,
        ["setRoomVisibilityOnDirectory"] => {
            directory::set_room_visibility_on_directory(ctx, request).await
        }
        ["setRoomAlias"] => directory::set_room_alias(ctx, request).await,
        ["getVersions"] => discovery::get_versions(ctx, request).await,
        ["getWellknown"] => discovery::get_wellknown(ctx, request).await,
        ["getWellknownPolicy"] => discovery::get_wellknown_policy(ctx, request).await,
        ["getCapabilities"] => discovery::get_capabilities(ctx, request).await,
        ["deleteRoomKeys"] => keys::delete_room_keys(ctx, request).await,
        ["deleteRoomKeysByRoomId"] => keys::delete_room_keys_by_room_id(ctx, request).await,
        ["deleteRoomKeyBySessionId"] => keys::delete_room_key_by_session_id(ctx, request).await,
        ["deleteRoomKeysVersion"] => keys::delete_room_keys_version(ctx, request).await,
        ["getKeysChanges"] => keys::get_keys_changes(ctx, request).await,
        ["getRoomKeys"] => keys::get_room_keys(ctx, request).await,
        ["getRoomKeysByRoomId"] => keys::get_room_keys_by_room_id(ctx, request).await,
        ["getRoomKeyBySessionId"] => keys::get_room_key_by_session_id(ctx, request).await,
        ["getRoomKeysVersionCurrent"] => keys::get_room_keys_version_current(ctx, request).await,
        ["getRoomKeysVersion"] => keys::get_room_keys_version(ctx, request).await,
        ["claimKeys"] => keys::claim_keys(ctx, request).await,
        ["uploadCrossSigningKeys"] => keys::upload_cross_signing_keys(ctx, request).await,
        ["queryKeys"] => keys::query_keys(ctx, request).await,
        ["uploadCrossSigningSignatures"] => {
            keys::upload_cross_signing_signatures(ctx, request).await
        }
        ["uploadKeys"] => keys::upload_keys(ctx, request).await,
        ["postRoomKeysVersion"] => keys::post_room_keys_version(ctx, request).await,
        ["putRoomKeys"] => keys::put_room_keys(ctx, request).await,
        ["putRoomKeysByRoomId"] => keys::put_room_keys_by_room_id(ctx, request).await,
        ["putRoomKeyBySessionId"] => keys::put_room_key_by_session_id(ctx, request).await,
        ["putRoomKeysVersion"] => keys::put_room_keys_version(ctx, request).await,
        ["getConfigAuthed"] => media::get_config_authed(ctx, request).await,
        ["getContentAuthed"] => media::get_content_authed(ctx, request).await,
        ["getContentOverrideNameAuthed"] => {
            media::get_content_override_name_authed(ctx, request).await
        }
        ["getUrlPreviewAuthed"] => media::get_url_preview_authed(ctx, request).await,
        ["getContentThumbnailAuthed"] => media::get_content_thumbnail_authed(ctx, request).await,
        ["createContent"] => media::create_content(ctx, request).await,
        ["getConfig"] => media::get_config(ctx, request).await,
        ["getContent"] => media::get_content(ctx, request).await,
        ["getContentOverrideName"] => media::get_content_override_name(ctx, request).await,
        ["getUrlPreview"] => media::get_url_preview(ctx, request).await,
        ["getContentThumbnail"] => media::get_content_thumbnail(ctx, request).await,
        ["uploadContent"] => media::upload_content(ctx, request).await,
        ["uploadContentToMXC"] => media::upload_content_to_mxc(ctx, request).await,
        ["getWellknownSupport"] => moderation::get_wellknown_support(ctx, request).await,
        ["getAdminLockUser"] => moderation::get_admin_lock_user(ctx, request).await,
        ["getAdminSuspendUser"] => moderation::get_admin_suspend_user(ctx, request).await,
        ["setAdminLockUser"] => moderation::set_admin_lock_user(ctx, request).await,
        ["setAdminSuspendUser"] => moderation::set_admin_suspend_user(ctx, request).await,
        ["getWhoIs"] => moderation::get_who_is(ctx, request).await,
        ["reportRoom"] => moderation::report_room(ctx, request).await,
        ["reportEvent"] => moderation::report_event(ctx, request).await,
        ["reportUser"] => moderation::report_user(ctx, request).await,
        ["deleteProfileField"] => profile::delete_profile_field(ctx, request).await,
        ["getUserProfile"] => profile::get_user_profile(ctx, request).await,
        ["getProfileField"] => profile::get_profile_field(ctx, request).await,
        ["setProfileField"] => profile::set_profile_field(ctx, request).await,
        ["deletePushRule"] => push::delete_push_rule(ctx, request).await,
        ["getPushers"] => push::get_pushers(ctx, request).await,
        ["getPushRules"] => push::get_push_rules(ctx, request).await,
        ["getPushRulesGlobal"] => push::get_push_rules_global(ctx, request).await,
        ["getPushRule"] => push::get_push_rule(ctx, request).await,
        ["getPushRuleActions"] => push::get_push_rule_actions(ctx, request).await,
        ["isPushRuleEnabled"] => push::is_push_rule_enabled(ctx, request).await,
        ["postPusher"] => push::post_pusher(ctx, request).await,
        ["setPushRule"] => push::set_push_rule(ctx, request).await,
        ["setPushRuleActions"] => push::set_push_rule_actions(ctx, request).await,
        ["setPushRuleEnabled"] => push::set_push_rule_enabled(ctx, request).await,
        ["getRelatingEvents"] => room_events::get_relating_events(ctx, request).await,
        ["getRelatingEventsWithRelType"] => {
            room_events::get_relating_events_with_rel_type(ctx, request).await
        }
        ["getRelatingEventsWithRelTypeAndEventType"] => {
            room_events::get_relating_events_with_rel_type_and_event_type(ctx, request).await
        }
        ["getThreadRoots"] => room_events::get_thread_roots(ctx, request).await,
        ["getEventByTimestamp"] => room_events::get_event_by_timestamp(ctx, request).await,
        ["deleteRoomTag"] => room_events::delete_room_tag(ctx, request).await,
        ["getEventContext"] => room_events::get_event_context(ctx, request).await,
        ["roomInitialSync"] => room_events::room_initial_sync(ctx, request).await,
        ["getRoomEvents"] => room_events::get_room_events(ctx, request).await,
        ["getRoomTags"] => room_events::get_room_tags(ctx, request).await,
        ["redactEvent"] => room_events::redact_event(ctx, request).await,
        ["sendMessage"] => room_events::send_message(ctx, request).await,
        ["setRoomTag"] => room_events::set_room_tag(ctx, request).await,
        ["getMutualRooms"] => room_membership::get_mutual_rooms(ctx, request).await,
        ["getJoinedRooms"] => room_membership::get_joined_rooms(ctx, request).await,
        ["joinRoom"] => room_membership::join_room(ctx, request).await,
        ["knockRoom"] => room_membership::knock_room(ctx, request).await,
        ["ban"] => room_membership::ban(ctx, request).await,
        ["forgetRoom"] => room_membership::forget_room(ctx, request).await,
        ["inviteUser"] => room_membership::invite_user(ctx, request).await,
        ["inviteBy3PID"] => room_membership::invite_by_3pid(ctx, request).await,
        ["joinRoomById"] => room_membership::join_room_by_id(ctx, request).await,
        ["kick"] => room_membership::kick(ctx, request).await,
        ["leaveRoom"] => room_membership::leave_room(ctx, request).await,
        ["unban"] => room_membership::unban(ctx, request).await,
        ["getRoomSummary"] => rooms::get_room_summary(ctx, request).await,
        ["getOneRoomEvent"] => rooms::get_one_room_event(ctx, request).await,
        ["getJoinedMembersByRoom"] => rooms::get_joined_members_by_room(ctx, request).await,
        ["getMembersByRoom"] => rooms::get_members_by_room(ctx, request).await,
        ["getRoomState"] => rooms::get_room_state(ctx, request).await,
        ["getRoomStateWithKey"] => rooms::get_room_state_with_key(ctx, request).await,
        ["createRoom"] => rooms::create_room(ctx, request).await,
        ["upgradeRoom"] => rooms::upgrade_room(ctx, request).await,
        ["setRoomStateWithKey"] => rooms::set_room_state_with_key(ctx, request).await,
        ["getEvents"] => sync::get_events(ctx, request).await,
        ["peekEvents"] => sync::peek_events(ctx, request).await,
        ["getOneEvent"] => sync::get_one_event(ctx, request).await,
        ["initialSync"] => sync::initial_sync(ctx, request).await,
        ["getNotifications"] => sync::get_notifications(ctx, request).await,
        ["getPresence"] => sync::get_presence(ctx, request).await,
        ["sync"] => sync::sync(ctx, request).await,
        ["getFilter"] => sync::get_filter(ctx, request).await,
        ["setReadMarker"] => sync::set_read_marker(ctx, request).await,
        ["postReceipt"] => sync::post_receipt(ctx, request).await,
        ["defineFilter"] => sync::define_filter(ctx, request).await,
        ["setPresence"] => sync::set_presence(ctx, request).await,
        ["setTyping"] => sync::set_typing(ctx, request).await,
        ["sendToDevice"] => sync::send_to_device(ctx, request).await,
        ["queryLocationByAlias"] => third_party::query_location_by_alias(ctx, request).await,
        ["queryLocationByProtocol"] => third_party::query_location_by_protocol(ctx, request).await,
        ["getProtocols"] => third_party::get_protocols(ctx, request).await,
        ["getProtocolMetadata"] => third_party::get_protocol_metadata(ctx, request).await,
        ["queryUserByID"] => third_party::query_user_by_id(ctx, request).await,
        ["queryUserByProtocol"] => third_party::query_user_by_protocol(ctx, request).await,
        ["getTurnServer"] => voip::get_turn_server(ctx, request).await,
        _ => Err(ApiError::not_implemented(endpoint.operation_ids)),
    }
}
