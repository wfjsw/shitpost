//! `third-party` service group. One function per operationId.
//!
//! Synapse cut: `rest/client/thirdparty.py` (servlet) ->
//! `handlers/appservice.py` (`query_3pe` / `get_3pe_protocols`) ->
//! `appservice/api.py` (the HS -> AS HTTP API). Synapse's CS operations hold
//! no protocol logic of their own. Protocols come from the AS registry
//! (`application_services.protocols`, the SQL mirror of Synapse's YAML
//! `protocols:` list) plus the generic built-in schemas below. An AS
//! declaration takes precedence over the built-in of the same name; metadata
//! is fetched from every declaring application service.
//!
//! Synapse semantics carried here:
//!
//! * an unreachable or misbehaving AS is never a client-visible error —
//!   `query_3pe` collects `[]` and `get_3pe_protocol` yields `None`
//!   (`appservice/api.py` swallows every exception);
//! * `getProtocolMetadata` answers `404 M_NOT_FOUND "Unknown protocol"` when
//!   no registered AS both declares the protocol and answers — Synapse drops
//!   the map key when every metadata fetch fails, and the servlet 404s;
//! * protocol metadata instances are stamped
//!   `instance_id = "{as_id}|{network_id}"` (`ThirdPartyInstanceID.to_string`)
//!   and merged across ASes: the first AS's fields win, `instances` lists
//!   concatenate (`_merge_instances`);
//! * result lists are validated per entry (`_is_valid_3pe_result`: the kind's
//!   identifier field, `protocol` and `fields` present) and invalid entries
//!   are dropped rather than forwarded;
//! * every operation is `get_user_by_req(request, allow_guest=True)` — see
//!   the auth cut at the bottom.
//!
//! Two spots where a port is tempted to diverge, and where this one does not:
//!
//! * REVERSE LOOKUPS. Synapse's `/thirdparty/user` and `/thirdparty/location`
//!   (no `{protocol}`) pass `protocol=None` into `query_3pe`, whose
//!   `is_interested_in_protocol` filter (`protocol in self.protocols`) matches
//!   no AS — no AS request is ever made (`appservice/api.py` would not even
//!   spell the URL: `urllib.parse.quote(None)`) and the empty result is the
//!   servlet's 404 `M_NOT_FOUND`. The application-service API does define
//!   protocol-less `/_matrix/app/v1/thirdparty/{user,location}` endpoints, but
//!   Synapse's client never calls them; "Synapse wins" pins this port to the
//!   same degenerate answer.
//! * HTTPS AS URLS. Synapse's `SimpleHttpClient` speaks TLS and plain
//!   `http://`. Calls go through `ctx.http` (reqwest with rustls), so both
//!   schemes are spoken. Schemes Synapse's client cannot fetch either
//!   (`ftp://`, junk) stay silent per-AS, exactly as Synapse's
//!   `except Exception` does.
//!
//! Two smaller divergences in paths where Synapse is degenerate:
//!
//! * Synapse's `get_3pe_protocol` returns `{}` for a URL-less AS and
//!   `_merge_instances` then KeyErrors on `instances`; here such an AS
//!   contributes nothing. Failed metadata fetches are also not memoised
//!   (Synapse's `ResponseCache` pins them for an hour); successes are, for
//!   the same hour, in memcached.
//!
//! Everything Synapse reads from process state is read from SQL here: the AS
//! registry is `repo::appservice`, and the per-(AS, protocol) metadata cache
//! is `shitpost-ephemeral::Cache` (Synapse's `ResponseCache` on
//! `ApplicationServiceApi`). Nothing is remembered in the handler.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use axum::response::Response;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode};
use ruma::{
    api::{
        IncomingRequestExt, OutgoingResponseExt,
        client::thirdparty::{
            get_location_for_protocol, get_location_for_room_alias, get_protocol, get_protocols,
            get_user_for_protocol, get_user_for_user_id,
        },
        error::ErrorKind,
    },
    thirdparty::{
        FieldTypeInit, Location, Protocol, ProtocolInit, ProtocolInstance, ProtocolInstanceInit,
        User,
    },
};
use shitpost_core::{ApiError, Result, types::ApplicationService};
use shitpost_data::repo::appservice as appservice_repo;
use tracing::{debug, warn};

use crate::Ctx;
use crate::auth::login as credentials;

/// Synapse `ThirdPartyEntityKind.USER` / `.LOCATION` (`api/constants.py`).
const KIND_USER: &str = "user";
const KIND_LOCATION: &str = "location";

/// Synapse `APP_SERVICE_PREFIX` (`appservice/api.py`).
const APP_SERVICE_PREFIX: &str = "/_matrix/app/v1";

/// Synapse `ResponseCache(timeout=hours(1))` on `as_protocol_meta`.
const PROTOCOL_META_TTL: Duration = Duration::from_secs(60 * 60);

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/thirdparty/location` — queryLocationByAlias
///
/// Reverse lookup: Matrix room alias -> third-party locations. Synapse
/// `ThirdPartyLocationServlet` without the protocol capture: `query_3pe` gets
/// `protocol=None`, which matches no AS, so the empty answer is a 404 without
/// any AS request (see the module doc).
pub async fn query_location_by_alias(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    require_caller(ctx, &request).await?;
    let (parts, body) = request.into_parts();
    let request = get_location_for_room_alias::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    // Synapse forwards the raw query args as the AS's `fields`; this endpoint
    // takes exactly one, `alias`.
    let mut fields = BTreeMap::new();
    fields.insert("alias".to_owned(), request.alias.to_string());
    let results = query_3pe(ctx, KIND_LOCATION, None, &fields).await?;
    let locations: Vec<Location> = results.into_iter().filter_map(parse_location).collect();
    if locations.is_empty() {
        return Err(ApiError::not_found("No third party locations found"));
    }
    let response = get_location_for_room_alias::v3::Response::new(locations);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `GET /_matrix/client/v3/thirdparty/location/{protocol}` — queryLocationByProtocol
///
/// Forward lookup: third-party location fields -> Matrix portal rooms.
pub async fn query_location_by_protocol(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    require_caller(ctx, &request).await?;
    let protocol_arg = path_arg(&request)?;
    let (parts, body) = request.into_parts();
    let request = get_location_for_protocol::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[protocol_arg.as_str()],
    )?;
    let results = query_3pe(ctx, KIND_LOCATION, Some(&request.protocol), &request.fields).await?;
    let locations: Vec<Location> = results.into_iter().filter_map(parse_location).collect();
    if locations.is_empty() {
        return Err(ApiError::not_found("No third party locations found"));
    }
    let response = get_location_for_protocol::v3::Response::new(locations);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `GET /_matrix/client/v3/thirdparty/protocols` — getProtocols
///
/// Every built-in protocol and every protocol a registered AS declares, with
/// AS metadata taking precedence over a built-in of the same name.
pub async fn get_protocols(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    require_caller(ctx, &request).await?;
    let (parts, body) = request.into_parts();
    let _request = get_protocols::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    let response = get_protocols::v3::Response::new(get_3pe_protocols(ctx, None).await?);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `GET /_matrix/client/v3/thirdparty/protocol/{protocol}` — getProtocolMetadata
///
/// One protocol's metadata, or `404 M_NOT_FOUND "Unknown protocol"` when it
/// is neither built in nor answered by a registered AS which declares it
/// (Synapse's `{"error": "Unknown protocol"}` with the spec's errcode).
pub async fn get_protocol_metadata(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    require_caller(ctx, &request).await?;
    let protocol_arg = path_arg(&request)?;
    let (parts, body) = request.into_parts();
    let _request = get_protocol::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[protocol_arg.as_str()],
    )?;
    let protocols = get_3pe_protocols(ctx, Some(&protocol_arg)).await?;
    let Some(metadata) = protocols.into_iter().next().map(|(_, metadata)| metadata) else {
        return Err(ApiError::not_found("Unknown protocol"));
    };
    let response = get_protocol::v3::Response::new(metadata);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `GET /_matrix/client/v3/thirdparty/user` — queryUserByID
///
/// Reverse lookup: Matrix user ID -> third-party users. Same `protocol=None`
/// cut as [`query_location_by_alias`] — the empty answer is a 404.
pub async fn query_user_by_id(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    require_caller(ctx, &request).await?;
    let (parts, body) = request.into_parts();
    let request = get_user_for_user_id::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    let mut fields = BTreeMap::new();
    fields.insert("userid".to_owned(), request.userid.to_string());
    let results = query_3pe(ctx, KIND_USER, None, &fields).await?;
    let users: Vec<User> = results.into_iter().filter_map(parse_user).collect();
    if users.is_empty() {
        return Err(ApiError::not_found("No third party users found"));
    }
    let response = get_user_for_user_id::v3::Response::new(users);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `GET /_matrix/client/v3/thirdparty/user/{protocol}` — queryUserByProtocol
///
/// Forward lookup: third-party user fields -> Matrix user IDs.
pub async fn query_user_by_protocol(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    require_caller(ctx, &request).await?;
    let protocol_arg = path_arg(&request)?;
    let (parts, body) = request.into_parts();
    let request = get_user_for_protocol::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[protocol_arg.as_str()],
    )?;
    let results = query_3pe(ctx, KIND_USER, Some(&request.protocol), &request.fields).await?;
    let users: Vec<User> = results.into_iter().filter_map(parse_user).collect();
    if users.is_empty() {
        return Err(ApiError::not_found("No third party users found"));
    }
    let response = get_user_for_protocol::v3::Response::new(users);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

// ---------------------------------------------------------------------------
// Built-in protocol data — offline defaults when no AS declares a protocol
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum BuiltinFormat {
    Irc,
    Slack,
    Gitter,
    Discord,
}

struct BuiltinProtocol {
    name: &'static str,
    format: BuiltinFormat,
    metadata: Protocol,
}

/// Generic protocol schemas and Matrix ID conventions for bridges which do
/// not need to be contacted to canonicalise an already fully-qualified ID.
/// An AS declaration for the same protocol always takes precedence.
fn builtin_protocols() -> [BuiltinProtocol; 4] {
    fn metadata(
        user_fields: &[&str],
        location_fields: &[&str],
        field_types: &[(&str, &str, &str)],
        instances: Vec<ProtocolInstance>,
    ) -> Protocol {
        ProtocolInit {
            user_fields: user_fields
                .iter()
                .map(|field| (*field).to_owned())
                .collect(),
            location_fields: location_fields
                .iter()
                .map(|field| (*field).to_owned())
                .collect(),
            icon: String::new(),
            field_types: field_types
                .iter()
                .map(|(name, regexp, placeholder)| {
                    (
                        (*name).to_owned(),
                        FieldTypeInit {
                            regexp: (*regexp).to_owned(),
                            placeholder: (*placeholder).to_owned(),
                        }
                        .into(),
                    )
                })
                .collect(),
            instances,
        }
        .into()
    }

    let mut gitter = ProtocolInstance::from(ProtocolInstanceInit {
        desc: "Gitter".to_owned(),
        fields: BTreeMap::new(),
        network_id: "gitter".to_owned(),
    });
    gitter.instance_id = Some("gitter|gitter".to_owned());

    [
        BuiltinProtocol {
            name: "irc",
            format: BuiltinFormat::Irc,
            metadata: metadata(
                &["domain", "nick"],
                &["domain", "channel"],
                &[
                    ("domain", r"[a-z0-9-_]+(\.[a-z0-9-_]+)*", "irc.example.org"),
                    ("nick", r"[^#\s]+", "SomeNick"),
                    ("channel", r"#[^\s]+", "#channel"),
                ],
                Vec::new(),
            ),
        },
        BuiltinProtocol {
            name: "slack",
            format: BuiltinFormat::Slack,
            metadata: metadata(
                &["team_domain", "user_id"],
                &["team_domain", "channel"],
                &[
                    (
                        "team_domain",
                        r"[a-z0-9][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)*",
                        "example.slack.com",
                    ),
                    ("user_id", r"[A-Za-z0-9]+", "U12345678"),
                    ("channel", r"#?[a-z0-9][a-z0-9_-]*", "#general"),
                ],
                Vec::new(),
            ),
        },
        BuiltinProtocol {
            name: "gitter",
            format: BuiltinFormat::Gitter,
            metadata: metadata(
                &["username"],
                &["room"],
                &[
                    ("username", r"@?[a-zA-Z0-9-]+", "@username"),
                    ("room", r"[a-zA-Z0-9-]+(/[^\s]+)", "my-org/chat"),
                ],
                vec![gitter],
            ),
        },
        BuiltinProtocol {
            name: "discord",
            format: BuiltinFormat::Discord,
            metadata: metadata(
                &["user_id"],
                &["guild_id", "channel_id"],
                &[
                    ("user_id", r"[0-9]+", "123456789012345678"),
                    ("guild_id", r"[0-9]+", "123456789012345678"),
                    ("channel_id", r"[0-9]+", "123456789012345678"),
                ],
                Vec::new(),
            ),
        },
    ]
}

/// Select and copy just the fields which identify one built-in entity. Empty
/// values do not identify anything and produce the same empty result as an AS.
fn builtin_fields(
    fields: &BTreeMap<String, String>,
    names: &[&str],
) -> Option<BTreeMap<String, String>> {
    let mut selected = BTreeMap::new();
    for name in names {
        let value = fields.get(*name)?;
        if value.is_empty() {
            return None;
        }
        selected.insert((*name).to_owned(), value.clone());
    }
    Some(selected)
}

impl BuiltinProtocol {
    /// Canonicalise a third-party entity into the conventional Matrix ID for
    /// its protocol. `None` is an empty lookup, not a server error.
    fn lookup(
        &self,
        kind: &str,
        fields: &BTreeMap<String, String>,
        server_name: &str,
    ) -> Option<serde_json::Value> {
        match (self.format, kind) {
            (BuiltinFormat::Irc, KIND_USER) => {
                let mut fields = builtin_fields(fields, &["domain", "nick"])?;
                let domain = fields["domain"].to_ascii_lowercase();
                let nick = fields["nick"].to_ascii_lowercase();
                fields.insert("domain".to_owned(), domain.clone());
                fields.insert("nick".to_owned(), nick.clone());
                let userid = format!("@{domain}_{nick}:{server_name}").try_into().ok()?;
                serde_json::to_value(User::new(userid, self.name.to_owned(), fields)).ok()
            }
            (BuiltinFormat::Irc, KIND_LOCATION) => {
                let mut fields = builtin_fields(fields, &["domain", "channel"])?;
                let domain = fields["domain"].to_ascii_lowercase();
                let channel = fields["channel"].to_ascii_lowercase();
                fields.insert("domain".to_owned(), domain.clone());
                fields.insert("channel".to_owned(), channel.clone());
                let alias = format!("#irc_{domain}_{channel}:{server_name}")
                    .try_into()
                    .ok()?;
                serde_json::to_value(Location::new(alias, self.name.to_owned(), fields)).ok()
            }
            (BuiltinFormat::Slack, KIND_USER) => {
                let mut fields = builtin_fields(fields, &["team_domain", "user_id"])?;
                let team = fields["team_domain"].to_ascii_lowercase();
                let user_id = fields["user_id"].to_ascii_uppercase();
                fields.insert("team_domain".to_owned(), team.clone());
                fields.insert("user_id".to_owned(), user_id.clone());
                let userid = format!("@slack_{team}_{user_id}:{server_name}")
                    .try_into()
                    .ok()?;
                serde_json::to_value(User::new(userid, self.name.to_owned(), fields)).ok()
            }
            (BuiltinFormat::Slack, KIND_LOCATION) => {
                let mut fields = builtin_fields(fields, &["team_domain", "channel"])?;
                let team = fields["team_domain"].to_ascii_lowercase();
                let channel = fields["channel"]
                    .strip_prefix('#')
                    .unwrap_or(&fields["channel"])
                    .to_ascii_lowercase();
                if channel.is_empty() {
                    return None;
                }
                fields.insert("team_domain".to_owned(), team.clone());
                fields.insert("channel".to_owned(), channel.clone());
                let alias = format!("#slack_{team}_{channel}:{server_name}")
                    .try_into()
                    .ok()?;
                serde_json::to_value(Location::new(alias, self.name.to_owned(), fields)).ok()
            }
            (BuiltinFormat::Gitter, KIND_USER) => {
                let mut fields = builtin_fields(fields, &["username"])?;
                let username = fields["username"]
                    .strip_prefix('@')
                    .unwrap_or(&fields["username"])
                    .to_ascii_lowercase();
                if username.is_empty() {
                    return None;
                }
                fields.insert("username".to_owned(), username.clone());
                let userid = format!("@_gitter_{username}:{server_name}")
                    .try_into()
                    .ok()?;
                serde_json::to_value(User::new(userid, self.name.to_owned(), fields)).ok()
            }
            (BuiltinFormat::Gitter, KIND_LOCATION) => {
                let mut fields = builtin_fields(fields, &["room"])?;
                let room = fields["room"].to_ascii_lowercase();
                fields.insert("room".to_owned(), room.clone());
                let alias = format!("#gitter_{}:{server_name}", room.replacen('/', "=2F", 1))
                    .try_into()
                    .ok()?;
                serde_json::to_value(Location::new(alias, self.name.to_owned(), fields)).ok()
            }
            (BuiltinFormat::Discord, KIND_USER) => {
                let fields = builtin_fields(fields, &["user_id"])?;
                let userid = format!("@_discord_{}:{server_name}", fields["user_id"])
                    .try_into()
                    .ok()?;
                serde_json::to_value(User::new(userid, self.name.to_owned(), fields)).ok()
            }
            (BuiltinFormat::Discord, KIND_LOCATION) => {
                let fields = builtin_fields(fields, &["guild_id", "channel_id"])?;
                let alias = format!(
                    "#_discord_{}_{}:{server_name}",
                    fields["guild_id"], fields["channel_id"]
                )
                .try_into()
                .ok()?;
                serde_json::to_value(Location::new(alias, self.name.to_owned(), fields)).ok()
            }
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// 3PE core — Synapse handlers/appservice.py
// ---------------------------------------------------------------------------

/// Synapse `ApplicationServicesHandler.query_3pe`.
///
/// `protocol: None` is the reverse-lookup direction: Synapse's
/// `_get_services_for_3pn(None)` runs every AS through
/// `is_interested_in_protocol(None)` (`None in self.protocols`), which
/// matches none of them, so the answer is `[]` before any network — see the
/// module doc. Otherwise the failures are per-AS and silent
/// (`appservice/api.py`'s `except Exception`) and the results concatenate in
/// registry order. An AS URL this seam cannot attempt (`ftp://`, junk) is a
/// silent per-AS miss, like any other failed fetch.
async fn query_3pe(
    ctx: &Ctx,
    kind: &str,
    protocol: Option<&str>,
    fields: &BTreeMap<String, String>,
) -> Result<Vec<serde_json::Value>> {
    let Some(protocol) = protocol else {
        return Ok(Vec::new());
    };
    let services = appservice_repo::list_app_services(&ctx.database)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let interested: Vec<&ApplicationService> = services
        .iter()
        .filter(|service| appservice_repo::is_interested_in_protocol(service, protocol))
        .collect();

    // No AS declaration means no network access is needed for a built-in.
    // Once an AS declares the protocol its answer (including an empty or
    // failed one) is authoritative; never append a synthetic duplicate.
    if interested.is_empty() {
        let result = builtin_protocols()
            .into_iter()
            .find(|builtin| builtin.name == protocol)
            .and_then(|builtin| builtin.lookup(kind, fields, ctx.config.server_name.as_str()));
        return Ok(result.into_iter().collect());
    }

    // Start every request before awaiting any: Synapse's `DeferredList`
    // fan-out.
    let responses = futures_util::future::join_all(interested.iter().map(|service| {
        let path = format!(
            "{APP_SERVICE_PREFIX}/thirdparty/{kind}/{}",
            encode_path_segment(protocol)
        );
        let query = encode_query(fields);
        async move { as_get_json(ctx, service, &path, query).await }
    }))
    .await;

    let mut results = Vec::new();
    for (service, response) in interested.into_iter().zip(responses) {
        let Some(response) = response else {
            continue;
        };
        // Synapse `_is_valid_3pe_result` on every entry of the returned list.
        let Some(entries) = response.as_array() else {
            warn!(as_id = %service.id, %kind, "application service returned a non-list 3PE result");
            continue;
        };
        let required = if kind == KIND_USER { "userid" } else { "alias" };
        for entry in entries {
            if !is_valid_3pe_result(entry, required) {
                warn!(as_id = %service.id, %kind, "application service returned an invalid 3PE result");
                continue;
            }
            results.push(entry.clone());
        }
    }
    Ok(results)
}

/// Synapse `ApplicationServicesHandler.get_3pe_protocols`.
///
/// Protocol names come from the AS registry (config-defined) and the built-in
/// schemas. Metadata comes from the ASes themselves and is merged per protocol
/// (`_merge_instances`); declaring an AS suppresses the built-in fallback.
async fn get_3pe_protocols(
    ctx: &Ctx,
    only_protocol: Option<&str>,
) -> Result<BTreeMap<String, Protocol>> {
    let services = appservice_repo::list_app_services(&ctx.database)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;

    let mut by_protocol: BTreeMap<String, Vec<Protocol>> = BTreeMap::new();
    let mut as_declared = BTreeSet::new();
    for service in &services {
        let Some(names) = service
            .protocols
            .as_ref()
            .and_then(|protocols| protocols.as_array())
        else {
            continue;
        };
        for name in names {
            let Some(name) = name.as_str() else {
                continue;
            };
            if only_protocol.is_some_and(|only| only != name) {
                continue;
            }
            as_declared.insert(name.to_owned());
            // A URL-less AS contributes nothing (module doc).
            if let Some(info) = as_get_3pe_protocol(ctx, service, name).await {
                by_protocol.entry(name.to_owned()).or_default().push(info);
            }
        }
    }

    let mut protocols: BTreeMap<String, Protocol> = by_protocol
        .into_iter()
        .filter_map(|(name, infos)| merge_protocol_infos(infos).map(|merged| (name, merged)))
        .collect();
    for builtin in builtin_protocols() {
        if only_protocol.is_some_and(|only| only != builtin.name) {
            continue;
        }
        // Registration, not metadata reachability, determines precedence: a
        // declared but unavailable AS must not silently reveal the built-in.
        if !as_declared.contains(builtin.name) {
            protocols.insert(builtin.name.to_owned(), builtin.metadata);
        }
    }
    Ok(protocols)
}

/// Synapse `_merge_instances`: the first AS's fields win, every AS's
/// `instances` list is concatenated. `None` means every fetch failed and the
/// protocol is dropped, exactly as Synapse's `if protocols[p]`.
fn merge_protocol_infos(infos: Vec<Protocol>) -> Option<Protocol> {
    let mut infos = infos.into_iter();
    let mut merged = infos.next()?;
    for info in infos {
        merged.instances.extend(info.instances);
    }
    Some(merged)
}

// ---------------------------------------------------------------------------
// AS API — Synapse appservice/api.py
// ---------------------------------------------------------------------------

/// Synapse `ApplicationServiceApi.get_3pe_protocol`: metadata for one
/// protocol from one AS, memoised for an hour per `(as_id, protocol)`
/// (`protocol_meta_cache`), with each instance stamped with the
/// `instance_id` the client uses as `third_party_instance_id`.
async fn as_get_3pe_protocol(
    ctx: &Ctx,
    service: &ApplicationService,
    protocol: &str,
) -> Option<Protocol> {
    let cache_key = format!("{}|{protocol}", service.id);
    if let Some(hit) = ctx
        .cache
        .get::<Protocol>("as_protocol_meta", &cache_key)
        .await
    {
        return Some(hit);
    }
    // Synapse returns `{}` for a URL-less AS here; that value poisons the
    // merge, so a URL-less AS simply contributes nothing (module doc).
    service.url.as_deref()?;
    let path = format!(
        "{APP_SERVICE_PREFIX}/thirdparty/protocol/{}",
        encode_path_segment(protocol)
    );
    let info = as_get_json(ctx, service, &path, String::new()).await?;
    if !is_valid_3pe_metadata(&info) {
        warn!(as_id = %service.id, protocol, "application service returned invalid 3PE metadata");
        return None;
    }
    let metadata = parse_protocol_metadata(&service.id, &info)?;
    if let Err(error) = ctx
        .cache
        .set(
            "as_protocol_meta",
            &cache_key,
            &metadata,
            Some(PROTOCOL_META_TTL),
        )
        .await
    {
        // A cache write failure is not a lookup failure: the answer is still
        // correct for this request, just re-fetched next time.
        debug!(%error, protocol, "cannot memoise 3PE protocol metadata");
    }
    Some(metadata)
}

/// Synapse `_is_valid_3pe_metadata`: `instances` present and a list.
fn is_valid_3pe_metadata(info: &serde_json::Value) -> bool {
    info.get("instances").is_some_and(|i| i.is_array())
}

/// Synapse `_is_valid_3pe_result`: a dict whose kind identifier (`alias` /
/// `userid`) and `protocol` are strings and whose `fields` is a dict.
fn is_valid_3pe_result(result: &serde_json::Value, identifier_field: &str) -> bool {
    let Some(object) = result.as_object() else {
        return false;
    };
    let string = |key: &str| object.get(key).is_some_and(|v| v.as_str().is_some());
    string(identifier_field)
        && string("protocol")
        && object.get("fields").is_some_and(|v| v.is_object())
}

/// One AS's protocol metadata into the CS type.
///
/// Synapse forwards the AS's JSON unchanged (beyond the `instance_id`
/// stamp); ruma's `Protocol` is the spec's shape and is stricter, so fields
/// the spec leaves optional are filled with empty values rather than
/// dropping the metadata. Metadata that cannot be represented is dropped,
/// like an invalid lookup result.
fn parse_protocol_metadata(service_id: &str, info: &serde_json::Value) -> Option<Protocol> {
    let mut normalized = info.clone();
    let object = normalized.as_object_mut()?;
    for (key, empty) in [
        ("user_fields", serde_json::json!([])),
        ("location_fields", serde_json::json!([])),
        ("field_types", serde_json::json!({})),
        ("icon", serde_json::json!("")),
    ] {
        object.entry(key).or_insert(empty);
    }
    // Stamp `instance_id` the way `get_3pe_protocol` does — only for
    // instances that name a network.
    if let Some(instances) = object.get_mut("instances").and_then(|i| i.as_array_mut()) {
        for instance in instances {
            let Some(instance) = instance.as_object_mut() else {
                continue;
            };
            instance
                .entry("desc")
                .or_insert_with(|| serde_json::json!(""));
            instance
                .entry("fields")
                .or_insert_with(|| serde_json::json!({}));
            instance
                .entry("network_id")
                .or_insert_with(|| serde_json::json!(""));
            if let Some(network_id) = instance.get("network_id").and_then(|n| n.as_str()) {
                let instance_id = format!("{service_id}|{network_id}");
                instance.insert("instance_id".to_owned(), instance_id.into());
            }
        }
    }
    match serde_json::from_value::<Protocol>(normalized) {
        Ok(protocol) => Some(protocol),
        Err(error) => {
            warn!(%error, service_id, "3PE protocol metadata is not a Protocol object");
            None
        }
    }
}

/// A validated lookup result into the CS location type.
fn parse_location(result: serde_json::Value) -> Option<Location> {
    match serde_json::from_value::<Location>(result) {
        Ok(location) => Some(location),
        Err(error) => {
            warn!(%error, "3PE location result is not a Location object");
            None
        }
    }
}

/// A validated lookup result into the CS user type.
fn parse_user(result: serde_json::Value) -> Option<User> {
    match serde_json::from_value::<User>(result) {
        Ok(user) => Some(user),
        Err(error) => {
            warn!(%error, "3PE user result is not a User object");
            None
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP seam — Synapse SimpleHttpClient (appservice/api.py)
//
// Calls go through `ctx.http` (reqwest, rustls), so `http://` and `https://`
// AS URLs are both spoken, like Synapse's `SimpleHttpClient`. A scheme the
// client cannot fetch at all (`ftp://`, junk) stays a silent per-AS miss,
// exactly as Synapse's `except Exception` swallows it.
// ---------------------------------------------------------------------------

/// How this seam treats an application-service URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AsUrlKind {
    /// `http://` or `https://` — the client can attempt the call.
    Speakable,
    /// Anything else (`ftp://`, junk). Synapse's client fails those fetches
    /// too and `except Exception` swallows them, so they stay a silent per-AS
    /// miss.
    Unreachable,
}

/// Classify an application-service URL by scheme (case-insensitive, like
/// every URL scheme).
fn classify_as_url(url: &str) -> AsUrlKind {
    let scheme = url.split_once("://").map(|(scheme, _)| scheme);
    match scheme {
        Some(scheme)
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") =>
        {
            AsUrlKind::Speakable
        }
        _ => AsUrlKind::Unreachable,
    }
}

/// The absolute URL of one AS API call: the registry URL (a trailing slash on
/// its base path trimmed) plus the API path and the already-encoded query.
fn as_url(base: &str, path: &str, query: &str) -> Option<String> {
    if classify_as_url(base) == AsUrlKind::Unreachable {
        return None;
    }
    let base = base.trim_end_matches('/');
    Some(if query.is_empty() {
        format!("{base}{path}")
    } else {
        format!("{base}{path}?{query}")
    })
}

/// Synapse `ApplicationServiceApi.query_3pe` / `get_3pe_protocol` transport:
/// one GET on the AS, its `fields` as the query string, the HS token in the
/// `Authorization` header. Returns `None` on every failure — Synapse's
/// `except Exception` -> empty result.
async fn as_get_json(
    ctx: &Ctx,
    service: &ApplicationService,
    path: &str,
    query: String,
) -> Option<serde_json::Value> {
    let base = service.url.as_deref()?;
    let url = as_url(base, path, &query)?;
    let mut request = ctx.http.get(url.as_str());
    if let Some(token) = service.hs_token.as_deref() {
        request = request.bearer_auth(token);
    }
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            debug!(%error, %url, "application service lookup failed");
            return None;
        }
    };
    let status = response.status();
    if !status.is_success() {
        debug!(%status, %url, "application service returned a non-2xx 3PE response");
        return None;
    }
    match response.json().await {
        Ok(value) => Some(value),
        Err(error) => {
            debug!(%error, %url, "application service returned unparseable JSON");
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Request plumbing
// ---------------------------------------------------------------------------

/// The generated route's `{protocol}` capture, percent-decoded — ruma wants
/// decoded path args (`IncomingRequest::try_from_http_request`). The capture
/// is the last path segment on every route in this group.
fn path_arg(request: &HttpRequest<Bytes>) -> Result<String> {
    let raw = request.uri().path().rsplit('/').next().unwrap_or("");
    if raw.is_empty() {
        return Err(ApiError::missing_param("protocol"));
    }
    Ok(decode_path_segment(raw))
}

/// Synapse `urllib.parse.quote(protocol)` for a single path segment.
fn encode_path_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Path-segment percent-decoding; a stray `%` stays literal (a malformed
/// escape must not turn a well-formed request into a 500).
fn decode_path_segment(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let decoded = if bytes[index] == b'%' {
            value
                .get(index + 1..index + 3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        } else {
            None
        };
        match decoded {
            Some(byte) => {
                out.push(byte);
                index += 3;
            }
            None => {
                out.push(bytes[index]);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The `fields` map as a query string for the AS. `access_token` is never
/// forwarded (Synapse pops it out of `request.args`).
fn encode_query(fields: &BTreeMap<String, String>) -> String {
    fields
        .iter()
        .filter(|(key, _)| key.as_str() != "access_token")
        .map(|(key, value)| {
            format!(
                "{}={}",
                encode_path_segment(key),
                encode_path_segment(value)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

// ---------------------------------------------------------------------------
// Auth cut — Synapse `Auth.get_user_by_req(request, allow_guest=True)`
// (api/auth/internal.py). The route table records that the operation is
// authenticated; this is where the token becomes a caller, via the durable
// auth authority and never a process-local session map. The third-party
// lookups use no identity beyond "someone valid asked", so the resolved
// caller is dropped.
// ---------------------------------------------------------------------------

async fn require_caller(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<()> {
    // Synapse `Auth.get_access_token_from_request`: bearer header or
    // `access_token` query parameter, never both, and every failure mode is
    // `M_MISSING_TOKEN` with Synapse's message text. That cut is stricter
    // than the shared one, so the token is taken here and handed down.
    let token = access_token_from_request(request)?;
    // Synapse `get_user_by_req(request, allow_guest=True)` on all six
    // operations (rest/client/thirdparty.py): the shared cut
    // (`crate::auth::login`) tries `get_appservice_user` first — an
    // `as_token` caller (the AS sender, or a validated `?user_id=` /
    // `?device_id=` masquerade) skips the locked / expired gates, Synapse's
    // `if not requester:` wrap — and then applies those gates to **every**
    // `access_tokens` caller. `users.appservice_id` (which AS registered the
    // account) never skips them: ownership is not authentication, so a
    // locked AS-registered user's personal token is still refused.
    credentials::authenticate_token(
        ctx,
        request,
        &token,
        credentials::AuthOptions {
            allow_guest: true,
            allow_expired: false,
            allow_locked: false,
        },
    )
    .await?;
    Ok(())
}

/// Synapse `Auth.get_access_token_from_request`: bearer header or
/// `access_token` query parameter, never both. Every failure mode is
/// `M_MISSING_TOKEN`, with Synapse's message text.
fn access_token_from_request(request: &HttpRequest<Bytes>) -> Result<String> {
    let auth_headers: Vec<_> = request
        .headers()
        .get_all(http::header::AUTHORIZATION)
        .iter()
        .collect();
    let query_token = request.uri().query().and_then(query_access_token);

    if !auth_headers.is_empty() {
        if query_token.is_some() {
            return Err(missing_token(
                "Mixing Authorization headers and access_token query parameters.",
            ));
        }
        if auth_headers.len() > 1 {
            return Err(missing_token("Too many Authorization headers."));
        }
        let value = auth_headers[0]
            .to_str()
            .map_err(|_| missing_token("Invalid Authorization header."))?;
        return match value.split(' ').collect::<Vec<_>>().as_slice() {
            ["Bearer", token] => Ok((*token).to_owned()),
            _ => Err(missing_token("Invalid Authorization header.")),
        };
    }
    query_token.ok_or_else(ApiError::missing_token)
}

fn missing_token(message: &str) -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, ErrorKind::MissingToken, message)
}

/// First `access_token` in the query string, form-decoded — Twisted's
/// `request.args` keeps the first occurrence of a repeated key.
fn query_access_token(query: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (decode_query_component(key) == "access_token").then(|| decode_query_component(value))
    })
}

/// Query percent-decoding: `+` is a space and `%XX` is a byte.
fn decode_query_component(input: &str) -> String {
    decode_path_segment(&input.replace('+', " "))
}

// ---------------------------------------------------------------------------
// Tests — every operation against SQLite in-memory through the handler, with
// a real-socket fake application service behind the HTTP seam.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    use shitpost_data::entity::application_services;
    use shitpost_data::sea_orm::{
        ActiveValue::Set, ConnectOptions, ConnectionTrait, Database, DatabaseConnection,
    };

    use super::*;

    /// Strip `--` line comments and split on `;` (the shape the repo suites
    /// feed the migration files to `execute_unprepared`).
    fn split_sql(sql: &str) -> Vec<String> {
        let mut stripped = String::new();
        for line in sql.lines() {
            stripped.push_str(line.split("--").next().unwrap_or(""));
            stripped.push('\n');
        }
        stripped
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// In-memory SQLite, one connection, with the tables this group reads:
    /// the appservice registry and the auth cut's `users` / `access_tokens`.
    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        for file in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
        ] {
            for statement in split_sql(file) {
                db.execute_unprepared(&statement).await.expect("migration");
            }
        }
        db
    }

    fn test_config() -> shitpost_core::Config {
        use shitpost_core::config::{
            EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
        };
        shitpost_core::Config {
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
            media: MediaConfig::default(),
            registration: RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: false,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: Duration::from_secs(24 * 60 * 60),
            },
            turn: Box::new(TurnConfig::default()),
            ephemeral: EphemeralConfig {
                typing_timeout: Duration::from_secs(2 * 60),
                presence_timeout: Duration::from_secs(60),
            },
            ..Default::default()
        }
    }

    async fn test_ctx(db: DatabaseConnection) -> Ctx {
        Ctx::new(test_config(), db).await.unwrap()
    }

    /// A caller the auth cut will accept.
    async fn seed_user(db: &DatabaseConnection, user_id: &str, token: &str) {
        db.execute_unprepared(&format!(
            "INSERT INTO users (name, is_guest, deactivated, locked, suspended) \
             VALUES ('{user_id}', 0, 0, FALSE, FALSE)"
        ))
        .await
        .expect("user");
        db.execute_unprepared(&format!(
            "INSERT INTO access_tokens (id, user_id, device_id, token) \
             VALUES (1, '{user_id}', 'DEVICE', '{token}')"
        ))
        .await
        .expect("token");
    }

    /// A caller some application service registered (`users.appservice_id` —
    /// ownership, never the authenticating party).
    async fn seed_as_registered_user(
        db: &DatabaseConnection,
        user_id: &str,
        token: &str,
        as_id: &str,
    ) {
        db.execute_unprepared(&format!(
            "INSERT INTO users (name, is_guest, deactivated, locked, suspended, appservice_id) \
             VALUES ('{user_id}', 0, 0, FALSE, FALSE, '{as_id}')"
        ))
        .await
        .expect("user");
        db.execute_unprepared(&format!(
            "INSERT INTO access_tokens (id, user_id, device_id, token) \
             VALUES (1, '{user_id}', 'DEVICE', '{token}')"
        ))
        .await
        .expect("token");
    }

    /// One registry row pointing at `url` (Synapse's YAML entry).
    async fn seed_as(db: &DatabaseConnection, id: &str, url: Option<&str>, protocols: &str) {
        seed_as_row(db, id, url, protocols, None).await;
    }

    /// [`seed_as`] with a user namespace (`?user_id=` masquerade tests).
    async fn seed_as_namespaced(
        db: &DatabaseConnection,
        id: &str,
        url: Option<&str>,
        protocols: &str,
        namespaces: &str,
    ) {
        seed_as_row(db, id, url, protocols, Some(namespaces)).await;
    }

    async fn seed_as_row(
        db: &DatabaseConnection,
        id: &str,
        url: Option<&str>,
        protocols: &str,
        namespaces: Option<&str>,
    ) {
        appservice_repo::upsert_app_service(
            db,
            &application_services::ActiveModel {
                id: Set(id.to_owned()),
                token: Set(format!("{id}-as-token")),
                sender: Set(format!("@{id}:example.org")),
                url: Set(url.map(str::to_owned)),
                hs_token: Set(url.map(|_| format!("{id}-hs-token"))),
                namespaces: Set(namespaces.map(str::to_owned)),
                protocols: Set(Some(protocols.to_owned())),
                rate_limited: Set(true),
                supports_ephemeral: Set(false),
                ip_range_whitelist: Set(None),
            },
        )
        .await
        .expect("appservice");
    }

    /// A stand-in application service on a real socket: answers every GET
    /// with `body` and records the request head for assertions.
    struct FakeAs {
        url: String,
        requests: Arc<Mutex<Vec<String>>>,
    }

    fn spawn_fake_as(body: &str) -> FakeAs {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let body = body.to_owned();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                // GET has no body: read until the header terminator.
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                while let Ok(read) = stream.read(&mut chunk) {
                    if read == 0 {
                        break;
                    }
                    head.extend_from_slice(&chunk[..read]);
                    if head.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                recorded
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(String::from_utf8_lossy(&head).into_owned());
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        FakeAs {
            url: format!("http://{addr}"),
            requests,
        }
    }

    fn get_request(uri: &str, token: Option<&str>) -> HttpRequest<Bytes> {
        let mut builder = HttpRequest::builder().method("GET").uri(uri);
        if let Some(token) = token {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(Bytes::new()).unwrap()
    }

    async fn json_body(response: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    const TOKEN: &str = "syt_alice";
    const USER: &str = "@alice:example.org";

    const PROTOCOL_METADATA: &str = r#"{
        "user_fields": ["network", "nickname"],
        "location_fields": ["network", "channel"],
        "field_types": {
            "network": {"regexp": "([a-z0-9]+\\.)*[a-z0-9]+", "placeholder": "irc.example.org"}
        },
        "instances": [
            {"desc": "Alice's service", "network_id": "freenode", "fields": {"network": "freenode.net"}}
        ]
    }"#;

    #[tokio::test]
    async fn get_protocols_lists_builtins_without_appservices() {
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        let ctx = test_ctx(db).await;
        let response = get_protocols(
            &ctx,
            get_request("/_matrix/client/v3/thirdparty/protocols", Some(TOKEN)),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = json_body(response).await;
        let names: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(names, ["discord", "gitter", "irc", "slack"]);

        assert_eq!(
            body["irc"]["user_fields"],
            serde_json::json!(["domain", "nick"])
        );
        assert_eq!(
            body["irc"]["location_fields"],
            serde_json::json!(["domain", "channel"])
        );
        assert_eq!(
            body["slack"]["user_fields"],
            serde_json::json!(["team_domain", "user_id"])
        );
        assert_eq!(
            body["slack"]["location_fields"],
            serde_json::json!(["team_domain", "channel"])
        );
        assert_eq!(
            body["gitter"]["user_fields"],
            serde_json::json!(["username"])
        );
        assert_eq!(
            body["gitter"]["location_fields"],
            serde_json::json!(["room"])
        );
        assert_eq!(
            body["discord"]["user_fields"],
            serde_json::json!(["user_id"])
        );
        assert_eq!(
            body["discord"]["location_fields"],
            serde_json::json!(["guild_id", "channel_id"])
        );
        assert_eq!(
            body["irc"]["field_types"]["channel"]["placeholder"],
            "#channel"
        );
        assert_eq!(
            body["slack"]["field_types"]["channel"]["placeholder"],
            "#general"
        );
        assert_eq!(
            body["gitter"]["field_types"]["room"]["placeholder"],
            "my-org/chat"
        );
        assert_eq!(
            body["discord"]["field_types"]["channel_id"]["placeholder"],
            "123456789012345678"
        );
        assert_eq!(
            body["gitter"]["instances"][0]["instance_id"],
            "gitter|gitter"
        );

        // getProtocolMetadata is the same built-in object, without an AS
        // request or a dependency on the all-protocols response shape.
        for name in names {
            let response = get_protocol_metadata(
                &ctx,
                get_request(
                    &format!("/_matrix/client/v3/thirdparty/protocol/{name}"),
                    Some(TOKEN),
                ),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            assert_eq!(json_body(response).await, body[name]);
        }
    }

    #[tokio::test]
    async fn builtin_lookups_synthesize_exact_matrix_ids_without_as_requests() {
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        let fake_as = spawn_fake_as(r#"{"instances": []}"#);
        // A registered AS with no protocols proves neither metadata nor
        // entity lookups need to contact an unrelated application service.
        seed_as(&db, "unused-as", Some(&fake_as.url), "[]").await;
        let ctx = test_ctx(db).await;

        let response = get_protocols(
            &ctx,
            get_request("/_matrix/client/v3/thirdparty/protocols", Some(TOKEN)),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);

        let cases = [
            (
                "irc",
                "domain=irc.libera.chat&nick=SomeNick",
                serde_json::json!({
                    "userid": "@irc.libera.chat_somenick:example.org",
                    "protocol": "irc",
                    "fields": {"domain": "irc.libera.chat", "nick": "somenick"}
                }),
                "domain=irc.libera.chat&channel=%23Rust",
                serde_json::json!({
                    "alias": "#irc_irc.libera.chat_#rust:example.org",
                    "protocol": "irc",
                    "fields": {"domain": "irc.libera.chat", "channel": "#rust"}
                }),
            ),
            (
                "slack",
                "team_domain=Example&user_id=u123",
                serde_json::json!({
                    "userid": "@slack_example_U123:example.org",
                    "protocol": "slack",
                    "fields": {"team_domain": "example", "user_id": "U123"}
                }),
                "team_domain=Example&channel=%23General",
                serde_json::json!({
                    "alias": "#slack_example_general:example.org",
                    "protocol": "slack",
                    "fields": {"team_domain": "example", "channel": "general"}
                }),
            ),
            (
                "gitter",
                "username=%40Alice",
                serde_json::json!({
                    "userid": "@_gitter_alice:example.org",
                    "protocol": "gitter",
                    "fields": {"username": "alice"}
                }),
                "room=Matrix-Org%2FMatrix-Spec",
                serde_json::json!({
                    "alias": "#gitter_matrix-org=2Fmatrix-spec:example.org",
                    "protocol": "gitter",
                    "fields": {"room": "matrix-org/matrix-spec"}
                }),
            ),
            (
                "discord",
                "user_id=123456789012345678",
                serde_json::json!({
                    "userid": "@_discord_123456789012345678:example.org",
                    "protocol": "discord",
                    "fields": {"user_id": "123456789012345678"}
                }),
                "guild_id=123456789012345678&channel_id=876543210987654321",
                serde_json::json!({
                    "alias": "#_discord_123456789012345678_876543210987654321:example.org",
                    "protocol": "discord",
                    "fields": {
                        "guild_id": "123456789012345678",
                        "channel_id": "876543210987654321"
                    }
                }),
            ),
        ];

        for (protocol, user_query, user, location_query, location) in cases {
            let response = query_user_by_protocol(
                &ctx,
                get_request(
                    &format!("/_matrix/client/v3/thirdparty/user/{protocol}?{user_query}"),
                    Some(TOKEN),
                ),
            )
            .await
            .unwrap();
            assert_eq!(json_body(response).await, serde_json::json!([user]));

            let response = query_location_by_protocol(
                &ctx,
                get_request(
                    &format!("/_matrix/client/v3/thirdparty/location/{protocol}?{location_query}"),
                    Some(TOKEN),
                ),
            )
            .await
            .unwrap();
            assert_eq!(json_body(response).await, serde_json::json!([location]));
        }

        // Missing built-in fields are an ordinary empty lookup, not a 500.
        let error = query_location_by_protocol(
            &ctx,
            get_request(
                "/_matrix/client/v3/thirdparty/location/discord?guild_id=123",
                Some(TOKEN),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);

        let requests = fake_as.requests.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            requests.is_empty(),
            "built-ins made AS requests: {requests:?}"
        );
    }

    #[tokio::test]
    async fn get_protocols_merges_metadata_and_stamps_instance_ids() {
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        let as_one = spawn_fake_as(PROTOCOL_METADATA);
        let as_two =
            spawn_fake_as(r#"{"instances": [{"desc": "Bob's service", "network_id": "gitter"}]}"#);
        seed_as(&db, "as-one", Some(&as_one.url), r#"["irc"]"#).await;
        seed_as(&db, "as-two", Some(&as_two.url), r#"["irc"]"#).await;
        let ctx = test_ctx(db).await;

        let response = get_protocols(
            &ctx,
            get_request("/_matrix/client/v3/thirdparty/protocols", Some(TOKEN)),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = json_body(response).await;
        // First AS's fields win; both instance lists concatenate, each
        // stamped with `{as_id}|{network_id}`.
        assert_eq!(
            body["irc"]["user_fields"],
            serde_json::json!(["network", "nickname"])
        );
        assert_eq!(body["irc"]["instances"].as_array().unwrap().len(), 2);
        assert_eq!(
            body["irc"]["instances"][0]["instance_id"],
            serde_json::json!("as-one|freenode")
        );
        assert_eq!(
            body["irc"]["instances"][1]["instance_id"],
            serde_json::json!("as-two|gitter")
        );
    }

    #[tokio::test]
    async fn get_protocol_metadata_returns_one_protocol() {
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        let fake_as = spawn_fake_as(PROTOCOL_METADATA);
        seed_as(&db, "as-one", Some(&fake_as.url), r#"["irc"]"#).await;
        let ctx = test_ctx(db).await;

        let response = get_protocol_metadata(
            &ctx,
            get_request("/_matrix/client/v3/thirdparty/protocol/irc", Some(TOKEN)),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = json_body(response).await;
        assert_eq!(
            body["instances"][0]["instance_id"],
            serde_json::json!("as-one|freenode")
        );
    }

    #[tokio::test]
    async fn get_protocol_metadata_unknown_is_not_found() {
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        seed_as(&db, "as-one", Some("http://127.0.0.1:1"), r#"["irc"]"#).await;
        let ctx = test_ctx(db).await;

        let error = get_protocol_metadata(
            &ctx,
            get_request("/_matrix/client/v3/thirdparty/protocol/xmpp", Some(TOKEN)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
        assert_eq!(error.errcode().as_str(), "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn get_protocol_metadata_404s_when_the_only_as_is_down() {
        // Synapse drops the map key when every metadata fetch fails, so a
        // declared-but-unanswerable protocol is "Unknown protocol" too.
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        seed_as(&db, "as-one", Some("http://127.0.0.1:1"), r#"["irc"]"#).await;
        let ctx = test_ctx(db).await;

        let error = get_protocol_metadata(
            &ctx,
            get_request("/_matrix/client/v3/thirdparty/protocol/irc", Some(TOKEN)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn query_location_by_protocol_forwards_fields_and_returns_locations() {
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        let fake_as = spawn_fake_as(
            r##"[{"alias": "#portal:example.org", "protocol": "irc", "fields": {"network": "freenode"}}]"##,
        );
        seed_as(&db, "as-one", Some(&fake_as.url), r#"["irc"]"#).await;
        let ctx = test_ctx(db).await;

        // The token rides the query string here, so the AS must not see it
        // among the forwarded `fields`.
        let response = query_location_by_protocol(
            &ctx,
            get_request(
                "/_matrix/client/v3/thirdparty/location/irc?network=freenode&access_token=syt_alice",
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(
            json_body(response).await,
            serde_json::json!([{
                "alias": "#portal:example.org",
                "protocol": "irc",
                "fields": {"network": "freenode"}
            }])
        );
        let requests = fake_as.requests.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].starts_with(
                "GET /_matrix/app/v1/thirdparty/location/irc?network=freenode HTTP/1.1"
            )
        );
        // Synapse pops `access_token` before forwarding the fields.
        assert!(!requests[0].contains("access_token"));
        // reqwest emits lowercase header names.
        assert!(
            requests[0]
                .to_ascii_lowercase()
                .contains("authorization: bearer as-one-hs-token")
        );
    }

    #[tokio::test]
    async fn query_location_by_alias_404s_and_never_calls_an_appservice() {
        // Synapse `ThirdPartyLocationServlet` without the protocol capture
        // passes `protocol=None` into `query_3pe`, whose
        // `is_interested_in_protocol(None)` matches no AS: the answer is
        // empty and the servlet 404s, without an AS request (module doc).
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        let fake_as = spawn_fake_as(
            r##"[{"alias": "#portal:example.org", "protocol": "irc", "fields": {"network": "freenode"}}]"##,
        );
        seed_as(&db, "as-one", Some(&fake_as.url), "[]").await;
        let ctx = test_ctx(db).await;

        let error = query_location_by_alias(
            &ctx,
            get_request(
                "/_matrix/client/v3/thirdparty/location?alias=%23portal%3Aexample.org",
                Some(TOKEN),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
        assert_eq!(error.errcode().as_str(), "M_NOT_FOUND");
        let requests = fake_as.requests.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            requests.is_empty(),
            "Synapse makes no AS request on the reverse lookup: {requests:?}"
        );
    }

    #[tokio::test]
    async fn query_user_by_protocol_returns_users() {
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        let fake_as = spawn_fake_as(
            r#"[{"userid": "@bob:example.org", "protocol": "irc", "fields": {"nickname": "bob"}}]"#,
        );
        seed_as(&db, "as-one", Some(&fake_as.url), r#"["irc"]"#).await;
        let ctx = test_ctx(db).await;

        let response = query_user_by_protocol(
            &ctx,
            get_request(
                "/_matrix/client/v3/thirdparty/user/irc?nickname=bob",
                Some(TOKEN),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(
            json_body(response).await,
            serde_json::json!([{
                "userid": "@bob:example.org",
                "protocol": "irc",
                "fields": {"nickname": "bob"}
            }])
        );
    }

    #[tokio::test]
    async fn query_user_by_id_404s_and_never_calls_an_appservice() {
        // Same `protocol=None` cut as `query_location_by_alias`: no AS is
        // contacted and the empty result is a 404.
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        let fake_as = spawn_fake_as(
            r#"[{"userid": "@bob:example.org", "protocol": "irc", "fields": {"nickname": "bob"}}]"#,
        );
        seed_as(&db, "as-one", Some(&fake_as.url), "[]").await;
        let ctx = test_ctx(db).await;

        let error = query_user_by_id(
            &ctx,
            get_request(
                "/_matrix/client/v3/thirdparty/user?userid=%40bob%3Aexample.org",
                Some(TOKEN),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
        assert_eq!(error.errcode().as_str(), "M_NOT_FOUND");
        let requests = fake_as.requests.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            requests.is_empty(),
            "Synapse makes no AS request on the reverse lookup: {requests:?}"
        );
    }

    #[tokio::test]
    async fn a_dead_application_service_is_404() {
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        seed_as(&db, "as-one", Some("http://127.0.0.1:1"), r#"["irc"]"#).await;
        let ctx = test_ctx(db).await;

        let error = query_location_by_protocol(
            &ctx,
            get_request(
                "/_matrix/client/v3/thirdparty/location/irc?network=freenode",
                Some(TOKEN),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
        assert_eq!(error.errcode().as_str(), "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn a_missing_token_is_missing_token() {
        let ctx = test_ctx(test_db().await).await;
        let error = get_protocols(
            &ctx,
            get_request("/_matrix/client/v3/thirdparty/protocols", None),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::UNAUTHORIZED);
        assert_eq!(error.errcode().as_str(), "M_MISSING_TOKEN");
    }

    #[tokio::test]
    async fn an_unknown_token_is_unknown_token() {
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        let ctx = test_ctx(db).await;
        let error = get_protocols(
            &ctx,
            get_request(
                "/_matrix/client/v3/thirdparty/protocols",
                Some("syt_not_alice"),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::UNAUTHORIZED);
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN_TOKEN");
    }

    #[tokio::test]
    async fn mixing_token_sources_is_missing_token() {
        let ctx = test_ctx(test_db().await).await;
        let error = get_protocols(
            &ctx,
            get_request(
                "/_matrix/client/v3/thirdparty/protocols?access_token=syt_alice",
                Some(TOKEN),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::UNAUTHORIZED);
        assert_eq!(error.errcode().as_str(), "M_MISSING_TOKEN");
    }

    #[test]
    fn path_and_query_encoding_round_trips() {
        assert_eq!(encode_path_segment("irc/net"), "irc%2Fnet");
        assert_eq!(decode_path_segment("irc%2Fnet"), "irc/net");
        assert_eq!(decode_path_segment("100%"), "100%");
        assert_eq!(decode_query_component("a+b%20c"), "a b c");
    }

    // -- the auth cut (Synapse get_user_by_req / get_appservice_user) -------

    #[tokio::test]
    async fn an_appservice_token_is_the_appservice_caller() {
        // Synapse `get_appservice_user` runs before the access-token lookup:
        // a bridge enumerating protocols over its own `as_token` is the AS
        // sender, not an unknown token.
        let db = test_db().await;
        let fake_as = spawn_fake_as(PROTOCOL_METADATA);
        seed_as(&db, "as-one", Some(&fake_as.url), r#"["irc"]"#).await;
        let ctx = test_ctx(db).await;

        let response = get_protocols(
            &ctx,
            get_request(
                "/_matrix/client/v3/thirdparty/protocols",
                Some("as-one-as-token"),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = json_body(response).await;
        assert_eq!(
            body["irc"]["instances"][0]["instance_id"],
            serde_json::json!("as-one|freenode")
        );
    }

    #[tokio::test]
    async fn an_appservice_token_masquerades_as_a_user_in_its_namespace() {
        // Synapse `get_appservice_user`: `?user_id=` inside the AS's user
        // namespace, once registered, is the effective caller.
        let db = test_db().await;
        seed_user(&db, "@irc_fred:example.org", "syt_fred").await;
        seed_as_namespaced(
            &db,
            "irc-bridge",
            Some("http://127.0.0.1:1"),
            "[]",
            r#"{"users": [{"regex": "@irc_.*:example.org", "exclusive": true}]}"#,
        )
        .await;
        let ctx = test_ctx(db).await;

        let response = get_protocols(
            &ctx,
            get_request(
                "/_matrix/client/v3/thirdparty/protocols?user_id=%40irc_fred%3Aexample.org",
                Some("irc-bridge-as-token"),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
    }

    #[tokio::test]
    async fn an_appservice_token_cannot_masquerade_outside_its_namespace() {
        let db = test_db().await;
        seed_user(&db, "@stranger:example.org", "syt_stranger").await;
        seed_as_namespaced(
            &db,
            "irc-bridge",
            Some("http://127.0.0.1:1"),
            "[]",
            r#"{"users": [{"regex": "@irc_.*:example.org", "exclusive": true}]}"#,
        )
        .await;
        let ctx = test_ctx(db).await;

        let error = get_protocols(
            &ctx,
            get_request(
                "/_matrix/client/v3/thirdparty/protocols?user_id=%40stranger%3Aexample.org",
                Some("irc-bridge-as-token"),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
    }

    #[tokio::test]
    async fn an_as_registered_users_personal_token_still_gets_the_locked_gate() {
        // `users.appservice_id` is which AS registered the account —
        // ownership is not authentication. Synapse's locked gate runs for
        // every `access_tokens` caller; only an `as_token` request skips it.
        let db = test_db().await;
        db.execute_unprepared(&format!(
            "INSERT INTO users (name, is_guest, deactivated, locked, suspended, appservice_id) \
             VALUES ('{USER}', 0, 0, TRUE, FALSE, 'irc-bridge')"
        ))
        .await
        .expect("user");
        db.execute_unprepared(&format!(
            "INSERT INTO access_tokens (id, user_id, device_id, token) \
             VALUES (1, '{USER}', 'DEVICE', '{TOKEN}')"
        ))
        .await
        .expect("token");
        let ctx = test_ctx(db).await;

        let error = get_protocols(
            &ctx,
            get_request("/_matrix/client/v3/thirdparty/protocols", Some(TOKEN)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::UNAUTHORIZED);
        // Synapse `UserLockedError` is a raw JSON body (`soft_logout: true`
        // rides outside ruma's `ErrorKind`), so the errcode lives in the
        // body — `ApiError::errcode` only reads standard bodies.
        let ruma::api::error::ErrorBody::Json(body) = &error.0.body else {
            panic!("UserLockedError is a raw JSON body: {:?}", error.0.body);
        };
        assert_eq!(body["errcode"], serde_json::json!("M_USER_LOCKED"));
        assert_eq!(
            body["error"],
            serde_json::json!("User account has been locked")
        );
        assert_eq!(body["soft_logout"], serde_json::json!(true));
    }

    #[tokio::test]
    async fn an_as_registered_users_personal_token_still_gets_the_expired_gate() {
        let db = test_db().await;
        seed_as_registered_user(&db, USER, TOKEN, "irc-bridge").await;
        db.execute_unprepared(&format!(
            "INSERT INTO account_validity (user_id, expiration_ts_ms, email_sent) \
             VALUES ('{USER}', 1, FALSE)"
        ))
        .await
        .expect("account_validity");
        let ctx = test_ctx(db).await;

        let error = get_protocols(
            &ctx,
            get_request("/_matrix/client/v3/thirdparty/protocols", Some(TOKEN)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
        // `ORG_MATRIX_EXPIRED_ACCOUNT` is outside ruma's `ErrorKind`, so the
        // errcode lives in the raw JSON body.
        let ruma::api::error::ErrorBody::Json(body) = &error.0.body else {
            panic!("expired account is a raw JSON body: {:?}", error.0.body);
        };
        assert_eq!(
            body["errcode"],
            serde_json::json!("ORG_MATRIX_EXPIRED_ACCOUNT")
        );
    }

    #[tokio::test]
    async fn an_appservice_token_skips_the_locked_and_expired_gates() {
        // Synapse's `if not requester:` wrap: the gates are the regular-user
        // path's only. The AS sender being locked or expired does not stop
        // the service speaking as itself.
        let db = test_db().await;
        db.execute_unprepared(
            "INSERT INTO users (name, is_guest, deactivated, locked, suspended) \
             VALUES ('@as-one:example.org', 0, 0, TRUE, FALSE)",
        )
        .await
        .expect("sender");
        db.execute_unprepared(
            "INSERT INTO account_validity (user_id, expiration_ts_ms, email_sent) \
             VALUES ('@as-one:example.org', 1, FALSE)",
        )
        .await
        .expect("account_validity");
        seed_as(&db, "as-one", Some("http://127.0.0.1:1"), "[]").await;
        let ctx = test_ctx(db).await;

        let response = get_protocols(
            &ctx,
            get_request(
                "/_matrix/client/v3/thirdparty/protocols",
                Some("as-one-as-token"),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = json_body(response).await;
        assert!(body["irc"].is_object());
    }

    // -- the https network seam -------------------------------------------

    #[tokio::test]
    async fn an_https_application_service_url_is_attempted_not_refused() {
        // Synapse's SimpleHttpClient fetches https AS URLs. Calls now go
        // through the async client, so an unreachable https AS is an ordinary
        // per-AS miss rather than a loud 400: the built-in catalog still
        // answers and the unavailable AS-only protocol is omitted.
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        seed_as(
            &db,
            "mautrix-telegram",
            Some("https://127.0.0.1:1"),
            r#"["telegram"]"#,
        )
        .await;
        let ctx = test_ctx(db).await;

        let response = get_protocols(
            &ctx,
            get_request("/_matrix/client/v3/thirdparty/protocols", Some(TOKEN)),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = json_body(response).await;
        assert!(body.get("telegram").is_none());
        assert!(body["irc"].is_object());
    }

    #[tokio::test]
    async fn get_protocol_metadata_over_https_misses_like_any_dead_as() {
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        seed_as(
            &db,
            "mautrix-telegram",
            Some("https://127.0.0.1:1"),
            r#"["telegram"]"#,
        )
        .await;
        let ctx = test_ctx(db).await;

        // Only the https AS declares the protocol, and the fetch fails, so
        // the protocol is dropped and the servlet 404s.
        let error = get_protocol_metadata(
            &ctx,
            get_request(
                "/_matrix/client/v3/thirdparty/protocol/telegram",
                Some(TOKEN),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
        assert_eq!(error.errcode().as_str(), "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn query_location_by_protocol_over_https_404s() {
        let db = test_db().await;
        seed_user(&db, USER, TOKEN).await;
        seed_as(
            &db,
            "mautrix-telegram",
            Some("https://127.0.0.1:1"),
            r#"["telegram"]"#,
        )
        .await;
        let ctx = test_ctx(db).await;

        let error = query_location_by_protocol(
            &ctx,
            get_request(
                "/_matrix/client/v3/thirdparty/location/telegram?network=telegram",
                Some(TOKEN),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
        assert_eq!(error.errcode().as_str(), "M_NOT_FOUND");
    }

    #[test]
    fn url_scheme_classification_speaks_https() {
        assert_eq!(classify_as_url("http://127.0.0.1:1"), AsUrlKind::Speakable);
        assert_eq!(
            classify_as_url("https://as.example.org"),
            AsUrlKind::Speakable
        );
        assert_eq!(
            classify_as_url("HTTPS://as.example.org"),
            AsUrlKind::Speakable
        );
        // Synapse's client cannot fetch these either -> silent per-AS miss.
        assert_eq!(
            classify_as_url("ftp://as.example.org"),
            AsUrlKind::Unreachable
        );
        assert_eq!(classify_as_url(""), AsUrlKind::Unreachable);
    }

    #[test]
    fn as_urls_keep_the_base_path_and_encode_the_query() {
        assert_eq!(
            as_url(
                "https://as.example.org/base/",
                "/_matrix/app/v1/thirdparty/protocol/irc",
                ""
            )
            .as_deref(),
            Some("https://as.example.org/base/_matrix/app/v1/thirdparty/protocol/irc")
        );
        assert_eq!(
            as_url(
                "http://[::1]:8080",
                "/_matrix/app/v1/thirdparty/location/irc",
                "network=freenode"
            )
            .as_deref(),
            Some("http://[::1]:8080/_matrix/app/v1/thirdparty/location/irc?network=freenode")
        );
        assert_eq!(as_url("ftp://as.example.org", "/x", ""), None);
    }
}
