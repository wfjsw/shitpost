//! SCIM 2.0 provisioning server.
//!
//! `docs/design/identity-federation.md` §5 is the contract: one bearer token,
//! create/update/deactivate only (never a session), `externalId` as the
//! stable IdP id, and `eq` filters on `userName`/`externalId`. Groups map onto
//! the `idp_groups` catalogue and `user_idp_groups` membership under the
//! `scim` provider, so permissions are still granted through the admin UI's
//! ACL.
//!
//! `active=false` (PATCH/PUT or DELETE) deactivates the account and revokes
//! its tokens. Accounts are never deleted, so history survives — the same
//! choice the design makes for every provider.

use std::collections::HashMap;

use axum::response::Response;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode, header};
use ruma::api::error::ErrorKind;
use serde_json::{Map, Value as JsonValue, json};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;
use shitpost_data::sea_orm::TransactionTrait;

use super::constant_time_eq;
use crate::Ctx;

/// The provider namespace for SCIM-managed mappings and groups.
pub const PROVIDER: &str = "scim";

const DEFAULT_COUNT: u64 = 50;
const MAX_COUNT: u64 = 200;
const MAX_BODY: usize = 256 * 1024;
const MAX_VALUE: usize = 512;

const SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const SCHEMA_GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const SCHEMA_LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const SCHEMA_ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const SCHEMA_PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

// ---------------------------------------------------------------------------
// HTTP edge
// ---------------------------------------------------------------------------

/// Entry point for every `/scim/v2` route. Paths are matched here so the
/// caller only merges one wildcard route.
pub async fn handle(ctx: &Ctx, request: HttpRequest<Bytes>) -> Response {
    match dispatch(ctx, request).await {
        Ok(response) => response,
        Err(error) => error_response(error),
    }
}

fn scim_json(status: StatusCode, body: &JsonValue) -> Response {
    let mut response = Response::new(axum::body::Body::from(body.to_string()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/scim+json"),
    );
    response
}

fn empty(status: StatusCode) -> Response {
    let mut response = Response::new(axum::body::Body::empty());
    *response.status_mut() = status;
    response
}

fn scim_error(status: StatusCode, detail: impl Into<String>) -> Response {
    scim_json(
        status,
        &json!({ "schemas": [SCHEMA_ERROR], "detail": detail.into(), "status": status.as_u16().to_string() }),
    )
}

fn error_response(error: ApiError) -> Response {
    let status = error.0.status_code;
    let detail = match &error.0.body {
        ruma::api::error::ErrorBody::Json(value) => value
            .get("error")
            .and_then(JsonValue::as_str)
            .unwrap_or("SCIM request failed")
            .to_owned(),
        ruma::api::error::ErrorBody::Standard(standard) => standard.message.clone(),
        ruma::api::error::ErrorBody::NotJson { .. } => "SCIM request failed".to_owned(),
    };
    let status = if status == StatusCode::OK {
        StatusCode::BAD_REQUEST
    } else {
        status
    };
    scim_error(status, detail)
}

async fn dispatch(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    authenticate(ctx, &request)?;
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or_default().to_owned();
    let segments: Vec<&str> = path
        .trim_start_matches('/')
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    // /scim/v2/{resource}[/{id}] — `scim` and `v2` are fixed.
    let resource = segments.get(2).copied().unwrap_or_default();
    let id = segments.get(3).map(|value| percent_decode(value));

    match (method.as_str(), resource, id.as_deref()) {
        ("GET", "Users", None) => list_users(ctx, &query).await,
        ("POST", "Users", None) => create_user(ctx, request).await,
        ("GET", "Users", Some(id)) => get_user(ctx, id).await,
        ("PUT", "Users", Some(id)) => replace_user(ctx, request, id).await,
        ("PATCH", "Users", Some(id)) => patch_user(ctx, request, id).await,
        ("DELETE", "Users", Some(id)) => delete_user(ctx, id).await,
        ("GET", "Groups", None) => list_groups(ctx, &query).await,
        ("POST", "Groups", None) => create_group(ctx, request).await,
        ("GET", "Groups", Some(id)) => get_group(ctx, id).await,
        ("PUT", "Groups", Some(id)) => replace_group(ctx, request, id).await,
        ("PATCH", "Groups", Some(id)) => patch_group(ctx, request, id).await,
        ("DELETE", "Groups", Some(id)) => delete_group(ctx, id).await,
        ("GET", "ServiceProviderConfig", None) => Ok(scim_json(
            StatusCode::OK,
            &json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
                "patch": { "supported": true },
                "filter": { "supported": true, "maxResults": MAX_COUNT },
                "changePassword": { "supported": true },
                "sort": { "supported": false },
                "etag": { "supported": false },
            }),
        )),
        ("GET", "ResourceTypes", _) | ("GET", "Schemas", _) => Ok(scim_json(
            StatusCode::OK,
            &json!({ "schemas": [SCHEMA_LIST], "totalResults": 2, "startIndex": 1, "itemsPerPage": 2, "Resources": [
                { "id": "User", "name": "User", "endpoint": "/Users", "schema": SCHEMA_USER },
                { "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": SCHEMA_GROUP },
            ] }),
        )),
        _ => Ok(scim_error(StatusCode::NOT_FOUND, "Unknown SCIM resource")),
    }
}

fn authenticate(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<()> {
    let expected = ctx.config.idp.scim_token.as_deref().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            ErrorKind::Unknown,
            "SCIM is not configured",
        )
    })?;
    let presented = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                ErrorKind::Unknown,
                "Missing bearer token",
            )
        })?;
    if constant_time_eq(presented.as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            ErrorKind::Unknown,
            "Invalid bearer token",
        ))
    }
}

fn body(request: &HttpRequest<Bytes>) -> Result<Map<String, JsonValue>> {
    if request.body().len() > MAX_BODY {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorKind::TooLarge,
            "SCIM body is too large",
        ));
    }
    match serde_json::from_slice::<JsonValue>(request.body()) {
        Ok(JsonValue::Object(map)) => Ok(map),
        _ => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::BadJson,
            "SCIM body is not a JSON object",
        )),
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let Ok(byte) = u8::from_str_radix(&value[index + 1..index + 3], 16)
        {
            out.push(byte);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------

fn profile_name(display: Option<&str>) -> JsonValue {
    match display {
        Some(name) => json!({ "formatted": name }),
        None => json!({}),
    }
}

async fn user_document(
    ctx: &Ctx,
    user_id: &str,
    external_id: Option<String>,
    active: bool,
) -> Result<JsonValue> {
    let profile = repo::accounts::get_profileinfo(&ctx.database, user_id).await?;
    let threepids = repo::accounts::user_get_threepids(&ctx.database, user_id).await?;
    let emails: Vec<JsonValue> = threepids
        .iter()
        .filter(|threepid| threepid.medium == "email")
        .map(|threepid| json!({ "value": threepid.address, "primary": true }))
        .collect();
    let localpart = user_id
        .strip_prefix('@')
        .and_then(|rest| rest.split_once(':'))
        .map(|(localpart, _)| localpart)
        .unwrap_or(user_id);
    Ok(json!({
        "schemas": [SCHEMA_USER],
        "id": user_id,
        "userName": localpart,
        "externalId": external_id,
        "active": active,
        "name": profile_name(profile.display_name.as_deref()),
        "emails": emails,
        "meta": { "resourceType": "User" },
    }))
}

async fn group_document(ctx: &Ctx, group_id: &str, provider: &str) -> Result<Option<JsonValue>> {
    let groups = repo::identity::list_groups(&ctx.database).await?;
    let Some((_, _, display_name)) = groups
        .into_iter()
        .find(|(group_provider, group, _)| group_provider == provider && group == group_id)
    else {
        return Ok(None);
    };
    let members = repo::identity::group_members(&ctx.database, provider, group_id).await?;
    Ok(Some(json!({
        "schemas": [SCHEMA_GROUP],
        "id": group_id,
        "displayName": display_name,
        "members": members.into_iter().map(|value| json!({ "value": value })).collect::<Vec<_>>(),
        "meta": { "resourceType": "Group" },
    })))
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

fn qualify(ctx: &Ctx, value: &str) -> String {
    if value.starts_with('@') {
        value.to_owned()
    } else {
        format!("@{}:{}", value, ctx.config.server_name.as_str())
    }
}

async fn find_user(ctx: &Ctx, identifier: &str) -> Result<Option<(String, Option<String>)>> {
    if identifier.starts_with('@')
        && repo::accounts::get_user_by_id(&ctx.database, identifier)
            .await?
            .is_some()
    {
        return Ok(Some((identifier.to_owned(), None)));
    }
    let localpart = identifier.trim_start_matches('@');
    let localpart = localpart.split(':').next().unwrap_or(localpart);
    let qualified = qualify(ctx, localpart);
    if repo::accounts::get_user_by_id(&ctx.database, &qualified)
        .await?
        .is_some()
    {
        return Ok(Some((qualified, None)));
    }
    if repo::accounts::get_user_by_id(&ctx.database, identifier)
        .await?
        .is_some()
    {
        return Ok(Some((identifier.to_owned(), None)));
    }
    Ok(None)
}

fn parse_filter(query: &str) -> Result<Option<(String, String)>> {
    let pairs: HashMap<String, String> = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(key, value)| (percent_decode(key), percent_decode(value)))
        .collect();
    let Some(raw) = pairs.get("filter") else {
        return Ok(None);
    };
    // The narrow subset from the design: `<attr> eq "<value>"`.
    let raw = raw.trim();
    let mut parts = raw.splitn(3, ' ');
    let attribute = parts.next().unwrap_or_default();
    let operator = parts.next().unwrap_or_default();
    let value = parts.next().unwrap_or_default().trim();
    if operator != "eq" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "Only `eq` filters are supported",
        ));
    }
    if attribute != "userName" && attribute != "externalId" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "Only userName/externalId filters are supported",
        ));
    }
    let value = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(value)
        .to_owned();
    Ok(Some((attribute.to_owned(), value)))
}

fn paging(query: &str) -> Result<(u64, u64)> {
    let pairs: HashMap<String, String> = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(key, value)| (percent_decode(key), percent_decode(value)))
        .collect();
    let start = pairs
        .get("startIndex")
        .map(|value| value.parse::<u64>())
        .transpose()
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                ErrorKind::Unknown,
                "bad startIndex",
            )
        })?
        .unwrap_or(1)
        .max(1);
    let count = pairs
        .get("count")
        .map(|value| value.parse::<u64>())
        .transpose()
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, ErrorKind::Unknown, "bad count"))?
        .unwrap_or(DEFAULT_COUNT)
        .clamp(1, MAX_COUNT);
    Ok((start, count))
}

async fn list_users(ctx: &Ctx, query: &str) -> Result<Response> {
    let (start, count) = paging(query)?;
    let filter = parse_filter(query)?;
    if let Some((attribute, value)) = filter {
        let found = if attribute == "externalId" {
            repo::accounts::get_user_by_external_id(&ctx.database, PROVIDER, &value).await?
        } else {
            None
        };
        let user_id = match found {
            Some(user_id) => user_id,
            None if attribute == "userName" => match find_user(ctx, &value).await? {
                Some((user_id, _)) => user_id,
                None => String::new(),
            },
            None => String::new(),
        };
        let resources = if user_id.is_empty() {
            Vec::new()
        } else {
            vec![user_resource(ctx, &user_id).await?]
        };
        return Ok(scim_json(
            StatusCode::OK,
            &json!({
                "schemas": [SCHEMA_LIST],
                "totalResults": resources.len(),
                "startIndex": start,
                "itemsPerPage": resources.len(),
                "Resources": resources,
            }),
        ));
    }

    let offset = (start - 1).saturating_mul(count);
    let (rows, total) = repo::accounts::admin_user_page(&ctx.database, "", offset, count).await?;
    let mut resources = Vec::with_capacity(rows.len());
    for row in &rows {
        resources.push(user_resource(ctx, &row.name).await?);
    }
    Ok(scim_json(
        StatusCode::OK,
        &json!({
            "schemas": [SCHEMA_LIST],
            "totalResults": total,
            "startIndex": start,
            "itemsPerPage": resources.len(),
            "Resources": resources,
        }),
    ))
}

async fn user_resource(ctx: &Ctx, user_id: &str) -> Result<JsonValue> {
    let mappings = repo::accounts::get_external_ids_by_user(&ctx.database, user_id).await?;
    let external_id = mappings
        .into_iter()
        .find(|(provider, _)| provider == PROVIDER)
        .map(|(_, external_id)| external_id);
    let deactivated = repo::accounts::get_user_deactivated_status(&ctx.database, user_id).await?;
    user_document(ctx, user_id, external_id, !deactivated).await
}

async fn get_user(ctx: &Ctx, id: &str) -> Result<Response> {
    let Some((user_id, _)) = find_user(ctx, id).await? else {
        return Ok(scim_error(StatusCode::NOT_FOUND, "User not found"));
    };
    Ok(scim_json(
        StatusCode::OK,
        &user_resource(ctx, &user_id).await?,
    ))
}

fn string_field(map: &Map<String, JsonValue>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(JsonValue::as_str)
        .map(|value| value.chars().take(MAX_VALUE).collect())
}

fn display_name(map: &Map<String, JsonValue>) -> Option<String> {
    if let Some(value) = map
        .get("name")
        .and_then(JsonValue::as_object)
        .and_then(|name| {
            name.get("formatted")
                .or_else(|| name.get("givenName"))
                .and_then(JsonValue::as_str)
        })
    {
        return Some(value.chars().take(MAX_VALUE).collect());
    }
    string_field(map, "displayName")
}

fn primary_email(map: &Map<String, JsonValue>) -> Option<String> {
    map.get("emails")
        .and_then(JsonValue::as_array)?
        .iter()
        .find_map(|email| {
            let email = email.as_object()?;
            if email.get("primary").and_then(JsonValue::as_bool) == Some(false) {
                return None;
            }
            string_field(email, "value")
        })
}

async fn create_user(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let map = body(&request)?;
    let name = string_field(&map, "userName")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                ErrorKind::Unknown,
                "userName is required",
            )
        })?;
    let user_id = qualify(ctx, &name);
    if user_id.parse::<ruma::OwnedUserId>().is_err() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "userName is not a valid localpart",
        ));
    }
    if repo::accounts::get_user_by_id(&ctx.database, &user_id)
        .await?
        .is_some()
    {
        return Ok(scim_error(StatusCode::CONFLICT, "User already exists"));
    }
    let external_id = string_field(&map, "externalId");
    if let Some(external) = &external_id
        && repo::accounts::get_user_by_external_id(&ctx.database, PROVIDER, external)
            .await?
            .is_some()
    {
        return Ok(scim_error(
            StatusCode::CONFLICT,
            "externalId is already mapped",
        ));
    }
    let code = match string_field(&map, "password") {
        Some(password) => Some(
            crate::auth::login::hash_password(&ctx.database, &password)
                .await
                .map_err(crate::auth::login::db_err)?,
        ),
        None => None,
    };

    let tx = ctx
        .database
        .begin()
        .await
        .map_err(crate::auth::login::db_err)?;
    repo::accounts::register_user(
        &tx,
        &user_id,
        code.as_deref(),
        true,
        false,
        None,
        None,
        false,
    )
    .await?;
    if let Some(external) = &external_id {
        repo::accounts::record_user_external_id(&tx, PROVIDER, external, &user_id).await?;
    }
    repo::identity::seed_default_group(
        &tx,
        &user_id,
        PROVIDER,
        &ctx.config.idp.default_permissions,
    )
    .await?;
    if let Some(display) = display_name(&map)
        && !display.is_empty()
    {
        repo::accounts::set_profile_displayname(&tx, &user_id, Some(&display)).await?;
    }
    if let Some(email) = primary_email(&map) {
        let now = crate::auth::login::now_ms();
        repo::accounts::user_add_threepid(&tx, &user_id, "email", &email, now, now).await?;
    }
    if map.get("active").and_then(JsonValue::as_bool) == Some(false) {
        repo::identity::deactivate_users(&tx, std::slice::from_ref(&user_id)).await?;
    }
    tx.commit().await.map_err(crate::auth::login::db_err)?;
    ctx.place_user(&user_id).await?;

    let document = user_resource(ctx, &user_id).await?;
    let mut response = scim_json(StatusCode::CREATED, &document);
    if let Ok(location) = header::HeaderValue::from_str(&format!("/scim/v2/Users/{user_id}")) {
        response.headers_mut().insert(header::LOCATION, location);
    }
    Ok(response)
}

async fn apply_user_fields(
    ctx: &Ctx,
    user_id: &str,
    map: &Map<String, JsonValue>,
    partial: bool,
) -> Result<()> {
    if let Some(external) = string_field(map, "externalId") {
        repo::accounts::replace_user_external_id(&ctx.database, PROVIDER, &external, user_id)
            .await?;
    }
    if let Some(display) = display_name(map) {
        repo::accounts::set_profile_displayname(&ctx.database, user_id, Some(&display)).await?;
    }
    if let Some(password) = string_field(map, "password") {
        let hash = crate::auth::login::hash_password(&ctx.database, &password)
            .await
            .map_err(crate::auth::login::db_err)?;
        repo::accounts::set_user_password_hash(&ctx.database, user_id, Some(&hash)).await?;
    }
    if let Some(active) = map.get("active").and_then(JsonValue::as_bool) {
        if active {
            repo::accounts::set_user_deactivated_status(&ctx.database, user_id, false).await?;
        } else {
            repo::identity::deactivate_users(&ctx.database, &[user_id.to_owned()]).await?;
        }
    } else if !partial {
        // A full PUT that omits `active` means active.
        repo::accounts::set_user_deactivated_status(&ctx.database, user_id, false).await?;
    }
    Ok(())
}

async fn replace_user(ctx: &Ctx, request: HttpRequest<Bytes>, id: &str) -> Result<Response> {
    let Some((user_id, _)) = find_user(ctx, id).await? else {
        return Ok(scim_error(StatusCode::NOT_FOUND, "User not found"));
    };
    let map = body(&request)?;
    if let Some(name) = string_field(&map, "userName")
        && qualify(ctx, &name) != user_id
    {
        return Ok(scim_error(
            StatusCode::BAD_REQUEST,
            "userName is immutable in this build",
        ));
    }
    apply_user_fields(ctx, &user_id, &map, false).await?;
    Ok(scim_json(
        StatusCode::OK,
        &user_resource(ctx, &user_id).await?,
    ))
}

async fn patch_user(ctx: &Ctx, request: HttpRequest<Bytes>, id: &str) -> Result<Response> {
    let Some((user_id, _)) = find_user(ctx, id).await? else {
        return Ok(scim_error(StatusCode::NOT_FOUND, "User not found"));
    };
    let map = body(&request)?;
    if map
        .get("schemas")
        .and_then(JsonValue::as_array)
        .is_some_and(|schemas| !schemas.iter().any(|schema| schema == SCHEMA_PATCH))
    {
        return Ok(scim_error(StatusCode::BAD_REQUEST, "Not a PatchOp"));
    }
    let operations = map
        .get("Operations")
        .or_else(|| map.get("operations"))
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                ErrorKind::Unknown,
                "Operations is required",
            )
        })?;
    for operation in operations {
        let Some(operation) = operation.as_object() else {
            continue;
        };
        let op = operation
            .get("op")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let path = operation
            .get("path")
            .and_then(JsonValue::as_str)
            .unwrap_or_default();
        let value = operation.get("value").cloned().unwrap_or(JsonValue::Null);
        match path {
            "active" => {
                let active = value.as_bool().unwrap_or(!op.eq("remove"));
                if active {
                    repo::accounts::set_user_deactivated_status(&ctx.database, &user_id, false)
                        .await?;
                } else {
                    repo::identity::deactivate_users(&ctx.database, std::slice::from_ref(&user_id))
                        .await?;
                }
            }
            "externalId" => {
                let mut update = Map::new();
                update.insert("externalId".to_owned(), value);
                apply_user_fields(ctx, &user_id, &update, true).await?;
            }
            "name.formatted" | "displayName" => {
                let display = value.as_str().unwrap_or_default();
                repo::accounts::set_profile_displayname(&ctx.database, &user_id, Some(display))
                    .await?;
            }
            "password" => {
                if let Some(password) = value.as_str() {
                    let hash = crate::auth::login::hash_password(&ctx.database, password)
                        .await
                        .map_err(crate::auth::login::db_err)?;
                    repo::accounts::set_user_password_hash(&ctx.database, &user_id, Some(&hash))
                        .await?;
                }
            }
            "" => {
                if let Some(value) = value.as_object() {
                    apply_user_fields(ctx, &user_id, value, true).await?;
                }
            }
            other => {
                return Ok(scim_error(
                    StatusCode::BAD_REQUEST,
                    format!("Unsupported PATCH path {other}"),
                ));
            }
        }
    }
    Ok(scim_json(
        StatusCode::OK,
        &user_resource(ctx, &user_id).await?,
    ))
}

async fn delete_user(ctx: &Ctx, id: &str) -> Result<Response> {
    let Some((user_id, _)) = find_user(ctx, id).await? else {
        return Ok(scim_error(StatusCode::NOT_FOUND, "User not found"));
    };
    repo::identity::deactivate_users(&ctx.database, &[user_id]).await?;
    Ok(empty(StatusCode::NO_CONTENT))
}

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

fn member_values(map: &Map<String, JsonValue>) -> Vec<String> {
    map.get("members")
        .and_then(JsonValue::as_array)
        .map(|members| {
            members
                .iter()
                .filter_map(|member| {
                    member
                        .as_object()
                        .and_then(|member| member.get("value"))
                        .and_then(JsonValue::as_str)
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default()
}

async fn resolve_members(ctx: &Ctx, values: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let user = if value.starts_with('@') {
            value.clone()
        } else {
            match repo::accounts::get_user_by_external_id(&ctx.database, PROVIDER, value).await? {
                Some(user) => user,
                None => match find_user(ctx, value).await? {
                    Some((user, _)) => user,
                    None => continue,
                },
            }
        };
        if repo::accounts::get_user_by_id(&ctx.database, &user)
            .await?
            .is_some()
        {
            out.push(user);
        }
    }
    Ok(out)
}

async fn list_groups(ctx: &Ctx, query: &str) -> Result<Response> {
    let (start, count) = paging(query)?;
    let groups: Vec<(String, String, String)> = repo::identity::list_groups(&ctx.database)
        .await?
        .into_iter()
        .filter(|(provider, _, _)| provider == PROVIDER)
        .collect();
    let total = groups.len() as u64;
    let page = groups
        .into_iter()
        .skip((start - 1) as usize)
        .take(count as usize);
    let mut resources = Vec::new();
    for (_, group_id, _) in page {
        if let Some(document) = group_document(ctx, &group_id, PROVIDER).await? {
            resources.push(document);
        }
    }
    Ok(scim_json(
        StatusCode::OK,
        &json!({
            "schemas": [SCHEMA_LIST],
            "totalResults": total,
            "startIndex": start,
            "itemsPerPage": resources.len(),
            "Resources": resources,
        }),
    ))
}

async fn get_group(ctx: &Ctx, id: &str) -> Result<Response> {
    match group_document(ctx, id, PROVIDER).await? {
        Some(document) => Ok(scim_json(StatusCode::OK, &document)),
        None => Ok(scim_error(StatusCode::NOT_FOUND, "Group not found")),
    }
}

async fn create_group(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let map = body(&request)?;
    let display = string_field(&map, "displayName")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                ErrorKind::Unknown,
                "displayName is required",
            )
        })?;
    let group_id = string_field(&map, "externalId").unwrap_or_else(|| display.clone());
    let members = resolve_members(ctx, &member_values(&map)).await?;

    let tx = ctx
        .database
        .begin()
        .await
        .map_err(crate::auth::login::db_err)?;
    repo::identity::upsert_idp_group(&tx, PROVIDER, &group_id, &display).await?;
    for member in &members {
        repo::identity::add_group_member(&tx, PROVIDER, &group_id, member).await?;
    }
    tx.commit().await.map_err(crate::auth::login::db_err)?;

    let document = group_document(ctx, &group_id, PROVIDER)
        .await?
        .unwrap_or(JsonValue::Null);
    let mut response = scim_json(StatusCode::CREATED, &document);
    if let Ok(location) = header::HeaderValue::from_str(&format!("/scim/v2/Groups/{group_id}")) {
        response.headers_mut().insert(header::LOCATION, location);
    }
    Ok(response)
}

async fn replace_group(ctx: &Ctx, request: HttpRequest<Bytes>, id: &str) -> Result<Response> {
    if group_document(ctx, id, PROVIDER).await?.is_none() {
        return Ok(scim_error(StatusCode::NOT_FOUND, "Group not found"));
    }
    let map = body(&request)?;
    let display = display_name(&map).unwrap_or_else(|| id.to_owned());
    let members = resolve_members(ctx, &member_values(&map)).await?;
    let tx = ctx
        .database
        .begin()
        .await
        .map_err(crate::auth::login::db_err)?;
    repo::identity::upsert_idp_group(&tx, PROVIDER, id, &display).await?;
    repo::identity::delete_group_members(&tx, PROVIDER, id).await?;
    for member in &members {
        repo::identity::add_group_member(&tx, PROVIDER, id, member).await?;
    }
    tx.commit().await.map_err(crate::auth::login::db_err)?;
    Ok(scim_json(
        StatusCode::OK,
        &group_document(ctx, id, PROVIDER)
            .await?
            .unwrap_or(JsonValue::Null),
    ))
}

async fn patch_group(ctx: &Ctx, request: HttpRequest<Bytes>, id: &str) -> Result<Response> {
    if group_document(ctx, id, PROVIDER).await?.is_none() {
        return Ok(scim_error(StatusCode::NOT_FOUND, "Group not found"));
    }
    let map = body(&request)?;
    let operations = map
        .get("Operations")
        .or_else(|| map.get("operations"))
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                ErrorKind::Unknown,
                "Operations is required",
            )
        })?;
    for operation in operations {
        let Some(operation) = operation.as_object() else {
            continue;
        };
        let op = operation
            .get("op")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let value = operation.get("value").cloned().unwrap_or(JsonValue::Null);
        if op == "remove" {
            for user in
                resolve_members(ctx, &[value.as_str().unwrap_or_default().to_owned()]).await?
            {
                repo::identity::remove_group_member(&ctx.database, PROVIDER, id, &user).await?;
            }
            continue;
        }
        // `add` / `replace` with either a bare value or `{ members: [...] }`.
        let values = match &value {
            JsonValue::String(value) => vec![value.clone()],
            JsonValue::Object(map) => member_values(map),
            _ => Vec::new(),
        };
        for user in resolve_members(ctx, &values).await? {
            repo::identity::add_group_member(&ctx.database, PROVIDER, id, &user).await?;
        }
        if let Some(display) = display_name(value.as_object().unwrap_or(&Map::new())) {
            repo::identity::upsert_idp_group(&ctx.database, PROVIDER, id, &display).await?;
        }
    }
    Ok(scim_json(
        StatusCode::OK,
        &group_document(ctx, id, PROVIDER)
            .await?
            .unwrap_or(JsonValue::Null),
    ))
}

async fn delete_group(ctx: &Ctx, id: &str) -> Result<Response> {
    if group_document(ctx, id, PROVIDER).await?.is_none() {
        return Ok(scim_error(StatusCode::NOT_FOUND, "Group not found"));
    }
    repo::identity::delete_idp_group(&ctx.database, PROVIDER, id).await?;
    Ok(empty(StatusCode::NO_CONTENT))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use http::Method;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, LdapConfig, MediaConfig, RegistrationConfig, ThreepidConfig,
        TurnConfig,
    };
    use shitpost_data::repo::{accounts, auth as auth_repo};
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};

    use super::*;
    use crate::Ctx;

    const TOKEN: &str = "scim-secret";

    fn split_sql(sql: &str) -> Vec<String> {
        let mut stripped = String::new();
        for line in sql.lines() {
            match line.find("--") {
                Some(index) => stripped.push_str(&line[..index]),
                None => stripped.push_str(line),
            }
            stripped.push('\n');
        }
        stripped
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.unwrap();
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../shitpost-data/src/migrations");
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "sql"))
            .collect();
        files.sort();
        for file in files {
            let sql = std::fs::read_to_string(&file).unwrap();
            for statement in split_sql(&sql) {
                db.execute_unprepared(&statement)
                    .await
                    .unwrap_or_else(|error| panic!("{}: {error}", file.display()));
            }
        }
        db
    }

    async fn test_ctx() -> Ctx {
        let config = shitpost_core::Config {
            public_base_url: None,
            idp: IdpConfig {
                scim_token: Some(TOKEN.to_owned()),
                auto_provision: true,
                ..IdpConfig::default()
            },
            ldap: LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            threepid: ThreepidConfig::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: MediaConfig::default(),
            registration: RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: true,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: Duration::from_secs(3600),
            },
            turn: Box::new(TurnConfig::default()),
            ephemeral: EphemeralConfig {
                typing_timeout: Duration::from_secs(120),
                presence_timeout: Duration::from_secs(60),
            },

            ..Default::default()
        };
        Ctx::new(config, test_db().await).await.unwrap()
    }

    fn request(
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<JsonValue>,
    ) -> HttpRequest<Bytes> {
        let mut builder = HttpRequest::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        match body {
            Some(body) => builder
                .header(header::CONTENT_TYPE, "application/scim+json")
                .body(Bytes::from(body.to_string()))
                .unwrap(),
            None => builder.body(Bytes::new()).unwrap(),
        }
    }

    async fn response(response: Response) -> (StatusCode, JsonValue) {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(JsonValue::Null),
        )
    }

    async fn create(ctx: &Ctx, user: &str) -> (StatusCode, JsonValue) {
        response(
            handle(
                ctx,
                request(
                    Method::POST,
                    "/scim/v2/Users",
                    Some(TOKEN),
                    Some(json!({ "userName": user, "externalId": format!("ext-{user}"), "password": "secret-pass" })),
                ),
            )
            .await,
        )
        .await
    }

    #[tokio::test]
    async fn bearer_token_is_required() {
        let ctx = test_ctx().await;
        let (status, body) =
            response(handle(&ctx, request(Method::GET, "/scim/v2/Users", None, None)).await).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body["detail"].is_string());

        let (status, _) = response(
            handle(
                &ctx,
                request(Method::GET, "/scim/v2/Users", Some("wrong"), None),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn create_list_and_filter_a_user() {
        let ctx = test_ctx().await;
        let (status, user) = create(&ctx, "alice").await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(user["userName"], "alice");
        assert_eq!(user["externalId"], "ext-alice");

        let (status, list) = response(
            handle(
                &ctx,
                request(
                    Method::GET,
                    "/scim/v2/Users?filter=userName%20eq%20%22alice%22",
                    Some(TOKEN),
                    None,
                ),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list["totalResults"], 1);

        let (status, list) = response(
            handle(
                &ctx,
                request(
                    Method::GET,
                    "/scim/v2/Users?filter=externalId%20eq%20%22ext-alice%22",
                    Some(TOKEN),
                    None,
                ),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list["totalResults"], 1);
    }

    #[tokio::test]
    async fn duplicate_user_and_external_id_conflict() {
        let ctx = test_ctx().await;
        assert_eq!(create(&ctx, "alice").await.0, StatusCode::CREATED);
        assert_eq!(create(&ctx, "alice").await.0, StatusCode::CONFLICT);
        assert_eq!(create(&ctx, "bob").await.0, StatusCode::CREATED);

        let (status, _) = response(
            handle(
                &ctx,
                request(
                    Method::POST,
                    "/scim/v2/Users",
                    Some(TOKEN),
                    Some(json!({ "userName": "carol", "externalId": "ext-bob" })),
                ),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn deactivation_revokes_tokens_and_reactivation_restores() {
        let ctx = test_ctx().await;
        let (_, user) = create(&ctx, "alice").await;
        let id = user["id"].as_str().unwrap();
        auth_repo::add_access_token_to_user(
            &ctx.database,
            id,
            "live-token",
            Some("DEV"),
            None,
            None,
            None,
        )
        .await
        .unwrap();

        let (status, patched) = response(
            handle(
                &ctx,
                request(
                    Method::PATCH,
                    &format!("/scim/v2/Users/{id}"),
                    Some(TOKEN),
                    Some(json!({ "schemas": [SCHEMA_PATCH], "Operations": [{ "op": "replace", "path": "active", "value": false }] })),
                ),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(patched["active"], false);
        assert!(
            auth_repo::get_user_by_access_token(&ctx.database, "live-token")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            accounts::get_user_deactivated_status(&ctx.database, id)
                .await
                .unwrap()
        );

        let (status, _) = response(
            handle(
                &ctx,
                request(
                    Method::DELETE,
                    &format!("/scim/v2/Users/{id}"),
                    Some(TOKEN),
                    None,
                ),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(
            accounts::get_user_deactivated_status(&ctx.database, id)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn groups_round_trip_membership() {
        let ctx = test_ctx().await;
        let (_, user) = create(&ctx, "alice").await;
        let id = user["id"].as_str().unwrap();

        let (status, group) = response(
            handle(
                &ctx,
                request(
                    Method::POST,
                    "/scim/v2/Groups",
                    Some(TOKEN),
                    Some(json!({ "displayName": "engineers", "members": [{ "value": id }] })),
                ),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let group_id = group["id"].as_str().unwrap();
        assert_eq!(
            group["members"].as_array().unwrap()[0]["value"],
            JsonValue::String(id.to_owned())
        );

        let (status, _) = response(
            handle(
                &ctx,
                request(
                    Method::PATCH,
                    &format!("/scim/v2/Groups/{group_id}"),
                    Some(TOKEN),
                    Some(json!({ "Operations": [{ "op": "remove", "value": id }] })),
                ),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            repo::identity::group_members(&ctx.database, PROVIDER, group_id)
                .await
                .unwrap()
                .len(),
            0
        );

        let (status, _) = response(
            handle(
                &ctx,
                request(
                    Method::DELETE,
                    &format!("/scim/v2/Groups/{group_id}"),
                    Some(TOKEN),
                    None,
                ),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(
            group_document(&ctx, group_id, PROVIDER)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn unsupported_filters_are_400() {
        let ctx = test_ctx().await;
        let (status, _) = response(
            handle(
                &ctx,
                request(
                    Method::GET,
                    "/scim/v2/Users?filter=userName%20sw%20%22a%22",
                    Some(TOKEN),
                    None,
                ),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}
