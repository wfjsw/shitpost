//! `m.room.server_acl` enforcement for inbound federation.
//!
//! Spec: server-server API, "Server Access Control Lists (ACLs)". ACLs are
//! checked for every protected endpoint prefix and, for `/send`, per PDU and
//! per room-scoped EDU. A denied server gets `403 M_FORBIDDEN`; a denied PDU is
//! ignored with the error recorded against its event id.
//!
//! The match is deterministic and anchored: `*` matches any run of characters,
//! `?` one character, both case-insensitively. Deny wins over allow, `allow`
//! defaults to `["*"]`, and `allow_ip_literals` (default `true`) rejects IP
//! literals before either list is consulted.

use serde_json::Value;
use shitpost_core::{ApiError, Result};

use crate::Ctx;

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

/// The room's current `m.room.server_acl` event body, if it has one.
async fn acl_event(ctx: &Ctx, room_id: &str) -> Result<Option<Value>> {
    let id = shitpost_data::repo::state::get_current_state_event_id(
        &ctx.database,
        room_id,
        "m.room.server_acl",
        "",
    )
    .await
    .map_err(db)?;
    let Some(id) = id else {
        return Ok(None);
    };
    let Some(body) = shitpost_data::repo::events::get_event_json(&ctx.database, id.as_str())
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    Ok(serde_json::from_str(&body).ok())
}

/// Does `server` satisfy one glob pattern? Anchored, case-insensitive, `*`
/// any run, `?` exactly one character.
fn glob_matches(pattern: &str, server: &str) -> bool {
    let pattern: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let server: Vec<char> = server.to_ascii_lowercase().chars().collect();
    let (mut p, mut s) = (0usize, 0usize);
    let (mut star, mut resume) = (None, 0usize);
    while s < server.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some(p);
                resume = s;
                p += 1;
            }
            Some('?') => {
                p += 1;
                s += 1;
            }
            Some(c) if *c == server[s] => {
                p += 1;
                s += 1;
            }
            _ => match star {
                Some(at) => {
                    p = at + 1;
                    resume += 1;
                    s = resume;
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

/// Evaluate an `m.room.server_acl` content against one server name.
///
/// Missing `allow` means `["*"]`; a non-array list is treated as absent.
/// Deny is consulted first so an entry in both lists is denied.
pub fn content_allows(content: &Value, server: &str) -> bool {
    let allow_ip_literals = content
        .get("allow_ip_literals")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if !allow_ip_literals
        && <&ruma::ServerName>::try_from(server).is_ok_and(|name| name.is_ip_literal())
    {
        return false;
    }
    // Server names and patterns compare case-insensitively; normalise both
    // (the IP-literal test above runs on the original spelling).
    let server = server.to_ascii_lowercase();
    let list = |name: &str| {
        content
            .get(name)
            .and_then(Value::as_array)
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_ascii_lowercase)
                    .collect::<Vec<String>>()
            })
            .unwrap_or_default()
    };
    let deny = list("deny");
    let allow = list("allow");
    let denied = deny.iter().any(|pattern| glob_matches(pattern, &server));
    if denied {
        return false;
    }
    let allowed = if allow.is_empty() {
        vec!["*".to_owned()]
    } else {
        allow
    };
    allowed.iter().any(|pattern| glob_matches(pattern, &server))
}

/// Reject `origin` when the room ACL denies it. No ACL event allows everyone.
pub async fn enforce(ctx: &Ctx, origin: &str, room_id: &str) -> Result<()> {
    let Some(event) = acl_event(ctx, room_id).await? else {
        return Ok(());
    };
    let content = &event["content"];
    if content_allows(content, origin) {
        Ok(())
    } else {
        Err(ApiError::forbidden(format!(
            "Server {origin} is denied access to the room"
        )))
    }
}

/// Reject a PDU whose sender's server is denied by its room's ACL.
pub async fn enforce_pdu(ctx: &Ctx, pdu: &Value) -> Result<()> {
    let Some(room_id) = pdu["room_id"].as_str() else {
        return Ok(());
    };
    let Some(server) = pdu["sender"]
        .as_str()
        .and_then(|sender| sender.parse::<ruma::OwnedUserId>().ok())
        .map(|user| user.server_name().to_string())
    else {
        return Ok(());
    };
    enforce(ctx, &server, room_id).await
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::glob_matches;

    #[test]
    fn glob_is_anchored_and_case_insensitive() {
        assert!(glob_matches("*", "example.org"));
        assert!(glob_matches("example.*", "EXAMPLE.org"));
        assert!(glob_matches("*.example.org", "a.example.org"));
        assert!(glob_matches("ex?mple.org", "example.org"));
        assert!(!glob_matches("example.org", "example.org.evil"));
        assert!(!glob_matches("example.org", "evil-example.org"));
        assert!(!glob_matches("exa?ple.org", "exaample.org"));
        assert!(glob_matches("*example.org", "example.org"));
    }

    #[test]
    fn deny_wins_and_allow_defaults_to_everything() {
        use super::content_allows;
        assert!(content_allows(&json!({}), "example.org"));
        assert!(content_allows(&json!({"allow": ["*"]}), "example.org"));
        assert!(!content_allows(
            &json!({"deny": ["example.org"]}),
            "example.org"
        ));
        assert!(!content_allows(
            &json!({"allow": ["*.example.org"], "deny": ["evil.example.org"]}),
            "evil.example.org"
        ));
        assert!(content_allows(
            &json!({"allow": ["example.org"], "deny": ["evil.example.org"]}),
            "example.org"
        ));
        assert!(!content_allows(
            &json!({"allow": ["*"], "deny": ["*"]}),
            "example.org"
        ));
        assert!(!content_allows(
            &json!({"allow_ip_literals": false}),
            "1.2.3.4"
        ));
        assert!(content_allows(
            &json!({"allow_ip_literals": false}),
            "example.org"
        ));
    }

    #[test]
    fn mixed_case_servers_and_patterns_match_case_insensitively() {
        use super::content_allows;
        // Deny patterns and server names in any casing deny.
        assert!(!content_allows(
            &json!({"deny": ["EXAMPLE.ORG"]}),
            "Example.Org"
        ));
        assert!(!content_allows(
            &json!({"allow": ["*.example.org"], "deny": ["EVIL.Example.ORG"]}),
            "Evil.example.org"
        ));
        // Allow patterns in any casing allow.
        assert!(content_allows(
            &json!({"allow": ["EXAMPLE.*"]}),
            "Example.Org"
        ));
        assert!(content_allows(
            &json!({"allow": ["other.org", "*.EXAMPLE.ORG"]}),
            "a.example.org"
        ));
        // The IP-literal test still runs before the case fold.
        assert!(!content_allows(
            &json!({"allow_ip_literals": false, "allow": ["*"]}),
            "127.0.0.1"
        ));
    }
}
