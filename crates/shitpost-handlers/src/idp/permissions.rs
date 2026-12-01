//! Permission checks used by the enforcement points.
//!
//! One place answers "may this user do X": the `users.admin` flag OR a
//! `group_permissions` row reachable through `user_idp_groups`, plus the
//! configured `default_permissions` for everyone. Every handler calls
//! [`require`], never the repo directly, so the defaults and the admin union
//! are applied consistently.

use shitpost_core::Permission;
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;

use crate::Ctx;

/// Does the configuration grant `permission` to every account?
fn is_default(ctx: &Ctx, permission: Permission) -> bool {
    ctx.config.idp.default_permissions.contains(&permission)
}

/// Does the user hold `permission`?
pub async fn has(ctx: &Ctx, user_id: &str, permission: Permission) -> Result<bool> {
    if permission == Permission::ServerAdmin
        && repo::accounts::is_server_admin(&ctx.database, user_id).await?
    {
        return Ok(true);
    }
    if is_default(ctx, permission) {
        return Ok(true);
    }
    repo::identity::has_permission(&ctx.database, user_id, permission).await
}

/// [`has`], as the `403 M_FORBIDDEN` an endpoint returns.
pub async fn require(ctx: &Ctx, user_id: &str, permission: Permission) -> Result<()> {
    if has(ctx, user_id, permission).await? {
        Ok(())
    } else {
        Err(ApiError::forbidden(format!(
            "This account lacks the {} permission",
            permission.as_str()
        )))
    }
}

/// Server-admin check for the admin servlets: the flag, the group grant, or
/// nothing.
pub async fn is_server_admin(ctx: &Ctx, user_id: &str) -> Result<bool> {
    has(ctx, user_id, Permission::ServerAdmin).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_permission_strings_do_not_parse() {
        assert_eq!(
            Permission::parse("server_admin"),
            Some(Permission::ServerAdmin)
        );
        assert_eq!(Permission::parse("nope"), None);
    }
}
