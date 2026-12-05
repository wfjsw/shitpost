//! Console routes that live outside the generated operation catalog.
//!
//! The generator owns `operations/` and replaces it wholesale on every run,
//! so these routers are kept here instead: the admin servlets behind
//! `/_shitpost/admin/*`, the SSO callback at
//! `/_matrix/client/v3/login/sso/callback/{idpId}` and the SCIM v2
//! provisioning server at `/scim/v2`. None of them is in the OpenAPI specs,
//! so the generated `main.rs` for the `authentication` service merges
//! [`routes`] into its generated table.

pub mod admin;
pub mod callback;
pub mod scim;

use crate::ServiceState;

/// Every extra route set, for merging into the generated authentication
/// router.
pub fn routes() -> axum::Router<ServiceState> {
    admin::routes()
        .merge(callback::routes())
        .merge(scim::routes())
}
