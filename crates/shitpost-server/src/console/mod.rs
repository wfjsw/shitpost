//! Console routes that live outside the generated operation catalog.
//!
//! The generator owns `operations/` and replaces it wholesale on every run,
//! so these two routers are kept here instead: the admin servlets behind
//! `/_shitpost/admin/*` and the SSO callback leg at
//! `/_matrix/client/v3/login/sso/callback/{idpId}`. Neither route set is in
//! the OpenAPI specs (the catalog stops at the redirect and at the two Matrix
//! admin endpoints), so the generated `main.rs` for the `authentication`
//! service merges [`routes`] into its generated table.

pub mod admin;
pub mod callback;

use crate::ServiceState;

/// Both extra route sets, for merging into the generated authentication
/// router.
pub fn routes() -> axum::Router<ServiceState> {
    admin::routes().merge(callback::routes())
}
