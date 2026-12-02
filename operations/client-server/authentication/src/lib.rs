//! Generated from Matrix OpenAPI service `authentication`.

pub mod admin;
pub mod callback;
pub mod endpoints;
mod routes;

pub use routes::routes;

pub const SERVICE: &str = "authentication";
pub const SOURCE_CATEGORIES: &[&str] = &[
    "login",
    "login_token",
    "logout",
    "oauth_server_metadata",
    "openid",
    "refresh",
    "registration",
    "registration_tokens",
    "sso_login_redirect",
];
