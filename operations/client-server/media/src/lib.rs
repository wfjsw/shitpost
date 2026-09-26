//! Generated from Matrix OpenAPI service `media`.

pub mod endpoints;
mod routes;

pub use routes::routes;

pub const SERVICE: &str = "media";
pub const SOURCE_CATEGORIES: &[&str] = &["authed-content-repo", "content-repo"];
