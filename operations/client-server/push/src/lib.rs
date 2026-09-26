//! Generated from Matrix OpenAPI service `push`.

pub mod endpoints;
mod routes;

pub use routes::routes;

pub const SERVICE: &str = "push";
pub const SOURCE_CATEGORIES: &[&str] = &["pusher", "pushrules"];
