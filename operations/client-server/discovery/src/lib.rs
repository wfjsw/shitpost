//! Generated from Matrix OpenAPI service `discovery`.

pub mod endpoints;
mod routes;

pub use routes::routes;

pub const SERVICE: &str = "discovery";
pub const SOURCE_CATEGORIES: &[&str] = &["capabilities", "policy_server", "versions", "wellknown"];
