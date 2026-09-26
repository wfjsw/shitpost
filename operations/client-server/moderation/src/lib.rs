//! Generated from Matrix OpenAPI service `moderation`.

pub mod endpoints;
mod routes;

pub use routes::routes;

pub const SERVICE: &str = "moderation";
pub const SOURCE_CATEGORIES: &[&str] = &["admin", "report_content", "support"];
