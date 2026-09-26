//! Generated from Matrix OpenAPI service `keys`.

pub mod endpoints;
mod routes;

pub use routes::routes;

pub const SERVICE: &str = "keys";
pub const SOURCE_CATEGORIES: &[&str] = &["cross_signing", "key_backup", "keys"];
