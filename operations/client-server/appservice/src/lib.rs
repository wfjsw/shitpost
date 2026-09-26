//! Generated from Matrix OpenAPI service `appservice`.

pub mod endpoints;
mod routes;

pub use routes::routes;

pub const SERVICE: &str = "appservice";
pub const SOURCE_CATEGORIES: &[&str] = &["appservice_ping", "appservice_room_directory"];
