//! Generated from Matrix OpenAPI service `rooms`.

pub mod endpoints;
mod routes;

pub use routes::routes;

pub const SERVICE: &str = "rooms";
pub const SOURCE_CATEGORIES: &[&str] = &[
    "create_room",
    "room_state",
    "room_summary",
    "room_upgrades",
    "rooms",
];
