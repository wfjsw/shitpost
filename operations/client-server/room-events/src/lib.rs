//! Generated from Matrix OpenAPI service `room-events`.

pub mod endpoints;
mod routes;

pub use routes::routes;

pub const SERVICE: &str = "room-events";
pub const SOURCE_CATEGORIES: &[&str] = &[
    "event_context",
    "message_pagination",
    "redaction",
    "relations",
    "room_event_by_timestamp",
    "room_initial_sync",
    "room_send",
    "tags",
    "threads_list",
];
