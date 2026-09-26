//! Generated from Matrix OpenAPI service `sync`.

pub mod endpoints;
mod routes;

pub use routes::routes;

pub const SERVICE: &str = "sync";
pub const SOURCE_CATEGORIES: &[&str] = &[
    "filter",
    "notifications",
    "old_sync",
    "peeking_events",
    "read_markers",
    "presence",
    "receipts",
    "sync",
    "to_device",
    "typing",
];
