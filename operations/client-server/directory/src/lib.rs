//! Generated from Matrix OpenAPI service `directory`.

pub mod endpoints;
mod routes;

pub use routes::routes;

pub const SERVICE: &str = "directory";
pub const SOURCE_CATEGORIES: &[&str] = &[
    "directory",
    "list_public_rooms",
    "search",
    "space_hierarchy",
    "users",
];
