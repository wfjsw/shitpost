//! Generated from Matrix OpenAPI service `room-membership`.

pub mod endpoints;
mod routes;

pub use routes::routes;

pub const SERVICE: &str = "room-membership";
pub const SOURCE_CATEGORIES: &[&str] = &[
    "banning",
    "inviting",
    "joining",
    "kicking",
    "knocking",
    "leaving",
    "list_joined_rooms",
    "mutual_rooms",
    "third_party_membership",
];
