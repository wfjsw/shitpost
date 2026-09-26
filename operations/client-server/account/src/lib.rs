//! Generated from Matrix OpenAPI service `account`.

pub mod endpoints;
mod routes;

pub use routes::routes;

pub const SERVICE: &str = "account";
pub const SOURCE_CATEGORIES: &[&str] = &[
    "account-data",
    "account_deactivation",
    "administrative_contact",
    "device_management",
    "password_management",
    "whoami",
];
