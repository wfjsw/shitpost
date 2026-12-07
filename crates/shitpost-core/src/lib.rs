//! The contract every other layer names.
//!
//! Types here are the things a handler, a repository, and a generated route
//! all need to say to each other without any of them depending on the others.
//! See `docs/ARCHITECTURE.md` for the rules these types encode — in particular
//! the stateless contract and the three storage tiers.
//!
//! This crate deliberately holds no IO. It cannot reach the database, Redis,
//! or memcached, which is what keeps `Ctx` (in `shitpost-handlers`) honest
//! about what "state" an operation is allowed to see.

pub mod cluster;
pub mod config;
pub mod error;
pub mod room_version;
pub mod token;
pub mod types;

pub use config::Config;
pub use error::{ApiError, Result};
pub use token::{
    MultiWriterStreamToken, RoomStreamToken, StreamInstances, StreamToken, TokenError,
};
pub use types::{GeneratedEndpoint, Permission, Session};

pub use ruma;
