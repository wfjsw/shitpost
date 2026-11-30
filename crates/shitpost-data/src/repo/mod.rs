//! Free-function repositories, one module per domain plus `persist`.
//!
//! Repositories read like Synapse storage methods (`get_room`,
//! `persist_events`, `store_room`, ...) and are FREE FUNCTIONS taking
//! `&impl ConnectionTrait` or `&DatabaseTransaction`. No `&self`, no
//! repository struct, no cached handle — a repository is a pure function of
//! its connection and its arguments (the stateless contract).
//!
//! Multi-statement writes that need atomicity take the caller's transaction
//! (see [`persist`]); nothing hides a Linearizer.
//!
//! Shared row structs (`UserInfo`, `StoredEvent`, ...) live in
//! `shitpost_core::types` and are re-exported here so a domain module needs
//! one import for the cross-domain vocabulary.

pub mod account_data;
pub mod accounts;
pub mod appservice;
pub mod auth;
pub mod devices;
pub mod directory;
pub mod ephemeral;
pub mod events;
pub mod keys;
pub mod media;
pub mod moderation;
pub mod persist;
pub mod push;
pub mod relations;
pub mod rooms;
pub mod state;
pub mod streams;
pub mod threads;
pub mod to_device;

pub use events::plain_text_topic;
pub use shitpost_core::types::{
    DeviceKeysRow, DeviceRow, PersistResult, ProfileInfo, StoredEvent, TokenLookupResult, UserInfo,
};
