//! Shared authentication: login flows, UIAA, and the durable txnId cache.
//!
//! Synapse's cut: `handlers/login.py`, `handlers/auth.py`,
//! `handlers/ui_auth.py`, `rest/client/transactions.py`. Every one of these is a free function on
//! [`crate::Ctx`] — nothing here holds a session map, a linearizer, or a
//! "current user".
//!
//! * [`login`] — password / token / guest / reauth flows, password hashing,
//!   opaque token minting, and request authentication.
//! * [`uia`] — UIAA session checks. Failures are
//!   bare `UiaaInfo` 401 bodies via `ApiError` — the only error type.
//! * [`fallback`] — the `/auth/{stagetype}/fallback/web` HTML page that
//!   completes an out-of-band stage on an existing session.
//! * [`txn`] — `fetch_or_execute`, the durable `http_txn_id` wrapper.

pub mod fallback;
pub mod login;
pub mod reaper;
pub mod session_store;
pub mod txn;
pub mod uia;
