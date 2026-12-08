//! One SeaORM module per table (not per domain).
//!
//! Entities are pure row shapes. They hold no repository methods and no
//! state — the repository cut is `crate::repo`. Shared column aliases live
//! here so every module is one import away from the vocabulary:
//!
//! * [`Ts`] — Unix milliseconds. Never `NaiveDateTime`.
//! * [`Json`] — JSON column payload.
//! * [`Idx`] — stream / sequence ids.
//!
//! `Relation` is empty on every entity: the schema has NO FOREIGN KEYs
//! (Synapse parity). Cascade deletes are repository-level and happen in the
//! same explicit transaction. Composite primary keys repeat
//! `#[sea_orm(primary_key, ...)]` on each part. Enumerations are plain
//! `String` columns (membership, receipt_type, keytype, ...) matching
//! Synapse TEXT; parsing lives in `shitpost-core` types.
//!
//! Sticky domain: no tables, no entity module. The 1800 migration block is
//! reserved so a later sticky surface does not renumber (see
//! `migrations/1800_sticky.sql`).

pub use sea_orm::entity::prelude::*;

/// Unix milliseconds since the epoch. Never a naive datetime.
pub type Ts = i64;
/// JSON column payload. (SeaORM's `Json` alias is feature-gated; this is the
/// same type it names.)
pub type Json = serde_json::Value;
/// Stream / sequence ids.
pub type Idx = i64;

pub mod access_tokens;
pub mod account_data;
pub mod account_validity;
pub mod application_services;
pub mod application_services_state;
pub mod application_services_txns;
pub mod appservice_room_list;
pub mod appservice_stream_position;
pub mod blocked_rooms;
pub mod cache_invalidation_stream_by_instance;
pub mod current_state_delta_stream;
pub mod current_state_events;
pub mod dehydrated_devices;
pub mod deleted_pushers;
pub mod device_inbox;
pub mod device_lists_changes_in_room;
pub mod device_lists_remote_cache;
pub mod device_lists_remote_extremities;
pub mod device_lists_remote_resync;
pub mod device_lists_stream;
pub mod devices;
pub mod e2e_cross_signing_keys;
pub mod e2e_cross_signing_signatures;
pub mod e2e_device_keys_json;
pub mod e2e_fallback_keys_json;
pub mod e2e_one_time_keys_json;
pub mod e2e_room_keys;
pub mod e2e_room_keys_versions;
pub mod erased_users;
pub mod event_auth;
pub mod event_auth_chain_links;
pub mod event_auth_chains;
pub mod event_edges;
pub mod event_forward_extremities;
pub mod event_json;
pub mod event_labels;
pub mod event_push_actions;
pub mod event_push_actions_staging;
pub mod event_push_summary;
pub mod event_push_summary_last_receipt_stream_id;
pub mod event_push_summary_stream_ordering;
pub mod event_relations;
pub mod event_reports;
pub mod event_search;
pub mod event_to_state_groups;
pub mod event_txn_id_device_id;
pub mod events;
pub mod group_permissions;
pub mod http_txn_id;
pub mod idp_group_sync;
pub mod idp_groups;
pub mod idp_sessions;
pub mod ignored_users;
pub mod instance_map;
pub mod local_current_membership;
pub mod local_media_repository;
pub mod local_media_repository_thumbnails;
pub mod local_media_repository_url_cache;
pub mod login_tokens;
pub mod membership_projection;
pub mod open_id_tokens;
pub mod per_user_experimental_features;
pub mod presence_stream;
pub mod profiles;
pub mod push_rules;
pub mod push_rules_enable;
pub mod push_rules_stream;
pub mod pushers;
pub mod quarantined_media_changes;
pub mod receipts_graph;
pub mod receipts_linearized;
pub mod redactions;
pub mod refresh_tokens;
pub mod registration_tokens;
pub mod remote_media_cache;
pub mod remote_media_cache_thumbnails;
pub mod room_account_data;
pub mod room_aliases;
pub mod room_depth;
pub mod room_memberships;
pub mod room_reports;
pub mod room_retention;
pub mod room_stats_current;
pub mod room_stats_earliest_token;
pub mod room_stats_state;
pub mod room_tags;
pub mod room_tags_revisions;
pub mod rooms;
pub mod sessions;
pub mod state_group_edges;
pub mod state_groups;
pub mod state_groups_state;
pub mod stream_ordering_to_exterm;
pub mod stream_positions;
pub mod stream_sequences;
pub mod thread_subscriptions;
pub mod threads;
pub mod threepid_validation_session;
pub mod threepid_validation_token;
pub mod ui_auth_sessions;
pub mod ui_auth_sessions_credentials;
pub mod ui_auth_sessions_ips;
pub mod user_directory;
pub mod user_directory_search;
pub mod user_external_ids;
pub mod user_filters;
pub mod user_id_seq;
pub mod user_idp_groups;
pub mod user_ips;
pub mod user_reports;
pub mod user_signature_stream;
pub mod user_threepid_id_server;
pub mod user_threepids;
pub mod users;
pub mod users_in_public_rooms;
pub mod users_pending_deactivation;
pub mod users_who_share_private_rooms;
pub mod worker_locks;
pub mod worker_read_write_locks;
pub mod worker_read_write_locks_mode;
