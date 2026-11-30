//! `profiles` — public profile of a local user.
//!
//! Schema: `docs/design/schema-accounts.json`, Synapse
//! `storage/schema/main/full_schemas/72/full.sql.postgres:567-571` plus
//! `delta/88/01_custom_profile_fields.sql` (`fields`).
//!
//! Primary key: (user_id), the full MXID. Synapse keys the table on the
//! localpart with a redundant `full_user_id` (delta 76/01); we keep one key
//! (design divergence, not CS-visible).
//!
//! `fields` is a JSON object of custom profile field name -> string value
//! (MSC profile fields), stored as canonical JSON text. Synapse uses JSONB;
//! TEXT is the backend-neutral carrier and is not CS-visible. The column is
//! deliberately a `String` because the workspace's `sea-orm` dependency does
//! not enable `with-json` (so `serde_json::Value` is not a legal column type
//! yet); the repository layer serialises with `serde_json` and the CS shape
//! (`serde_json::Map`) is unchanged. When `sea-orm/with-json` lands, this
//! column can become `Json` with no other change.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "profiles")]
pub struct Model {
    /// Full MXID.
    #[sea_orm(primary_key)]
    pub user_id: String,
    pub displayname: Option<String>,
    pub avatar_url: Option<String>,
    /// Custom profile fields as canonical JSON text (object of name ->
    /// string value). See the module comment for why this is `String`.
    pub fields: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
