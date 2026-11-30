//! `user_directory_search` — full-text index backing POST /user_directory/search.
//!
//! Synapse is BACKEND-SPLIT here: PostgreSQL stores a `vector tsvector` with a
//! GIN index (`full.sql.postgres:886-889`, `delta/42/user_dir.py
//! POSTGRES_TABLE`), SQLite stores `value` in an fts4 virtual table
//! (`full.sql.sqlite:107`, `SQLITE_TABLE`). One portable row shape: `value`
//! holds the searchable string as lowercased alphanumeric tokens of
//! localpart + domain + filtered display_name, space-joined — exactly the
//! tokens an FTS index would hold — and `repo::directory::search_user_dir`
//! matches it with portable word-prefix SQL. See
//! `migrations/1400_directory.sql` for the portability note.
//!
//! Primary key: Synapse declares no table `PRIMARY KEY`; the natural key is
//! the unique index `user_directory_search_user_idx (user_id)`, marked
//! `primary_key` here for upsert conflict targets.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "user_directory_search")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: String,
    pub value: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
