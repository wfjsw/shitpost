-- 0150_accounts_experimental.sql — per-user experimental feature overlays.
--
-- Synapse source: storage/schema/main/delta/76/03_per_user_experimental_features.sql
-- (read/written by storage/databases/main/experimental_features.py:
--  `list_enabled_features`, `set_features_for_user`, `is_feature_enabled`).
-- Lives in the accounts block (0100-0199) because the rows are per-user
-- settings on `users.name`, and it is a *later* table of that domain — see
-- docs/design/placement.json migration_blocks ("later tables land at
-- NNNN_<domain>_<topic>").
--
-- Portability rules applied here (same as 0100_accounts.sql):
--   * NO FOREIGN KEY. Synapse declares
--     `FOREIGN KEY (user_id) REFERENCES users(name)`; the project convention
--     is FK-free (cascade deletes are explicit repository calls) and SQLite
--     tests run this file without the users table present.
--   * `enabled BOOLEAN NOT NULL DEFAULT FALSE` — Synapse's
--     `BOOLEAN DEFAULT FALSE`, tightened NOT NULL so the column is total
--     (a NULL and a FALSE read the same in `is_feature_enabled`, and the
--     write path always sets the value).
--   * Enumerations are TEXT: `feature` is the feature's name string
--     (Synapse's `ExperimentalFeature` enum serializes to its value).

CREATE TABLE per_user_experimental_features (
    user_id TEXT NOT NULL,
    feature TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    CONSTRAINT per_user_experimental_features_pkey PRIMARY KEY (user_id, feature)
);