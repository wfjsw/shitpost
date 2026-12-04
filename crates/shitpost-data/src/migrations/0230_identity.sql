-- 0230_identity: identity-federation tables.
--
-- Domain: auth (identity federation). See docs/design/identity-federation.md.
--
-- Shape summary:
--
--   * `idp_groups`      — the catalogue of groups an IdP reports, per provider.
--   * `user_idp_groups` — which groups a local account currently holds.
--   * `group_permissions` — the ACL: which group grants which permission.
--   * `idp_sessions`    — one in-flight authorization (state/nonce/PKCE), the
--                         durable replacement for a process-local cache.
--
-- `user_external_ids` already exists (accounts domain, 0100_accounts.sql); the
-- provider/external-id mapping lives there and this file only references it.
--
-- Portability rules applied
--
--   * No FOREIGN KEYs (Synapse parity: none of its tables carry them). The
--     cascade from a deleted account to its group memberships is
--     repository-level and happens inside the same transaction.
--   * Timestamps are BIGINT Unix milliseconds (`Ts`), never datetime types.
--   * Enumerations are TEXT (permission names, provider ids) so PostgreSQL,
--     SQLite and MySQL accept the same text unchanged.
--   * Every statement is `IF NOT EXISTS`, so re-applying the file is a no-op.
--   * SQLite test facts (see repo/identity.rs): `CREATE TABLE IF NOT EXISTS`
--     and `CREATE UNIQUE INDEX IF NOT EXISTS` are both accepted, the BIGINT
--     columns store i64, and the one-shot UPDATE in `consume_idp_session`
--     relies on row-count semantics SeaORM already surfaces portably.
--
-- Synapse has no direct equivalent; the closest references are
-- `synapse/handlers/sso.py` (provider/groups) and the MAS-provisioning shape.
-- `user_external_ids` is the only Synapse table involved and it is unchanged.

CREATE TABLE IF NOT EXISTS idp_groups (
    -- Provider namespace, e.g. `oidc:https://idp.example.org`.
    provider TEXT NOT NULL,
    -- Group value as the IdP reports it (display name or stable group id).
    group_id TEXT NOT NULL,
    -- Human-readable label; falls back to group_id when the IdP has none.
    display_name TEXT NOT NULL,
    -- Creation time, Unix ms.
    created_ts BIGINT NOT NULL,
    PRIMARY KEY (provider, group_id)
);

CREATE TABLE IF NOT EXISTS user_idp_groups (
    -- Full MXID.
    user_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    group_id TEXT NOT NULL,
    -- When the membership was last granted, Unix ms.
    granted_ts BIGINT NOT NULL,
    PRIMARY KEY (user_id, provider, group_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS user_idp_groups_provider_group_idx
    ON user_idp_groups (user_id, provider, group_id);

CREATE TABLE IF NOT EXISTS group_permissions (
    provider TEXT NOT NULL,
    group_id TEXT NOT NULL,
    -- One of server_admin / create_rooms / media_upload /
    -- registration_bypass / rate_limit_login / rate_limit_register /
    -- rate_limit_media.
    permission TEXT NOT NULL,
    PRIMARY KEY (provider, group_id, permission)
);

CREATE UNIQUE INDEX IF NOT EXISTS group_permissions_permission_idx
    ON group_permissions (permission, provider, group_id);

CREATE TABLE IF NOT EXISTS idp_sessions (
    -- Random opaque id; the primary key.
    id TEXT NOT NULL PRIMARY KEY,
    -- Provider namespace the authorization was started for.
    provider TEXT NOT NULL,
    -- CSRF state echoed back by the IdP; single-use.
    state TEXT NOT NULL,
    -- OIDC nonce bound into the ID token.
    nonce TEXT NOT NULL,
    -- PKCE S256 code verifier (never leaves the server until the exchange).
    code_verifier TEXT NOT NULL,
    -- Where the client is returned after a successful login.
    redirect_url TEXT NOT NULL,
    -- Creation time, Unix ms.
    created_ts BIGINT NOT NULL,
    -- Absolute expiry, Unix ms.
    expiry_ts BIGINT NOT NULL,
    -- Set exactly once when the state is consumed.
    used_ts BIGINT
);

CREATE UNIQUE INDEX IF NOT EXISTS idp_sessions_state_idx
    ON idp_sessions (state);

CREATE INDEX IF NOT EXISTS idp_sessions_expiry_idx
    ON idp_sessions (expiry_ts);

-- ---------------------------------------------------------------------------
-- Scale additions (100k users)
-- ---------------------------------------------------------------------------
--
-- The SSO callback resolves an external subject on every login, so the
-- `(external_id, auth_provider)` lookup is the hot read. `user_external_ids`
-- carries PRIMARY KEY (auth_provider, external_id) already (0100_accounts.sql):
-- that is the uniqueness guarantee — one subject maps to exactly one account
-- and two providers never collide. Login looks the subject up by
-- `external_id` first, which the primary key does not serve, hence this index.
--
-- Row growth: one row per linked IdP subject, so ≤ one per account in normal
-- operation. It only grows beyond that when a subject is re-pointed or a user
-- links several providers. Bounded deprevion deletes the row with the account.
CREATE INDEX IF NOT EXISTS user_external_ids_external_id_idx
    ON user_external_ids (external_id, auth_provider);

-- Last time a user's IdP groups were reconciled. Login refreshes the groups
-- only when this row is older than the configured TTL, so the group write is
-- amortised across sessions instead of running per login.
CREATE TABLE IF NOT EXISTS idp_group_sync (
    user_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    -- Unix ms.
    synced_ts BIGINT NOT NULL,
    PRIMARY KEY (user_id, provider)
);
