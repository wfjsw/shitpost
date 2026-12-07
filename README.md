# shitpost

`shitpost` is a Rust Matrix homeserver workspace generated from the Matrix v1.19 client-server OpenAPI specifications.

## Layout

- `specs/matrix-client-server/v1.19` contains the OpenAPI YAML files and shared definition files.
- `specs/matrix-client-server/v1.19/service-groups.toml` groups the 72 source categories into 16 service groups.
- `operations/client-server/<service-group>` contains one generated crate and binary for one service group.
- `operations/client-server/<service-group>/src/routes.rs` contains the service-group route table.
- `operations/client-server/<service-group>/src/endpoints/<endpoint-version>/<method-and-versionless-path>.rs` contains one generated endpoint file per `(HTTP method, normalized path)`.
- Endpoint versions come from the normalized route path. The v1.19 catalog uses `v1`, `v3`, and `unversioned`.
- `crates` contains shared configuration, HTTP lifecycle, database, access-token, ephemeral cache, handler, and server-state code.
- `tools/shitpost-spec-codegen` generates the service crates and the nginx template.
- `tools/catalog.py` regenerates `docs/design/operation-catalog.json` from the generated route tables.

Generated service crates are versioned `1.19.0` and record the spec, source categories, OpenAPI document versions, operation count, and endpoint count in `[package.metadata.shitpost]`.

## Generation

```powershell
cargo run -p shitpost-spec-codegen -- `
  --spec specs/matrix-client-server/v1.19 `
  --output operations `
  --groups specs/matrix-client-server/v1.19/service-groups.toml `
  --realm client-server `
  --spec-version 1.19.0
```

The generator replaces only `operations/<realm>`, so other realms can be generated alongside `client-server`. Source categories come from the YAML file names, and service groups come from `service-groups.toml`.

The v1.19 catalog contains:

- 72 source category files
- 166 OpenAPI operations
- 164 generated endpoint files
  - 138 `v3` endpoint files
  - 22 `v1` endpoint files
  - 4 `unversioned` endpoint files
- 16 service crates and binaries

Each generated endpoint file corresponds to one `(HTTP method, normalized path)`. When duplicate OpenAPI operations share that endpoint, the generator merges them into one file with:

1. one public `handle` function
2. one generated triage helper
3. two private operation handler functions in the same file

The two current merged endpoints are:

- `POST /_matrix/client/v3/rooms/{roomId}/invite`
  - `inviteUser`
  - `inviteBy3PID`
- `GET /_matrix/client/v3/events`
  - `getEvents`
  - `peekEvents`

The invite triager selects `inviteUser` when the request body contains `user_id`; otherwise it selects `inviteBy3PID`. The events triager selects `peekEvents` when the request contains the required `room_id` query parameter; otherwise it selects `getEvents`.

## Shared state

Each generated binary connects with `shitpost_data::connect_from_env()` and stores the resulting SeaORM connection in `shitpost_server::ServiceState`. Set `SHITPOST_DATABASE_URL` to a PostgreSQL, MySQL/MariaDB, or SQLite URL. Shared repositories and entities should live in the shared data crate rather than in generated service crates.

Generated service crates are replaced by the generator. Implement reusable request and response types in the shared crates; generated files should remain focused on routing, triage, and operation metadata.

## nginx template

`operations/client-server/nginx.conf` is a standalone generated nginx config. It defines 16 upstreams, one for each service group, and one location for each of the 134 unique normalized paths. Service groups listen on `127.0.0.1:18000` through `127.0.0.1:18015`, and the nginx server listens on `8080`.

Each location has one static `proxy_pass` target. nginx does not route by HTTP method, query parameter, header, or operation ID. Duplicate operations for one path are handled by the generated Rust triager inside the endpoint file.

## Run one service group

```powershell
$env:SHITPOST_DATABASE_URL = "sqlite://shitpost.db?mode=rwc"
$env:SHITPOST_SERVER_NAME = "example.org"
cargo run -p shitpost-client-server-profile
```

Each service group uses `SHITPOST_<GROUP>_BIND`. For example, `shitpost-client-server-profile` uses `SHITPOST_PROFILE_BIND` and defaults to `127.0.0.1:18008`. Every generated binary also exposes `GET /health`.

## Identity providers

Human login can be delegated. All providers share the same account mapping
(`user_external_ids`) and group ACL (`idp_groups` / `group_permissions`), and
all are opt-in:

- **LDAP** (`SHITPOST_LDAP_URI`): directory bind for `m.login.password`, with
  the DN as the stable subject. `ldaps://` or StartTLS is required.
- **OIDC** (`SHITPOST_IDP_OIDC_ISSUER`): authorization-code + PKCE, ID-token
  signature and claim checks.
- **SAML 2.0** (`SHITPOST_IDP_SAML_METADATA_URL`): SP-initiated, signed
  assertion verification.

LDAP can run alongside either SSO provider: the SAML assertion's NameID is
also resolved in the directory, so both paths reach one account and one group
set. SCIM 2.0 provisioning is enabled by `SHITPOST_IDP_SCIM_TOKEN` and served
at `/scim/v2` with `Authorization: Bearer <token>`; it creates/updates
accounts and groups and deactivates with `active=false`.

The design and threat model are in `docs/design/identity-federation.md`. The
admin console is served at `/ui/` and documented in `webui/README.md`.

## Federation and MSC features

The homeserver speaks Matrix federation v1.19 and these MSC surfaces:
MSC4186 sliding sync, MSC4140 delayed events, MSC3814 dehydrated devices,
MSC4306 thread subscriptions, MSC2716 historical batch import, and MSC4242 state
DAGs. Their client endpoints are mounted at the stable paths where the MSC
defines one, plus the unstable aliases.

Relevant configuration:

- `SHITPOST_SLIDING_SYNC_ENABLED` (default true), `SHITPOST_SLIDING_SYNC_MAX_CONNECTIONS`, `SHITPOST_SLIDING_SYNC_MAX_TIMEOUT_SECS`
- `SHITPOST_DELAYED_EVENTS_ENABLED` (default true), `SHITPOST_DELAYED_EVENTS_MAX_DELAY_MS`, `SHITPOST_DELAYED_EVENTS_MAX_SCHEDULED`
- `SHITPOST_ALLOW_GUEST_ACCESS` (default false), `SHITPOST_AUTO_JOIN_ROOMS_FOR_GUESTS`, `SHITPOST_AUTO_JOIN_ROOMS`
- `SHITPOST_SUPPORT_CONTACTS` (JSON array), `SHITPOST_SUPPORT_PAGE`
- `SHITPOST_DEFAULT_IDENTITY_SERVER`, `SHITPOST_WELL_KNOWN_CLIENT_EXTRA` (JSON object)
- `SHITPOST_SMTP_URL`, `SHITPOST_SMTP_USERNAME`, `SHITPOST_SMTP_PASSWORD`, `SHITPOST_SMTP_FROM`
- `SHITPOST_EMAIL_GATEWAY_URL` / `SHITPOST_EMAIL_FROM`, `SHITPOST_SMS_GATEWAY_URL` / `SHITPOST_SMS_FROM`, `SHITPOST_IDENTITY_SERVER`

Remote profile, alias, public-room, hierarchy and media reads use signed
server-server requests through the same discovery and key rules as the edge.

## Checks

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
```


