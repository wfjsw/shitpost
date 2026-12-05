# Identity federation — trust model and flows

Status: OIDC, LDAP bind, the SAML SP and the SCIM 2.0 server are
**implemented**. OIDC and SAML can run together, and LDAP can run together
with either: the directory supplies password login, and on a SAML login it
also supplies the account link and group fallback (see §3.1). This file is
the contract: the code follows it.

Synapse reference: `synapse/handlers/sso.py`, `synapse/config/sso.py`,
`synapse/rest/client/login.py`, `synapse/handlers/register.py`
(`record_user_external_id`), and — for the non-OIDC sources — the same handler
family. `docs/design/RESOLVED.md` "network-seams" §5 is the seam this feature
replaces: `No SSO provider configured` becomes a configured-provider branch, and
the 400 stays for the unconfigured case.

## 1. Trust model

```
   browser ──302──► IdP (authorization endpoint)
      ▲                 │
      │                 │ code (authorization code + PKCE)
      │                 ▼
   loginToken ◄── 302 ── /_matrix/client/v3/login/sso/callback/{idpId}
                          │
                          ├─ state/nonce single-use, from idp_sessions (SQL)
                          ├─ token endpoint (client_secret + code_verifier)
                          ├─ ID token RS256 against the discovered JWKS
                          └─ user_external_ids (auth_provider, external_id) → MXID
```

Trusted parties and what each authenticates:

| Party | Authenticated by | Grants |
|---|---|---|
| IdP authorization endpoint | issuer URL from config, discovery document | nothing by itself |
| ID token | RS256 signature over the JWKS key selected by `kid`, plus `iss`, `aud`, `exp`, `nonce` checks | the `sub` claim is the identity |
| Group claim (`groups` by default, `allowed_group_claim` picks it) | comes inside the signed ID token | group memberships → permissions |
| Local operator | `SHITPOST_IDP_*` env | which issuer/account provisions whom |
| SCIM client | dedicated Bearer token | create/update/deactivate (provisioning only, never login) |

The homeserver never trusts a redirect, a header, or a query parameter that the
IdP did not sign. `state`, `nonce` and PKCE `code_verifier` are generated per
login, persisted in `idp_sessions` (SQL — the processes are strangers and the
discovery cache is forbidden process-local), consumed exactly once, and expire.

### Threat notes

- **Token replay.** `idp_sessions.state` is single-use: consumption is one
  `UPDATE … WHERE state = ? AND used_ts IS NULL` that must affect one row. A
  replayed callback finds `used_ts` set and is refused before any network call.
  The minted `loginToken` is itself one-shot (`login_tokens.used_ts`).
- **Nonce binding.** `nonce` is stored next to `state` and compared to the ID
  token's `nonce` claim in constant time. A token minted for another session
  drops out here.
- **Redirect allowlist.** `redirectUrl` is captured at redirect time and stored
  in the session; the callback redirects only to that stored value, never to a
  value echoed back by the IdP. Origins outside `SHITPOST_IDP_REDIRECT_BASE`
  fall back to `redirect_base` so `javascript:`/`data:` cannot win.
- **PKCE.** `S256` only: `code_challenge = BASE64URL(SHA256(verifier))`. The
  verifier never leaves our side until the token exchange.
- **SCIM token scope.** One bearer token, checked by prefix and compared in
  constant time. It can only touch provisioned accounts; it cannot mint
  sessions. Rotate by replacing the env value.
- **LDAP injection** (fixed shape): `{user}` in
  `user_filter` and `{dn}` in `group_filter` are substituted with an RFC
  4515/4514-escaped value, never with the raw input.
- **Deactivation ≠ deletion.** An IdP-side removal stops future logins (the
  mapping is gone); it does not erase the account, so history and state
  survive.

## 2. OIDC relying party

Flow, per request:

1. `GET /login/sso/redirect[/{idpId}]` — require an enabled provider; validate
   `redirectUrl`; generate `state` (32 random bytes), `nonce` (32 random
   bytes), `code_verifier` (64 random bytes); insert the `idp_sessions` row;
   fetch `/.well-known/openid-configuration` **now** (no cache); 302 to
   `authorization_endpoint` with
   `response_type=code&client_id&redirect_uri&scope&state&nonce&code_challenge&code_challenge_method=S256`.
2. `GET /login/sso/callback/{idpId}` — consume `state`; reject `error=`;
   exchange `code` at `token_endpoint` (`client_secret_basic`), with the
   verifier; parse `id_token`; refresh the discovery document and verify the
   RS256 signature against `jwks_uri` (exact `kid`), then `iss`, `aud`,
   `exp`/`iat`, `nonce`.
3. Resolve the account:
   - `user_external_ids(auth_provider = "oidc:<issuer>", external_id = sub)`
     hit → that user (collision if the row belongs to another provider's
     subject space is impossible: key is composite).
   - miss and `auto_provision` → derive a localpart from
     `preferred_username`, then `email`, then `sub`; sanitize to the Matrix
     localpart alphabet; on collision suffix `-2`, `-3` …; create the account
     (no password) and insert the mapping in one transaction.
   - miss and no `auto_provision` → `403 M_FORBIDDEN` "not provisioned".
   - mapping exists but the user is deactivated → `403 M_USER_DEACTIVATED`.
4. Reconcile groups: replace `user_idp_groups` for `(user, provider)` with the
   current claim values, preserving the synthetic `__default__` group.
   Unknown groups simply carry no permissions.
5. Mint a `login_tokens` row (`auth_provider_id = provider`,
   `auth_provider_session_id = state`) and 302 to
   `<redirectUrl>?loginToken=<token>`; the client finishes with
   `POST /login {"type":"m.login.token"}`.

Claims: `sub` (required, stable), `email` (optional, may be `email_verified`
false — accepted but not treated as verified for 3pid purposes), 
`preferred_username` (optional, used for the localpart), and the configured
group claim (`groups` by default; a scalar string is treated as a one-element
list, matching common IdP quirks).

`auth_provider` is `oidc:<issuer>` so two IdPs with overlapping `sub` values
never collide.

## 3. SAML 2.0 service provider

- SP-initiated only: request generated as a `DEFLATE`+base64 `SAMLRequest` on
  HTTP-Redirect to the configured `sso_url`, with `RelayState` carrying the
  `idp_sessions` id.
- Assertion must be signed (redirect-bind signature on the query string
  verifies the request only; the **assertion** signature is what is trusted).
  Verify against the IdP signing cert from metadata; validate
  `Audience`, `NotOnOrAfter`, `InResponseTo` (= session id), `Destination`.
- `NameID` (format `persistent`) is the stable external id; the configured
  group attribute becomes the group claim. `auth_provider = "saml:<entityID>"`.
- Unsolicited responses are refused (no `InResponseTo` match).

Implementation: `crates/shitpost-handlers/src/idp/saml.rs`. The request binding
is HTTP-Redirect `DEFLATE`; the response binding is HTTP-POST to the callback.
Only RSA-SHA256 / RSA-SHA1 signatures and exclusive canonicalisation are
accepted; an XPath transform is refused rather than approximated. The SP
entity id defaults to the callback URL (`SHITPOST_IDP_SAML_ENTITY_ID`
overrides it); the IdP metadata URL is `SHITPOST_IDP_SAML_METADATA_URL` and
is cached in the shared cache with a one-hour TTL and a `validUntil` re-fetch.

### 3.1 LDAP combination

When `SHITPOST_LDAP_URI` is also set:

- the assertion's `NameID` is looked up as the directory `uid` (and as the
  mail attribute when it is an address); a matching directory account pins
  the local account through `user_external_ids(ldap:<uri>, <dn>)`, and an
  account already bound to the mail address is reused;
- directory groups fill in when the IdP sent no group attribute, and are
  always reconciled under the `ldap:<uri>` provider, so one permission grant
  applies to both login paths;
- a directory lookup failure does not fail an otherwise valid SAML login.

## 4. LDAP bind (implemented)

Password login against a directory, not a redirect. Service-account bind →
user search with the escaped filter → user bind with the presented password →
group search with the user DN → local account via the same
`user_external_ids` mapping (`auth_provider = "ldap:<uri>"`,
`external_id = DN`). Reuses `roles`/groups → `group_permissions` exactly like
OIDC. TLS is mandatory: `ldaps://` or `start_tls`, never plaintext.

Implementation notes: the service bind draws from a small pooled set and is
retried once on a fresh connection when a pooled one turns out to be dead; a
group-search over-limit result is bounded by the configured limit and never
widens the permission set silently. `authenticate` is the whole login path —
`m.login.password` with a configured directory tries the bind before the local
hash (an unknown-DN or wrong-password bind collapses to the same
`M_FORBIDDEN "Invalid username or password"`).

## 5. SCIM 2.0 provisioning server

`/scim/v2/Users`, `/scim/v2/Groups`, `Authorization: Bearer <SCIM_TOKEN>`.
Create/update/deactivate map onto the local account and `user_idp_groups`;
`active=false` (PUT/PATCH or `DELETE`) sets `users.deactivated = 1` and
revokes access tokens. `externalId` is the IdP's stable id and lands in
`user_external_ids` with `auth_provider = "scim"`. Filters support `eq` on
`userName`/`externalId` only (the narrowest useful subset). Groups use the
`scim` provider and keep the same `group_permissions` ACL as IdP groups, so
the admin console can grant capabilities to a provisioned group. `userName`
is immutable after creation in this build; every other mutable field is
supported through PUT/PATCH. Implementation:
`crates/shitpost-handlers/src/idp/scim.rs`, served at `/scim/v2` by the
authentication binary and proxied by nginx.

## 6. Account mapping, provisioning, collisions, deprovisioning

- Key: `(auth_provider, external_id)` primary key in `user_external_ids`;
  `auth_provider` names the source and issuer so subject spaces are disjoint.
- Auto-provision is a toggle (`SHITPOST_IDP_AUTO_PROVISION`, default off).
  Off means the operator pre-creates accounts (or SCIM does).
- Collisions: a localpart already taken by a **different** external id gets a
  numeric suffix, deterministically first-free; an existing
  `(auth_provider, external_id)` row is never re-pointed to another user.
- Deprovision: group removal on the next login (groups are reconciled, not
  accumulated); account deactivation via SCIM or `POST /account/deactivate`.
  A deactivated user is refused at login with `M_USER_DEACTIVATED` and their
  tokens have already been revoked by the deactivation handler.

## 7. Group → permission ACL

`idp_groups(provider, group_id, display_name)` is the catalogue;
`user_idp_groups(user_id, provider, group_id)` the membership;
`group_permissions(provider, group_id, permission)` the grant. A user holds a
permission when:

1. a `group_permissions` row joins one of their `user_idp_groups` rows, or
2. the `permission` is listed in `default_permissions` and the user holds the
   synthetic `__default__` group (seeded at provisioning).

`server_admin` is a union of the `users.admin` flag and the permission, so an
operator flag is never lost. Permissions are checked through one repo query
(`repo::identity::user_permissions`, `has_permission`) used by `register`
(`registration_bypass`), `createRoom` (`create_rooms`), media upload
(`media_upload`) and the server-admin gates (`server_admin`).

Permission enum: `server_admin`, `create_rooms`, `media_upload`,
`registration_bypass`, `rate_limit_login`, `rate_limit_register`,
`rate_limit_media`.

## 8. Configuration

`SHITPOST_IDP_OIDC_ISSUER` enables OIDC (disabled while unset — the existing
400 seam stays): `_CLIENT_ID`, `_CLIENT_SECRET`, `_SCOPES`, `_REDIRECT_BASE`,
`_AUTO_PROVISION`, `_DEFAULT_PERMISSIONS`, `_ALLOWED_GROUP_CLAIM`,
`_DISPLAY_NAME`, `_SCIM_TOKEN`.

`SHITPOST_IDP_SAML_METADATA_URL` enables SAML:
`_SAML_ENTITY_ID`, `_SAML_GROUP_ATTRIBUTE` (`groups`), `_SAML_NAME_ID_FORMAT`
(persistent).

The LDAP block is `SHITPOST_LDAP_URI` plus `_START_TLS`, `_BASE_DN`,
`_BIND_DN`, `_BIND_PASSWORD`, `_USER_FILTER`, `_GROUP_FILTER`,
`_GROUP_ATTRIBUTE`, `_ATTR_UID`, `_ATTR_MAIL`, `_ATTR_NAME`, `_TLS_CA`,
`_POOL_SIZE`. TLS is mandatory in effect: `ldaps://` or StartTLS.

## 9. 100k budget

Assumptions (assumed, to be replaced with production telemetry; the storage
side is `docs/design/scale-100k.md`):

| Input | Value |
|---|---|
| registered users | 100k |
| logins/day (session renewals included) | 10k (0.1 per user-day) |
| peak login QPS | 5 |
| IdPs | 1, `kid`s rotated monthly |
| group memberships per login | 5 (p90), 50 (p99) |

Derived, per login and per steady-state hour:

| Quantity | Value | Where it comes from |
|---|---|---|
| discovery fetches/s at peak | ≈0.08 | 1 fetch / 5 min TTL = 12/h vs 5 QPS of hits |
| JWKS fetches/s at peak | ≈1.4e-3 | 1 fetch / 1 h TTL, plus one per unknown `kid` |
| JWKS hit ratio | > 99.99 % | cached document + `kid` present; the refresh path is the exception |
| SQL round trips per login | 6–9 | session consume, external-id lookup, group-sync due, (sync write ≈2), token mint |
| group writes per login | 0 inside the TTL, ⌈groups/100⌉ statements outside | 1 at p90 inside the window, 1 catalogue + 1 membership insert per 100 groups when due |
| per-login object count | 1 session row (delete+insert), 1–2 mapping rows, ≤2 + ⌈N/100⌉ group statements | `idp_sessions`, `user_external_ids`, `user_idp_groups` |

Regression guards live in the suite: `repeated_logins_fetch_discovery_once`
pins the discovery fetch count across two logins, and
`second_login_within_the_sync_ttl_keeps_groups` pins that the second login does
not rewrite `user_idp_groups`.

SCIM bulk deprovision walks `user_external_ids` 1000 rows per page (keyset on
`(auth_provider, external_id)`, the index in `0230_identity.sql`) and
deactivates 500 accounts per statement, revoking their access tokens in the
same batch — 100k accounts is 100 pages and 200 statements, no OFFSET.

Failures: with memcached absent the discovery/JWKS path degrades to a 15 minute
last-known window (one refetch per process per window, not per request), and
group reconciliation still runs on the per-user TTL — cache loss costs a few
upstream fetches, never correctness.

## Sources

| Source | How it lands here | Shared with |
|---|---|---|
| SAML SP | `idp/saml.rs`: metadata cache, signed-assertion verification, SP-initiated redirect | session store, account mapping, group/ACL path |
| SCIM server | `idp/scim.rs`: bearer-token provisioning over `/scim/v2` | permission model, deactivation rules, mapping table |

Neither changes the schema below: they fill the same `user_external_ids` /
group / ACL rows.
