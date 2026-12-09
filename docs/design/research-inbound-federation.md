# Research: inbound federation

Status: research only. Matrix v1.19; branch `master` at `29efcf9`.

## Verdict

Inbound federation is implemented end to end: edge verification and routing,
directory re-verification, ACL/membership gates, transaction claim/dedupe and
ACK fan-out, joins/leaves/knocks/invites, state/backfill/event queries,
media, public rooms, hierarchy, OpenID, third-party exchange/onbind, policy
signing, notary keys and limits. The inbound slice's unit and e2e coverage
pass. The remaining work is hardening and documentation, not new endpoints.

Current tests:

- `cargo test -p shitpost-cluster federation` — 12 pass.
- `cargo test -p shitpost-handlers federation` — 76 pass.
- `cargo test -p shitpost-edge federation` — 1 pass.
- `e2e/client/flow.sh` exercises version, notary, signed transaction and
  dedupe, media, invite, public rooms, hierarchy, timestamp, OpenID, knock,
  policy, leave, unknown endpoint and a bad signature; `run.sh` checks edge
  metrics and target-down 502.
- Full `SHITPOST_E2E_KEEP=1 SHITPOST_E2E_NO_BUILD=1 bash e2e/run.sh` passes
  all CS, federation, migration, room-migration, metrics and failover steps.

## Architecture as implemented

1. Every edge serves discovery, version and signed key documents locally.
2. `federation_proxy` caps the body at 20 MiB, requires `X-Matrix`, verifies
   canonical request signatures against a cached remote document, enforces
   destination, allowlist and origin-sharded 429 limits, then routes.
3. Routing is media/event/keys fan-out, invitee home, room placement, user
   home, alias placement, or nearest-region fallback.
4. The directory mounts the federation table, re-authenticates, re-verifies
   PDUs over redacted canonical JSON and hashes, enforces server ACL and room
   membership, claims `(origin, txn_id)` before processing, and ACKs only
   after the owning shard commits.
5. Transactions are split by placement and forwarded unchanged. `200` only
   when every home ACKs; PDU errors stay inside the response.

Trust anchors: one external `server_name`; signed `destination` never Host;
pre-delegation names survive redirection; the delegated host is transport/SNI
only. Key fetches verify the notary response and self-signature, follow strict
delegation, and cache by origin. `old_verify_keys` authenticate events, never
HTTP.

## Gaps

### P1 — key cache count is not actually bounded

The ADR says the key cache is bounded. Etcd entries expire by lease, but
`MemoryDirectory.federation_keys` is a `BTreeMap` that only removes an entry
when that key is read again (`directory.rs:1399-1434`); an origin fetched once
stays forever. The etcd side has no count cap either; TTL limits age, not
cardinality (`directory.rs:546-570`). A remote churn can grow process memory
and etcd key counts.

Work: prune expired entries on `put_remote_key`/`cas_remote_key`, cap the map
(e.g. 1,024 oldest-expiry eviction), and add a directory GC sweep for
`/federation-keys/` beyond the cap. Test memory pruning/cap and CAS against an
evicted entry.

### P1 — allowlist comparison is case-sensitive

Server names are case-insensitive, but `FederationVerifier::verify` compares
`self.allowlist.iter().any(|s| s == &parsed.origin)` (`federation.rs:1069`)
and `ClusterConfig::federation_allowed` does the same (`cluster.rs:197-203`).
`X-Matrix` parsing preserves the header's case while parsing only validates
it (`federation.rs:89-175`). `Example.org` in config plus `example.org` in a
header is a false deny, and vice versa.

Work: compare with `eq_ignore_ascii_case` in both sites, normalize on config
load, and test mixed-case allow/deny plus outbound use.

### P2 — the ADR places ACL at the wrong layer

`adr-federation.md` step 2 says ACL is checked before routing at the edge.
The edge has no room state; the deny is actually evaluated in the directory
after placement (`federation.rs:1082`, `1240`, `1382`; `federation_acl.rs`).
The behaviour is safe, but the document misstates the trust boundary.

Work: document "route, then ACL at the owning shard" or add an internal
pre-routing ACL check if the extra hop is worth it. Prefer the document fix.

### P2 — a directly exposed ingress bypasses verification and limits

Edge-only checks (rate limit, body cap, metrics) disappear if the ingress is
published. The ADR notes this, but deployment does not enforce it.

Work: document ingress as private-only and add an e2e negative that hits the
ingress with a bad `X-Matrix` only if the ingress is exposed; otherwise keep
the edge as the only public listener.

### P3 — the e2e remote is a fake HTTP peer

`e2e/remote/remote.py` exercises signatures, destination and content, but not
real TLS, well-known delegation or SRV. Unit tests cover grammar/SNI
(`federation.rs` transport tests), but not a live delegated 30x chain.

Work: add a delegated-host case in the fake remote (Host preserved, SNI/
delegated target differs) or defer it to hardening.

### P3 — no negative key cache

A failed key fetch is retried on every request. The per-origin mutex prevents
a stampede only while one fetch is live. A short negative entry (e.g. 30 s)
would bound repeated failures; not required for correctness.

## Non-gaps checked

- Body `origin` must equal `X-Matrix` origin; transaction shape caps at 50
  PDUs/100 EDUs.
- Duplicate transactions wait up to 30 s for the claim winner; dead claims
  re-process.
- Destination comparison is case-insensitive and ignores Host.
- `old_verify_keys` expiry is strict and only used for event verification.
- Unknown endpoints 404, wrong methods 405, bad signatures 401.
- Federation media resolves the index and streams; 400/404/502/504 shapes.
- ACL deny wins, allow defaults to `*`, IP-literal flag and case folding.
- Second hop is marked, hop≥1 is terminal, repeated hops 508.
- Request bodies are capped at the edge and upstream reads.
- `stream_positions`, transaction claims and key leases outlive a region hop.

## Recommended order

1. Key cache prune/cap + GC.
2. Case-insensitive allowlist + tests.
3. ADR/ingress wording.
4. Security review and full federation e2e.
