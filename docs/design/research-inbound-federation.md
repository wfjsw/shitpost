# Research: inbound federation

Status: research complete; hardening implemented. Matrix v1.19; branch `master` at `3e1104d`.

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

### P1 — key cache count was not bounded (fixed)

The ADR says the key cache is bounded. Etcd entries expire by lease, but
`MemoryDirectory.federation_keys` is a `BTreeMap` that only removes an entry
when that key is read again (`directory.rs:1399-1434`); an origin fetched once
stays forever. The etcd side has no count cap either; TTL limits age, not
cardinality (`directory.rs:546-570`). A remote churn can grow process memory
and etcd key counts.

Fix: separate 1,024 key and 4,096 counter namespaces; expired-entry prune and
oldest-expiry eviction in both memory and etcd. Etcd yields a soft per-process
cap: prune on first write/every 32nd write, at most 64 deletes and a limited
range per pass, so a request never waits on a whole backlog. The entry being
written is protected; legacy raw documents get a 60 s grace. Tests cover prune,
cap and the expired kept entry.

### P1 — allowlist comparison was case-sensitive (fixed)

Server names are case-insensitive, but `FederationVerifier::verify` compares
`self.allowlist.iter().any(|s| s == &parsed.origin)` (`federation.rs:1069`)
and `ClusterConfig::federation_allowed` does the same (`cluster.rs:197-203`).
`X-Matrix` parsing preserves the header's case while parsing only validates
it (`federation.rs:89-175`). `Example.org` in config plus `example.org` in a
header is a false deny, and vice versa.

Fix: entries are lowercased at config load, compared with
`eq_ignore_ascii_case` in both the verifier and the config helper, and the
signed origin is lowercased for cache/rate keys while the canonical signature
keeps the header spelling. Tests cover mixed-case allow/deny and canonical
origin return.

### P2 — ACL layer wording (fixed)

`adr-federation.md` step 2 says ACL is checked before routing at the edge.
The edge has no room state; the deny is actually evaluated in the directory
after placement (`federation.rs:1082`, `1240`, `1382`; `federation_acl.rs`).
The behaviour is safe, but the document misstates the trust boundary.

Fix: ADR, clustering and RESOLVED now say route first, ACL at the owning shard
before endpoint work.

### P2 — direct ingress exposure (documented)

Edge-only checks (rate limit, body cap, metrics) disappear if the ingress is
published. The ADR notes this, but deployment does not enforce it.

Fix: ingress is documented as private-only; direct exposure bypasses edge
verification and limits.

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
- Rate-limit CAS exhaustion denies with a short retry instead of passing free.

## Remaining order

1. Optional short negative key cache.
2. Security review and full federation e2e.
3. Commit inbound hardening.
