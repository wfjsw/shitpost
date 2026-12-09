# Research: outbound federation

Status: implemented. Matrix v1.19; branch `master` at `002709d`.

## Verdict

Outbound federation is implemented end to end: local PDUs are hashed and signed
before persist, destination rows are appended in the same transaction, the
placement-owned worker leases and batches rows, signs each request with the
origin/destination pair, resolves well-known/SRV while preserving Host/SNI, and
retries per-PDU errors with exponential backoff up to ten attempts. EDUs for
receipts, typing, presence, to-device and device-list pokes use the same queue.
The fake remote verifies the header and PDU hash/signature.

The remaining work was delivery hardening and test coverage. The sender now
enforces the federation allowlist before and after resolution, processes every
claimed row in chunks with a renewed lease, and fails rather than silently
retiring missing or malformed `2xx` acknowledgements. The fake remote drives
split, transient, malformed and per-PDU retry paths, and the e2e counts them.

## Current contract

- `federation_outbox` keyed by `(destination, id)`, `ON CONFLICT DO NOTHING`;
  the event id is the key, so duplicates are harmless.
- Row enqueue happens inside the event transaction, only for locally authored
  PDUs and remote `join|invite|knock` members
  (`message.rs:1434-1462`; `repo/federation_outbox.rs:108-160`).
- User-shard rows (device pokes, to-device, receipts, typing, presence) are
  region-scoped to the user's home.
- Worker interval 2 s; claim 200 due rows for its own region under a 120 s
  lease; process every claimed row in 50-row chunks, renewing the lease for
  the rest. Sign at send; `2xx` retires non-error PDUs; a missing PDU entry or
  malformed 2xx body is a failure. `400/413` splits batches; other failures
  back off with jitter (`handlers/federation_outbox.rs:15-17`, `:73-203`).
- Locally authored PDUs carry `event_id` before hashing/signing. The event id
  itself is the reference hash with `event_id` excluded
  (`message.rs:1017-1051`, `:1300-1305`).
- Backoff is `5 s * 2^attempts`, capped at 1 h, deleted after ten attempts
  (`repo/federation_outbox.rs:265-283`; `handlers/federation_outbox.rs:57-70`).
- Destination discovery: well-known, then SRV/A-AAAA, pre-delegation Host/SNI,
  shared negative route cache with backoff
  (`cluster/federation.rs:384-545`, `:720-745`).
- Request signature covers `{method,uri,origin,destination,content}`; the PDU
  itself is hashed and signed before persist.

## Gaps

### P1 — the allowlist is not enforced on send

The outbox constructs `FederationVerifier` with the allowlist
(`federation_outbox.rs:95-101`), but `destination_url()` only routes and
`put()` only posts; neither calls `verify`. A destination removed from the
allowlist keeps receiving rows. `ClusterConfig::federation_allowed` exists and
is tested but has no production caller.

Work: before resolving a destination, treat a denied destination as a failure
(backoff, not delete) so a temporarily removed allowlist entry is retried; add
a unit test that a denied destination makes no request.

### P1 — over-claiming leaves rows leased but unprocessed

`drain_once` claims 200 rows then truncates each destination group to 50
(`federation_outbox.rs:81-104`). The other up-to-150 rows were already leased
for 30 s and are not processed or released; one destination therefore sends in
50-row bursts every 30 s, not every 2 s. The 30 s lease can also expire while a
worker is still sending to several destinations, inviting duplicate claims.

Work: process every claimed row in `BATCH` chunks (or claim per destination),
and size/heartbeat the lease to the send budget. Keep at-least-once
duplicates acceptable.

### P1 — no unit tests for drain behavior

Only enqueue shape is tested. There is no test for `200` per-PDU errors, the
`400/413` split, attempt increment/backoff, lease re-claim, malformed payload,
or destination allowlist.

Work: seed an outbox and a mocked verifier/transport; cover split, per-PDU
error versus success, malformed 2xx body, exhausted attempts, and lease expiry.

### P2 — the fake remote cannot drive the retry paths

`remote.py` returns `200 {"pdus": {id: {}}}`, or `400` for an invalid PDU. It
never returns per-PDU errors, a batch-level `413`, a transient `5xx`, or a slow
response. The e2e therefore covers only the happy path.

Work: add control endpoints/DELAY_MS and `M_BAD_JSON` modes to the fake remote
and assert delivery after retry, split on `413`, per-PDU error retry, and
eventual deletion after ten attempts.

### P3 — the e2e README contradicts itself

`e2e/README.md` lists "Federation (no remote servers; invites must be local)"
and then "Federation and TLS termination" as out of scope, while compose has a
remote, the flow exercises it, and TLS is still absent.

Work: replace both lines with "TLS termination; real multi-server federation"
and note the fake remote.

### P3 — retry jitter and malformed success

Backoff has no jitter, so destinations retry in lockstep. A `2xx` with a
non-JSON body retires every row (`federation_outbox.rs:178-183`), losing PDUs
the peer may not have accepted. A short jitter and a conservative fail on
unparseable `2xx` would bound both.

## Non-gaps checked

- Outbound sends do not need the peer's key document; only the peer verifies
  an outbound request. The shared key cache is inbound-only.
- Destination values come from parsed user IDs, so they are structurally
  valid; delegation is transport-only and keeps the signed name.
- `400/413` with exactly one row retries rather than splitting forever.
- Per-PDU errors are isolated; only the failed event is retried.
- Claim is region-scoped and `SKIP LOCKED` on Postgres.
- Deletes are keyed by destination and id; duplicates are harmless.
- Room migration rewrites the drain region with the room
  (`repo/room_snapshot.rs:78`, `:439`).
- Metrics count sent/failed; no dead-letter table, but the ADR's ten-attempt
  delete is explicit.

## Recommended order

1. Enforce the allowlist with a test.
2. Process the full claim in chunks and size the lease.
3. Add drain unit tests.
4. Extend the fake remote and assert retry/split/per-PDU paths.
5. Fix the README and add jitter/malformed-success handling.
6. Security review and full e2e.
