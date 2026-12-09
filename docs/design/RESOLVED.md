# RESOLVED — design reconciliation for the shitpost Matrix homeserver

Decision record. One section per blocker / major finding. The tie-breaker is
SYNAPSE WINS (`/d/tmp/synapse-reference/synapse`) when a design artifact and
Synapse disagree; the former scope bans are lifted and implemented:
federation, sliding sync, delayed events, dehydrated devices and thread
subscriptions. Missing MSC keys remain the capability signal for unlisted work.

The machine-readable companion is `docs/design/impl-plan.json` (17 domains,
110 tables, 9 shared types, 166 handler placements, 18 blocker resolutions).

---

### missing-tables

**Decision:** `events` domain owns `redactions`, `event_relations`, `event_search`,
`event_labels` (write path is persist; CS reads flow through `repo/events.rs`).
`auth` domain owns `http_txn_id`. One owner, one CREATE, one migration file per
table everywhere: `accounts` drops `login_tokens` (auth keeps it); `streams` owns
`stream_positions` + `instance_map` (events drops them); `state` owns
`event_to_state_groups` (rooms drops it); `account_data` owns `ignored_users`
(restored against its own drop list — placement_notes win); `moderation` does not
CREATE `users` (accounts owns the row including `shadow_banned`/`suspended`/
`locked`); `to_device` drops `device_max_stream_id` (Synapse dropped it). No 19th
domain. `sticky` has no tables, no worker, no domain entry (block 1800-1899 stays
reserved).

**Synapse source:** storage/databases/main/events.py (redactions, events insert),
storage/databases/main/relations.py (`event_relations`),
storage/databases/main/search.py (`event_search`),
storage/schema/main/full_schemas/72/full.sql.sqlite:34,143,179,45
(redactions/event_relations/event_labels/event_search),
delta/58/21drop_device_max_stream_id.sql,
rest/client/transactions.py (http txn cache semantics).

**Consequence:** 110 entity modules across the 17 domains (see impl-plan
`domains[].tables`); 0500_events.sql grows four tables; 0200_auth.sql grows
`http_txn_id`; 1000_to_device.sql shrinks to `device_inbox` alone; Scaffold must
not emit duplicate entity files for the moved tables.

---

### old-sync

**Decision:** Service groups stay as bound by
`specs/matrix-client-server/v1.19/service-groups.toml` / operation-catalog, so
the binary split does not move: `initialSync` -> group `sync`, handler
`initial_sync`; `roomInitialSync` -> group `room-events`, handler
`room_initial_sync`; `getEvents` -> group `sync`, handler `get_events`;
`peekEvents` -> group `sync`, handler `peek_events`; `getOneEvent` -> group
`sync`, handler `get_one_event`. All five live in one shared handler module
`crates/shitpost-handlers/src/sync/old_sync.rs` (Synapse's own cut: one servlet
serves both getEvents and peekEvents; initial_sync.py serves both initialSync and
roomInitialSync). peekEvents differs only in guest/peek flags (guest requires
`room_id`, `is_peeking` per Synapse); getOneEvent shares `EventHandler::get_event`
with `rooms.getOneRoomEvent`. Long-poll is the durable-token poll + Redis wake.

**Synapse source:** rest/client/events.py:EventStreamRestServlet (GET /events,
both ops) and EventRestServlet (GET /events/{eventId}); rest/client/initial_sync.py:
InitialSyncRestServlet; rest/client/room.py:RoomInitialSyncRestServlet;
handlers/initial_sync.py:InitialSyncHandler.snapshot_all_rooms / room_initial_sync;
handlers/events.py:EventStreamHandler.get_stream.

**Consequence:** Ops agents place four ops in the sync binary and one in
room-events; all five call into `handlers/src/sync/old_sync.rs`; the snapshot
builder is shared, not duplicated; notifier-streams' GET /events claim is now
backed by a real handler.

---

### search

**Decision:** `event_search` is an **events-domain** table (domain fixed to
`events`, no 19th domain), created in 0500_events.sql, written inside the persist
transaction right after `event_json` (Synapse `store_search_entries_txn` cut).
Columns exactly Synapse's FTS shape: `event_id`, `room_id`, `sender`, `key`,
`value`. Dialects behind one free function `repo/events.rs::search_*`: PostgreSQL
tsvector+GIN, SQLite fts4 virtual table, MySQL LIKE over a concatenated
`key || ' ' || value`. The CS operation `search` stays in the **directory** group
(binary binding from the catalog) with handler `search` in
`handlers/src/directory.rs`, visibility-gated by `handlers/src/visibility.rs`,
contexts built by the shared event serializer, ranking split exactly as Synapse
(`_search_by_rank` / `_search_by_recent`). `event_labels` joins only for
`Filter.labels`. Highlights are computed per dialect behind the same function.

**Synapse source:** handlers/search.py:SearchHandler.search/_search/
_search_by_rank/_search_by_recent/_calculate_event_contexts;
storage/databases/main/search.py:SearchWorkerStore.store_search_entries_txn +
SearchStore.search_msgs/search_rooms;
storage/schema/main/full_schemas/72/full.sql.sqlite:45
`CREATE VIRTUAL TABLE event_search USING fts4 (event_id, room_id, sender, key, value)`.

**Consequence:** persist gains a search-index write (one more statement in
repo/persist.rs); directory gains `search`; events gains entity/search repo
functions; unit tests cover the tokenizer (`_tokenize_query` /
`_parse_query_for_sqlite` port) with decision tables.

---

### table-ownership

**Decision:** Apply placement_notes ownership to every table list; there is now
exactly one CREATE TABLE per name (impl-plan `domains[].tables` is the
authoritative complete list, 110 unique names). Collisions closed as listed under
missing-tables. `rooms_forgotten` remains a non-table: `forget` marks every
`room_memberships` row for the pair `forgotten = 1` and a later join inserts
`forgotten = 0`; `get_forgotten_rooms_for_user` only reports a room when every
row is forgotten. `presence` as a table remains a non-table: `presence_stream`
is the durable state (rows written by `/sync` and `setPresence`), Redis
liveness only a TTL hint. `event_push_actions_staging` is present in exactly
one list (push).

**Synapse source:** storage/schema/main/full_schemas/72/full.sql.sqlite (one
CREATE per table); placement.json placement_notes section 1.

**Consequence:** Scaffold emits one entity module per name; Data workers must not
re-add a moved table in its old domain; migration files are exactly the 17 named
in placement.json migration_blocks (0100..1700).

---

### events-rejection-outlier

**Decision:** **KEEP both columns** on `events`: `rejection_reason TEXT NULL`,
`outlier BOOL NOT NULL DEFAULT false`. SYNAPSE WINS over placement_notes' DROP
(tie-breaker rule 1: the design and Synapse disagree, Synapse has both, and
`stream.py` filters on both in CS-visible queries). The schema file and the
placement notes are both amended to this KEEP so they agree. Accepted local
persist writes `outlier = false`, `rejection_reason = NULL`; a local auth
failure (`message.rs`) or an inbound federation rejection (`federation.rs`)
persists the event as an outlier through `persist_rejected_event_txn`, which
calls `mark_event_rejected_txn` with the failure reason. The legacy `rejections`
**table** is still dropped
(`events.rejection_reason` is the single rejection store; Synapse's delta 68/01
intent; `get_rejection_reason` has no CS caller) — that is the only place we
depart from Synapse's current schema, and it removes a twin source of truth
rather than a CS-visible surface.

**Synapse source:**
storage/schema/main/full_schemas/72/full.sql.sqlite:9
`CREATE TABLE events( ... outlier BOOL NOT NULL, ... rejection_reason TEXT DEFAULT NULL ...)`;
storage/databases/main/stream.py:1788-1789 `AND NOT outlier ... AND rejection_reason IS NULL`;
storage/databases/main/stream.py:890,1485,1559,1644,1656,2352 (`NOT outlier`);
storage/databases/main/events.py:_store_rejections_txn;
storage/databases/main/events_worker.py:mark_event_rejected_txn;
delta/68/01 intent (rejection_reason supersedes rejections).

**Consequence:** events entity keeps both columns with Synapse defaults; every
timeline/state SQL port keeps its `NOT outlier AND rejection_reason IS NULL`
predicate verbatim (cheap, and future-proof); repo/events.rs exposes
`mark_event_rejected` as the writer of the column, called only by
`persist_rejected_event_txn`; no `rejections` entity;
event_contains_url_index keeps its `WHERE ... NOT outlier` predicate on
PG/SQLite.

---

### event-push-actions-staging

**Decision:** **KEEP** `event_push_actions_staging` in the push domain. Persist
stages rows and flushes them into `event_push_actions` in the **same**
transaction (Synapse `_set_push_actions_for_event_and_users_txn`). The
push-rules algorithm's "drop staging" bullet is overruled; sync's tables_touched
must not claim staging is absent. No half-present drop remains.

**Synapse source:** storage/databases/main/events.py:_set_push_actions_for_event_and_users_txn;
storage/schema/main/full_schemas/72/full.sql.sqlite:120
`CREATE TABLE event_push_actions_staging`;

**Consequence:** 1300_push.sql contains the staging table; repo/persist.rs writes
staging then `push::flush_staging_txn` in one txn; the push-rules algorithm
document's what_we_drop line about staging is dead.

---

### http-txn-id

**Decision:** Durable `HttpTransactionCache` in the **auth** domain
(0200_auth.sql, entity/http_txn_id.rs). Full column list:

| column | type | notes |
| --- | --- | --- |
| `id` | BIGINT PRIMARY KEY | surrogate |
| `requester_key` | TEXT NOT NULL | `'user:<uid>:<did>'` \| `'guest:<uid>'` \| `'appservice:<as_id>'` \| `'token:<token_id>'` (Synapse `_get_transaction_key`, MSC3970 user+device keying) |
| `txn_id` | TEXT NOT NULL | `{txnId}` path component; else `'<METHOD> <path>'` |
| `method` | TEXT NOT NULL | |
| `path` | TEXT NOT NULL | |
| `status_code` | INTEGER NOT NULL | cached response code |
| `response_json` | TEXT NOT NULL | cached body |
| `created_ts` | BIGINT NOT NULL | unix ms; reaper deletes > 3600s |
| | | UNIQUE (`requester_key`, `txn_id`) |

Semantics (`handlers/src/auth/txn.rs::fetch_or_execute`): wraps every txnId
endpoint (room send/redact/membership mutations, sendToDevice). Only *completed*
`(status_code, response_json)` tuples are stored; raised errors — including UIAA
`ErrorKind::Unauthorized(UiaaInfo)` — are not cached and re-execute. The cache row
is INSERTed in the **same** DB transaction as the operation's durable side
effects, so a concurrent duplicate blocks on the UNIQUE and replays the winner's
response, and a crash rolls back cache row and side effects together. Event sends
additionally keep `event_txn_id_device_id` as the event_id authority (Synapse
shape). UIAA errors use the bare-UiaaInfo 401 body (Synapse incomplete-401 shape)
with ruma's errcode flattening.

**Synapse source:** rest/client/transactions.py:HttpTransactionCache
(`_get_transaction_key`, `fetch_or_execute_request`, `CLEANUP_PERIOD` 30 min,
exceptions not cached, `remove_from_map` on failure);
rest/client/sendtodevice.py:SendToDeviceRestServlet;
rest/client/room.py:TransactionRestServlet (createRoom/send/redact/membership).

**Consequence:** 0200_auth.sql CREATE TABLE as above; entity/http_txn_id.rs;
repo/auth.rs `fetch_or_execute`-supporting free functions (insert/lookup/prune);
a TTL reaper loop in the authentication binary (background-workers); the uia
algorithm's tables_touched is now honest; the to_device "not invented here" open
question is closed.

---

### multiwriter-gap-skip

**Decision:** Make gap-skip durable by **eliminating gaps at allocation time**.
1. `streams::allocate_stream_ids(stream_name, n)` executes
   `UPDATE stream_sequences SET last_id = last_id + n WHERE stream_name = :s RETURNING last_id`
   **inside the caller's persist transaction**. The row lock serializes allocation
   per stream for the duration of that transaction, so ids commit in allocation
   order and a rollback gives the ids back. No Postgres SEQUENCE / `nextval`
   (non-rollbackable), no reservation table, no reaper, no process-local heaps.
   New extra table `stream_sequences (stream_name TEXT PRIMARY KEY, last_id BIGINT NOT NULL)`
   in 0700_streams.sql.
2. The same transaction upserts `stream_positions(stream_name, instance_name,
   stream_id)` with the writer's new committed watermark (`GREATEST` on conflict)
   and writes the stream's rows.
3. **`get_current_token(stream_name) = MAX(stream_positions.stream_id)` over the
   configured writer set** (0 if none). Invariant: at any snapshot every id
   `<= MAX(watermarks)` has committed, because an in-flight allocation holds the
   allocator lock and its bump is invisible. This is the durable equivalent of
   Synapse's `get_persisted_upto_position` + `_known_persisted_positions`
   gap-skip; idle writers cannot stall the stream (Synapse's MIN floor can).
4. Crash mid-txn: the DB aborts, bump and watermark roll back, no hole.
5. Every stream uses this allocator: events (live + backfill), account_data,
   room_tags_revisions, to_device, receipts, presence, push_rules_stream,
   pushers/deleted_pushers, device_lists_stream, quarantined_media,
   e2e_cross_signing_keys. Backfill allocates downward; its current is MIN.
6. Hard unit-test requirements: rollback mid-alloc; kill -9 between bump and
   commit (txn abort); two writers concurrent persist; idle writer never blocks
   the frontier; to_device row deletes below the watermark never move the token
   backwards.
7. Wire format unchanged: `MultiWriterStreamToken.instance_map` still encodes
   per-writer watermarks but can never exceed the linear current; RoomStreamToken
   encode/decode untouched. Out-of-scope token slots stay 0 (see
   streamtoken-out-of-scope-slots).

**Synapse source:** storage/util/id_generators.py:MultiWriterIdGenerator
(`_unfinished_ids`/`_finished_ids`/`_known_persisted_positions` at 245-270,
`get_current_token == get_persisted_upto_position` at 694, `_add_persisted_position`
gap-skip at 787-866, `_load_current_ids` restart prefill at 378-519, sequence
`last_value` absorption at 426-433); storage/util/sequence.py;
types/__init__.py:StreamToken.

**Consequence:** 0700_streams.sql adds `stream_sequences` and drops nothing;
repo/streams.rs implements `allocate_stream_ids` / `advance_stream_position` /
`get_current_token` as free functions on `&DatabaseTransaction`; every persist
path calls allocation inside its own txn; the "stall at the gap" open question and
the reservation-table question are both closed (see open_questions only for the
throughput escape hatch).

---

### per-room-persist-race

**Decision:** No Linearizer and no `event_auth_chain_to_calculate` staging. The
persist transaction (`repo/persist.rs::persist_events_txn`) opens with
`SELECT 1 FROM rooms WHERE room_id = ? FOR UPDATE` for every room in the batch
(rooms sorted by room_id to avoid deadlock). That row lock is the per-room
Linearizer substitute and covers: DAG tip replacement
(`event_forward_extremities` / `event_edges`), chain-cover index assignment
(`event_auth_chains` / `event_auth_chain_links` via
`rooms::calculate_chain_cover_index_for_events`), `current_state_events` +
`current_state_delta_stream` updates, `threads` tips, and push staging flush.
Unique constraints backstop duplicates. The chain cover is fully assigned inside
the locked txn, so Synapse's staging table (needed because its Linearizer and the
cover write were split across async hops) is unnecessary and stays dropped.

**Synapse source:** handlers/events.py (handle_new_client_event, per-room
Linearizer); storage/databases/main/events.py:_persist_events_and_state_updates_txn
and calculate_chain_cover_index_for_events; storage/databases/main/event_federation.py
(chain cover); util/linearizer.py.

**Consequence:** persist_events_txn takes room row locks first; rooms domain owns
the chain-cover write helpers; membership persist reuses the same pipeline with
its extra prev_events / restricted-join checks before the txn; a unit test covers
two concurrent persists of the same room from two processes (must serialize on
the row lock, no duplicate tips).

---

### background-workers

**Decision:** There is no 17th binary. Every long-lived loop is a thin
`background` section inside the binary that owns its domain's write path, started
in that binary's `main()` after `ServiceState` init. Every loop is a durable SQL
cursor + `worker_locks` advisory lease + Redis pub/sub wake — never a
correctness-bearing timer or in-memory map. Placement:

| loop | binary | module |
| --- | --- | --- |
| pusher delivery (SQL cursor over pushers, advances `last_stream_ordering`/`failing_since`) | push | `handlers/src/push/delivery.rs` |
| `rotate_notifs` / event_push_summary rotation | push | `handlers/src/push/rotate.rs` |
| appservice txn sender (`application_services_txns` in txn_id order) | appservice | `handlers/src/appservice/background.rs` |
| user-parter (`users_pending_deactivation`) + account_validity mailer | account | `handlers/src/account/background.rs` |
| ui_auth_sessions / sessions / login_tokens expiry + http_txn_id TTL reaper | authentication | `handlers/src/auth/reaper.rs` |
| media url_cache expiry + remote_media_cache purge (no-op rows) | media | `handlers/src/media/background.rs` |
| OTK / fallback-key pruning | keys | `handlers/src/keys/background.rs` |

`event_txn_id_device_id` 24h cleanup and device_inbox consumer deletes are lazy
passes on the read/write path. Presence timers and typing expiry are pure Redis
TTL (no loop). No `PusherPool` dict, no in-memory timer map.

**Synapse source:** synapse/app/_base.py (background task start),
synapse/util/tasks.py, synapse/handlers/pusher.py (PusherPool),
synapse/storage/databases/main/event_push_actions.py (_rotate_notifs),
synapse/handlers/appservice.py (ApplicationServiceScheduler),
synapse/handlers/deactivate_account.py, synapse/storage/databases/main/lock.py.

**Consequence:** each named binary grows a `background` module started from
`main()`; pusher delivery re-reads pushers from SQL every cycle; the notifier-
streams "we do not implement pusher-pool hooks" note is narrowed to "no
process-local PusherPool" (the delivery loop exists, stateless).

---

### sendtodevice-idempotency

**Decision:** `PUT /sendToDevice/{eventType}/{txnId}` is idempotent per
`(requester_key, txn_id)` through `http_txn_id`, written in the **same**
transaction as the `device_inbox` inserts (see http-txn-id). No second table, no
process-local transaction cache. The to_device stream id comes from
`streams::allocate_stream_ids`. Replay after success returns the stored
`(200, {})` without re-inserting inbox rows; replay after an aborted attempt
re-executes. `device_inbox` keeps only Synapse's index
`(user_id, device_id, stream_id)` — the design's invented UNIQUE is removed
(Synapse has none; the UNIQUE would not even be the right key, since stream_id is
new per message).

**Synapse source:** rest/client/sendtodevice.py:SendToDeviceRestServlet (wraps
PUT in HttpTransactionCache, txn_id in path); rest/client/transactions.py;
handlers/devicemessage.py:DeviceMessageHandler.send_device_messages;
storage/databases/main/deviceinbox.py.

**Consequence:** to_device handler opens one txn: allocate ids, insert inbox rows,
insert http_txn_id row; integration test replays the same (user, device, txnId)
and asserts one message.

---

### space-hierarchy

**Decision:** `getSpaceHierarchy` -> group `directory`, handler
`get_space_hierarchy` (`handlers/src/directory.rs`), calling
`handlers/src/rooms/space.rs::get_room_hierarchy` (Synapse
`RoomSummaryHandler.get_room_hierarchy` cut, local-only): resolve roomIdOrAlias;
BFS from the root over `m.space.child` events, **visibility-gated per child room**
(the requester must be able to see the child, not just the root); children ordered
by the `order` key in `m.space.child` content (fallback origin_server_ts);
pagination token is opaque `(last_room_id, depth)` bound to root + filter,
max 100 rooms per page (Synapse's limit); no federation `other_servers`
expansion — a child on another server is omitted (seam, not faked). `getRoomSummary`
(MSC3266) is the single-room cousin in the rooms binary
(`handlers/src/rooms.rs::get_room_summary`) sharing the summary builder. Data:
`event_relations` (m.space.child, events domain) + `room_stats_*` (rooms domain).

**Synapse source:** rest/client/room.py:RoomHierarchyRestServlet (:1654) and
RoomSummaryRestServlet (:1693); handlers/room_summary.py:RoomSummaryHandler
(get_room_hierarchy / get_room_summary / _PaginationKey).

**Consequence:** directory and rooms handlers grow one function each; a unit test
covers the BFS visibility matrix (world_readable peek, joined, invited, banned
child); no new tables.

---

### typing-presence-reset

**Decision:** presence: `presence_stream` (SQL) is the **only** source of presence
stream positions and of `last_active_ts` / `last_user_sync_ts`; Redis holds
liveness TTLs as a pure hint. A Redis flush makes users look offline-until-active
but cannot rewind a token (positions go through the streams allocator). typing:
state is Redis-only with TTL (`typing:<room> -> (user, expiry)`); "Typing is never
SQL" stands. The `StreamToken.typing_key` slot is a monotone **clamped** counter:
a Redis `INCR typing:stream_id` value; every reader computes
`current = max(redis_counter, token.typing_key)`, and when the Redis counter is
observed `<=` the token (a reset) it emits a full typing refresh and INCRs the
counter past the token. The slot therefore never moves backwards; a Redis reset is
CS-visible only as "typing cleared" — matching Synapse's own "Typing stream is
allowed to reset" comment without breaking our monotone token contract.

**Synapse source:** handlers/typing.py (TypingNotificationHandler);
streams/events.py:142 ("Typing stream is allowed to reset, and so comparisons
don't really make sense as is"); handlers/presence.py (last_active_ts /
last_user_sync_ts); storage/databases/main/presence.py (presence_stream).

**Consequence:** shitpost-ephemeral owns `typing:stream_id` + the clamp helper;
sync/typing handlers never read process memory; a unit test resets the Redis
counter under a live token and asserts the token still compares `<=` next_batch.

---

### streamtoken-out-of-scope-slots

**Decision:** Keep the crate's **14-field** `StreamToken` layout
(crates/shitpost-core/src/token.rs) — the architecture's 8-field sketch is
documentation only; clients treat tokens as opaque. Reserved slots always encode
as 0: `groups_key` (Synapse-obsolete), `un_partial_stated_rooms_key`
(federation faster-joins), `sticky_events_key`. `thread_subscriptions_key`,
`profile_updates_key` and `quarantined_media_key` are **live**. Decode accepts
non-zero reserved values and ignores them, so old or foreign tokens parse; they
never gate a comparison. Parse errors map to
400 `M_INVALID_PARAM` at the dispatch edge.

**Synapse source:** types/__init__.py:StreamToken (:1143-1200; groups_key "now
unused"; thread_subscriptions_key / sticky_events_key / un_partial_stated_rooms_key
are reserved slots); crates/shitpost-core/src/token.rs (14 fields).

**Consequence:** token encode/decode tests pin the 14-slot wire string;
thread-subscription writes advance their stream, and sticky/un_partial stay
reserved.

---

### unread-thread-notifications

**Decision:** `unread_thread_notifications` is a **stable Matrix 1.4** CS
filter/response field and is IMPLEMENTED (it is not sliding-sync and not dropped).
push computes per-thread counts (`event_push_summary` rows keyed by `thread_id`);
sync emits `unread_thread_notifications` in joined-room sections when the client
filter enables it. MSC2654 count-as-unread defaults **false** (Synapse default):
the `unread` column counts only non-message-like events unless the experimental
flag is on. Emission rules: stable `unread_notifications` / `notification_count` /
`highlight_count` ALWAYS; `org.matrix.msc2654.unread_count` only under the
unstable flag; `org.matrix.msc3773.unread_thread_notifications` alongside the
stable key while ruma still marks it unstable — use ruma serde for both names;
`org.matrix.msc4429.users` under its unstable key when profile updates are
delivered (`profile_updates_key` slot is live).

**Synapse source:** handlers/sync.py (thread notification emission);
push/bulk_push_rule_evaluator.py; storage/databases/main/event_push_actions.py
(_set_unread_counts, thread_id); config/experimental_features.py
(msc2654_enabled default false).

**Consequence:** sync serializer emits the field; push summary tables carry
thread_id counts; the push-rules algorithm's "drop unread_thread_notifications"
bullet is dead; integration tests cover the flag on/off matrix.

---

### network-seams

**Decision:** Outbound network is real; only an entirely unconfigured provider
is an explicit seam with Synapse-shaped errors — never faked.

1. Identity-server 3PID invite/bind/unbind call the configured IS. With no
   `id_server` configured, the existing 400 shape remains. `third_party_signed`
   redemption exchanges the signed invite through federation and completes the
   local join.
2. Email/SMS `requestToken*` deliver through SMTP or the configured SMS gateway;
   an unconfigured medium is `M_THREEPID_MEDIUM_NOT_SUPPORTED`.
3. URL preview: `url_preview_enabled=false` -> 404; enabled -> real HTTP fetch
   via shitpost-http, cached in `local_media_repository_url_cache`.
4. Remote media (`mxc://otherServer/...`) is fetched and cached in
   `remote_media_cache*` through signed federation; an origin failure is 502/504.
5. SSO/CAS/SAML/OAuth stages: `ApiError::bad_request("No SSO provider
   configured")` when unset; configured providers run the real flow.

**Synapse source:** handlers/identity.py ("No identity server is configured");
handlers/send_email.py; rest/media/preview_url_resource.py;
media/media_repository.py (allow_remote fetch path);
handlers/sso.py; rest/client/login.py:BaseSSORedirectServlet.

**Consequence:** each seam is one early-return in the named handler with the
pinned error; integration tests assert status+errcode; no half-crawling identity
or media clients.

---

### linearizer-and-locks

**Decision:** `util.Linearizer` / `ReadWriteLock` / `ResponseCache` / Notifier
waiters are NOT copied. Replacements are crash-safe inside one SQL transaction:
per-room persist -> rooms row `FOR UPDATE`; UIAA stage complete -> single UPSERT
on `ui_auth_sessions` with the session row locked; stream advance ->
`stream_sequences`/`stream_positions` writes in the allocating txn. `worker_locks`
/ `worker_read_write_locks` (storage/databases/main/lock.py cut) are **advisory**
leases with Synapse's 2-minute timeout, used only to schedule background loops;
a stolen lease can never commit a second critical section because the section's
own row lock / unique constraint / CAS still holds. Long-poll (/sync, /events) is
a durable-token poll with Redis pub/sub as a non-authoritative wake (poll 1s,
linear backoff to 5s; a missed wake costs latency, not correctness).

**Synapse source:** util/linearizer.py; util/async_helpers.py (ResponseCache);
storage/databases/main/lock.py; notifier.py (process-local waiters — not
copied); replication/http/lock.py.

**Consequence:** repo/streams.rs `WorkerLockGuard` is documented advisory-only;
UIAA writes are single-statement upserts; sync/events long-poll loops contain no
`Mutex`/`OnceLock` service state; the "two processes hold the same exclusive
lock" failure mode cannot commit twice.

---

### overbuilt-surfaces

**Decision:** `device_lists_remote_cache/extremities/resync` are real remote
key caches. `remote_media_cache/thumbnails` back signed federation media
downloads and thumbnails, including multipart Accept negotiation, quarantine,
authenticated-media gating and lifetime purging. `application_services` is kept
with a pinned write path: idempotent config
import at appservice-binary startup (Synapse's YAML registry mirrored into SQL);
CS handlers only read. `worker_read_write_locks_mode` and
`cache_invalidation_stream_by_instance` are kept (streams domain): the former
backs advisory RW locks, the latter feeds `shitpost-ephemeral::Cache`
invalidation. `receipts_graph` is kept (threaded receipts, CS-visible via
`thread_id`). Appservice fixes: `complete_appservice_txn` has signature
`(as_id, txn_id)` and clears the txn row — it is NOT a copy of
`get_oldest_unsent_txn`; module paths are `repo/appservice.rs` (the
`persist_events.rs` path in one artifact is a typo).

**Synapse source:** storage/databases/main/devices.py (device_lists_remote_*);
storage/databases/main/media_repository.py (remote media cache);
synapse/config/appservice.py (YAML registry); storage/databases/main/cache.py
(cache_invalidation_stream_by_instance); storage/databases/main/receipts.py
(receipts_graph); storage/databases/main/appservice.py (txn send/complete).

**Consequence:** the remote device and media caches are written by federation
and read by `/keys/query` and remote media requests; appservice background
sender uses the corrected signatures; no `device_federation_*` tables.

---

### federation-audit-v1.19

**Decision:** the cluster/federation surface is reconciled against Matrix v1.19,
not pre-v1.19 shapes. Bodyless requests omit `content` from the signed object and
every request signs/verifies `destination`; PUT outbound events are retried by
method, not silently downgraded to POST. Discovery parses delegation strictly,
keeps the original `Host` with the delegated SNI, supports IP literals and
caches well-known/SRV for its TTL. Inbound routes then checks the server ACL at
the owning shard before endpoint work; transactions enforce 50 PDU / 100 EDU
limits and typed EDUs.

Contracts use the spec shapes: `state`/`state_ids` with `auth_chain*`,
`make_join`/`make_knock` version negotiation with `omit_members` and restricted
join auth, `send_join` pre-state plus transitive auth and resident signatures,
backfill `v`/anchors/origin timestamps/`min_depth`, media multipart and
thumbnail validation, and public rooms, hierarchy, OpenID userinfo, third-party
exchange/onbind and policy sign. `make_leave` is mounted; wrong methods return
`405 M_UNRECOGNIZED`. Policy deny is enforced and policy failure soft-fails.

Cluster correctness: repeated room moves and rollback-after-done are allowed,
switch CAS uses the observed fence, finish is idempotent, export reads one
repeatable snapshot and a repair route closes `history_gap`. User GC keeps
source rows when replay fails; media placements move with the user and token
indices are restored on rollback. Health lease writes refresh under a fence and
persist transitions only; the placement cache is bounded with stale fallback;
federation rate limits use the shared ephemeral store.

**Consequence:** the S2S e2e covers signatures, headers, ACL, join/leave/media,
public rooms, hierarchy, OpenID and third-party. The outbox is at-least-once and
PUT-safe; a retried transaction returns the stored response.

---

## Scope bans — seams left open (summary)

| banned surface | seam |
| --- | --- |
| federation outbound (outbox, sender, device-list pokes) | implemented: signed/hashed enqueue, leased sender, retries, pokes; inbound S2S complete |
| room placement migration | implemented: fenced snapshot copy, id remap, verification, switch/finish/rollback and gap record (`adr-room-migration.md`) |
| sliding sync | implemented: `/v4/sync`, connection state and feature flag |
| delayed events | implemented: durable user-shard rows, worker, capability and endpoints |
| dehydrated devices | implemented: device/key storage, event read and deletion cascade |
| thread_subscriptions | implemented: state machine, `postcontent` rules and token stream |

## Machine-consumable outputs

- `docs/design/impl-plan.json` — domains (17) / shared_types (9) /
  handler_placement (166) / blockers_resolved (18) / open_questions (3).
- `docs/design/RESOLVED.md` — this file.