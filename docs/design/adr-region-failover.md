# ADR: Region standby and promotion

Status: accepted and implemented. A promoted region is a real physical
replica, not an empty placement target.

## Context

Placement rows already carry a fence and region, and health hysteresis detects
a failed shard. Without continuous replication, promotion only repoints those
rows and loses user/token/room data. Matrix room DAGs and stream positions are
single-writer data; multi-master conflict resolution is unnecessary for a
failover.

A leaderless placement directory is an independent choice. It does not remove
the need for a bounded recovery point objective (RPO) and one authoritative
writer per placement.

## Decision

- Configure a physical PostgreSQL replica with `SHITPOST_CLUSTER_STANDBY_FOR`.
  Publish the target with `SHITPOST_CLUSTER_STANDBY_REGION` so new placements
  avoid it until promotion finishes. Setting a target requires an explicit
  source on every clustered service. Only a service in the target region runs
  the monitor or accepts target promotion operations.
- Sample primary-flush versus standby receive/replay LSN lag while the source
  is healthy and a WAL-receiver row is present. Missing receiver/LSN state is
  unknown, never zero. Require a recent sample at or below
  `SHITPOST_CLUSTER_FAILOVER_MAX_RPO_MS` before promotion. At promotion require
  non-null receive/replay LSNs with receive equal to replay; a dead source may
  no longer have a live WAL-receiver row. Refuse promotion if the target is not
  in recovery unless resuming an existing journal.
- On source ill health, write `/promotions/<source>` as `promoting`, move every
  source user/room/media placement to `draining(target)` with a fence CAS, call
  `pg_promote`, rewrite token-region indices, then settle placements and mark
  the journal `done`.
- Refuse promotion while a user/room move is in `moving` or `copying`. Retry
  partial transitions without incrementing rows already at the target.
- Rebuild the old primary as a replica before failback. Do not pretend its
  stale rows are a rollback of the promoted writer.

## Options considered

### Physical replica

Synchronous where the RPO requires it. The standby already contains accounts,
tokens, events, projections, outbox rows and media metadata. `pg_promote` is a
well-understood operation.

Cost: one extra full shard per standby and replication administration. A
standby is read-only until promoted, so exclude it from healthy placement
allocation.

### Snapshot on failure

Use user/room migration snapshots when the region dies. Fewer resources, but
unbounded RPO and no recovery if the source is unrecoverable. Source-loss
bootstrap is inherently partial for rooms because Matrix S2S has no complete
DAG export.

### Multi-master shard

Every region accepts every write. Avoids promotion, but requires conflict
resolution for room DAGs, stream positions, device lists and migration queues.
More complexity than the single-writer semantics require.

## Consequences

- Existing access and refresh tokens continue to route after token-index
  rewrite; old room reads and new writes use the promoted shard.
- A failed CAS or excessive lag leaves the journal `promoting`, never silently
  settles stale data.
- The old writer may return with a lower fence and get 409, but its database is
  stale and must be rebuilt before failback.
- Directory leadership remains orthogonal; the current etcd directory carries
  the placement CAS and journal. A leaderless store would need the same
  conditional writes.

## Verification

The e2e starts a third region as a `pg_basebackup` physical replica, stops the
source edge, ingress and Postgres, waits for automatic `done`, then checks the
old token and room message, a new room write, and the measured RPO. Existing CS, federation,
migration and quorum drills continue to run.
