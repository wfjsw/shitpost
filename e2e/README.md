# e2e

Hermetic end-to-end harness for the Matrix client-server flow through the
cluster edge: real release binaries, two regions with separate Postgres
databases, Redis, etcd, real nginx, one compose project.

## Prerequisites

- Docker engine + Docker Compose v2 (`docker version`, `docker compose version`).
- ~2 GB free disk for the image and the cargo build layer cache.
- Ports `18000-18016` (services and edge) and `127.0.0.1:18080` (front) free.
- Windows: run from git-bash (`bash e2e/run.sh`), not cmd/PowerShell.

## Run

```bash
bash e2e/run.sh
```

To skip the release build, tag an existing image at this source as
`shitpost-e2e:local` and run `SHITPOST_E2E_NO_BUILD=1 bash e2e/run.sh`. A host
debug image works if its glibc matches the runtime: stage
`target/debug/shitpost-client-server-*` and `target/debug/shitpost-edge` into a
`debian:trixie-slim` image that installs `ca-certificates curl`.

The runner builds the image, starts the stack, waits for
`GET /_matrix/client/versions` through the front, asserts the edge
well-known/key documents, executes `e2e/client/flow.sh`
(register → login → createRoom → invite + join → send → sync → media
upload/download → bad-token 401), then runs `e2e/client/migration.sh`
(force start → queued writes → copy/replay → switch → redirect → drain GC →
rollback), prints `PASS`/`FAIL` per step, and exits non-zero if any step
fails.

Teardown always runs from a `trap`:

```text
docker compose down -v --remove-orphans --rmi local
docker image rm -f <images labeled SHITPOST_E2E=1>
docker ps -a / docker images residue report
docker image prune -f   # dangling only
```

A second invocation starts from a clean slate: no containers, volumes, or
project images survive.

## Environment knobs

| Variable | Default | Meaning |
|---|---|---|
| `COMPOSE_PROJECT_NAME` | `shitpost-e2e` | overridden by `-p` in run.sh |
| `SHITPOST_E2E_CLIENT_IMAGE` | `shitpost-e2e-client:local` | client image name |
| `SHITPOST_E2E_KEEP` | `0` | `1` skips teardown and leaves the stack running (screenshots) |
| `SHITPOST_E2E_NO_BUILD` | `0` | `1` skips the image build; a pre-tagged image must exist |

Everything else is fixed in `compose.yaml`: `SHITPOST_SERVER_NAME=example.org`,
registration without verification, short healthcheck timeouts, and
`127.0.0.1:18080:8080` for nginx.

## Layout

- `Dockerfile` — `rust:1-slim-bookworm` builder → `debian:bookworm-slim`
  runtime, one image with the service binaries and the edge.
- `compose.yaml` — region A and region B (separate Postgres), region C as A's
  physical replica, redis:7, etcd, one-shot migrations, service containers
  behind per-region ingresses, all edges, an external front, and on-demand
  CS/migration clients.
- `nginx/entrypoint.sh` — rewrites every `127.0.0.1:180NN` upstream in the
  generated config to the owning compose service name.
- `nginx/front.conf` — sends every external request to the edge.
- `client/flow.sh` — curl + jq CS assertions.
- `client/migration.sh` — two-region queue/copy/switch/drain/rollback
  assertions; run via `docker run` on the compose network.
- `run.sh` — gate, cleanup, region failover, physical-replica promotion and
  etcd quorum-loss/reconnect drills.

Migrations are mounted read-only from
`crates/shitpost-data/src/migrations` and applied in filename order with
`psql -v ON_ERROR_STOP=1`; every service waits for the one-shot job
(`service_completed_successfully`).

## Deliberately out of scope

- TLS termination (plain HTTP through nginx).
- A real second shitpost region; the remote is a Python fake.
- Email/SMS gateways, TURN, push gateways.
- Multi-node scheduling: one container per service group in each of the two
  fixed test regions; the edges remain the only external hops.

## Secrets

None: the Postgres password (`shitpost`) is a throwaway compose literal.
`e2e/.env` is optional and git-ignored if created.

## WSL daemon

When Docker Desktop's engine is wedged but `dockerd` still runs inside the
`docker-desktop` distro, drive that daemon directly instead of the Desktop
engine:

```bash
export DOCKER_HOST=tcp://127.0.0.1:2375
```

Add `-f compose.yaml -f compose-wsl.yaml` to every compose call (`run.sh`
included), so the overlay merges on top of the base file. The overlay only
re-points the host binds at `/mnt/host/...` (a Linux daemon cannot see `D:`
paths), sets `working_dir: /` because the image `WORKDIR /data` does not
exist on that daemon, and swaps in a trivial healthcheck: its exec probe is
unreliable there, so real readiness is still verified from the host over
HTTP.
