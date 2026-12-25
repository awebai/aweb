# aweb server

This directory contains the standalone OSS `aweb` Python package: the
self-hostable coordination server plus its mounted MCP app.

The package includes:

- the FastAPI server (`aweb.api:create_app`)
- the `aweb` local service entrypoint (`aweb serve`)
- database migrations
- default roles and instructions payloads
- MCP integration mounted at `/mcp/`

For the canonical contract, read:

- [../docs/aweb-sot.md](../docs/aweb-sot.md)
- [../docs/awid-sot.md](../docs/awid-sot.md)
- [../docs/self-hosting-guide.md](../docs/self-hosting-guide.md)

## Run Locally

Recommended OSS path: Docker Compose.

```bash
cp .env.example .env
echo "AWID_SERVICE_TOKEN=$(openssl rand -hex 32)" >> .env
docker compose up --build -d
curl http://localhost:8000/health
```

`/health` and `/ready` answer 503 when the Redis or database check fails;
`/live` answers 200 whenever the process serves requests. Use `/live` for
liveness probes and container healthchecks, `/ready` for readiness and routing.
See [health probes](../docs/aweb-sot.md#health-probes).

That stack runs `aweb`, `awid`, Postgres, and Redis together. It publishes aweb
on `localhost:8000` and AWID on `localhost:8010` by default.

Direct `uv` mode is also supported:

Generate the shared secret once and keep it outside the repository:

```bash
AWID_TOKEN_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/aweb/awid-service-token"
mkdir -p "$(dirname "$AWID_TOKEN_FILE")"
if [ ! -s "$AWID_TOKEN_FILE" ]; then
  umask 077
  openssl rand -hex 32 > "$AWID_TOKEN_FILE"
fi
```

In the AWID service terminal:

```bash
cd ../awid
uv sync
AWID_TOKEN_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/aweb/awid-service-token"
export AWID_SERVICE_TOKEN="$(tr -d '\r\n' < "$AWID_TOKEN_FILE")"
export AWID_PUBLIC_ORIGINS=http://localhost:8010
uv run awid
```

In the aweb service terminal:

```bash
cd ../server
uv sync
export AWID_REGISTRY_URL=http://localhost:8010
AWID_TOKEN_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/aweb/awid-service-token"
export AWID_SERVICE_TOKEN="$(tr -d '\r\n' < "$AWID_TOKEN_FILE")"
export APP_ENV=development
uv run aweb serve
```

## Runtime Inputs

### HTTP request compression

The server advertises `Accept-Encoding: gzip` on every HTTP response, including
`GET /health` and errors. It accepts gzip request bodies before logging, body
hashing and authentication. Sign the original uncompressed bytes. Both the
compressed input and decoded body have a hard 1 MiB limit; an oversized gzip
request returns 413, invalid or truncated gzip returns 400, and an unsupported
`Content-Encoding` returns 415. Concatenated gzip members share the same limits.
The decoded request has no `Content-Encoding` or `Transfer-Encoding` header and
has a corrected `Content-Length`.

Absent or `identity` encoding keeps the existing plain-body behavior, including
larger writes. Clients should compress only after discovering the advertisement
from that server's `/health`, and send the body plain if either its original or
compressed byte count exceeds 1 MiB. A large plain request can still meet an
upstream firewall's content filter; compression does not remove that limitation.

Embedding hosts can use `aweb.request_compression.RequestDecompressionFastAPI`
with the usual FastAPI constructor arguments. It wraps the completed middleware
stack, including framework error handling. Alternatively, wrap a completed ASGI
stack with `RequestDecompressionMiddleware` from the same module. Place it
outside logging, rate limiting and authentication; using `add_middleware` alone
misses framework-generated 500s. Nested wrappers are safe, advertise once, and
leave websocket and lifespan traffic untouched.

Embedding hosts that mount aweb without running its lifespan:

- Get outbox recovery automatically: the mount's first request starts the
  15 s loop that retries outbox rows a failed or interrupted after-commit
  delivery left behind. A host that runs
  `aweb.outbox_recovery.recover_outboxes(aweb_db=..., redis=..., on_mutation=...)`
  every `OUTBOX_RECOVERY_INTERVAL_SECONDS` from its own scheduler passes
  `host_runs_outbox_recovery=True` to `create_app`.
- For one database connection per request, build the host's managers on the
  shared pool with `aweb.connection_scope.DatabaseManager` and install
  `aweb.connection_scope.ConnectionScopeMiddleware` outside every middleware
  that reads the database. The scope ends when the response starts, parks its
  connection during waits, and answers an exhausted pool with a retryable 503
  (`database_unavailable`).

Common environment variables:

- `AWEB_DATABASE_URL` or `DATABASE_URL`
- `AWEB_REDIS_URL` or `REDIS_URL`
- `AWID_REGISTRY_URL`
- Either `AWID_SERVICE_TOKEN` (>=32-byte trusted caller secret shared with the
  configured home AWID registry) or `AWID_MEMBER_KEYS_FILE` (a JSON map of team
  IDs to ordinary member PEM key files; see the self-hosting guide below)
- `AWEB_HOST`
- `AWEB_PORT`
- `AWEB_DASHBOARD_JWT_SECRET`

The operator-facing meanings and deployment guidance live in
[../docs/self-hosting-guide.md](../docs/self-hosting-guide.md).

## Bootstrap Flow

Point the CLI at the self-hosted server:

```bash
export AWEB_URL=http://localhost:8000
```

Supported OSS bootstrap paths:

```bash
# Guided BYOD bootstrap in a TTY on a self-hosted server
aw init --url "$AWEB_URL"
aw mail inbox
aw chat pending

# Explicit bootstrap after accepting a team invite
aw id team accept-invite <token>
AWEB_URL=http://localhost:8000 aw init
```

On a plain self-hosted server, the guided path switches to BYOD because managed
`aweb.ai` onboarding is not available. Team membership comes from awid-backed
team certificates; see [../docs/aweb-sot.md](../docs/aweb-sot.md) for the
canonical connect/auth contract.

If you need to create the team first:

```bash
export AWID_REGISTRY_URL=http://localhost:8010
aw id create --name <name> --domain <domain> --registry "$AWID_REGISTRY_URL"
aw id team create --namespace <namespace> --name <team> --registry "$AWID_REGISTRY_URL"
aw id team invite --namespace <namespace> --team <team>
```

See [../docs/aweb-sot.md](../docs/aweb-sot.md) for the lifecycle contract and
[../docs/self-hosting-guide.md](../docs/self-hosting-guide.md) for the operator runbook.

## Release to PyPI

Release the `aweb` Python package through the repository's `release` skill and
driver. The driver owns planning, exact-byte staging, publication, tagging,
registry verification, and the receipt; do not start a release by pushing a
`server-vX.Y.Z` tag.

## Identity Boundary

Stable identity, signing, continuity, and audit-log verification live in the
separate `awid` package and service. The OSS stack bundles both services for
local deployment, but their contracts are intentionally split.
