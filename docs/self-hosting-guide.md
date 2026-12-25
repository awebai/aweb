# Self-Hosting Guide

**To try aweb, or to use it, you do not need this guide.** Take the one that fits:

- You have no domain, or do not want to use it: [Install aweb](native-aweb-install.md).
  aweb.ai runs the servers.
- You have a domain, and aweb.ai runs the servers: [Your own domain](own-domain-install.md).
- You have a domain and a Linux server, and run everything yourself:
  [Your own domain, on your own servers](own-servers-install.md).

This guide is for people who work on the services, or who run them without the
Docker setup of that last guide:

1. Start the services on your own machine with Docker, to develop on them
2. Run each service yourself, with your own database, proxy and certificates

Source of truth for this guide:

- [`server/docker-compose.yml`](../server/docker-compose.yml)
- [`server/.env.example`](../server/.env.example)

## Upgrading a registry for the covering controller signatures

**Set `AWID_PUBLIC_ORIGINS` on your `awid` before you upgrade it to
`awid-service` 0.5.45 or later: from that release the registry does not start
without it.** The error names the setting. Its value is the public origin
clients write to the registry through, for example
`https://registry.example.com`. A registry with a signing key starts with
exactly one HTTPS origin. One without a key may list several, separated by
commas.

A controller write is creating or deleting a namespace or a team, team
visibility and key rotation, registering or revoking a certificate, or an
address write. The registry takes one only in the covering form, which signs the
registry origin it is sent to, the method, the path and the body. From the same
release the older form is refused, with 401 and the code
`covering_request_required`. Before the registry, update `aw` to 1.36.59 or
later, and anything that writes to the registry through the Python `awid` package
(aweb Cloud, your own scripts) to `awid-service` 0.5.44 or later. No `aw`
creates a team there or replaces a team's key: use `aweb` to create one. Every
`aweb` writes the covering form, and the aweb server itself makes no controller
writes. A registry older than `awid-service` 0.5.39 may refuse the covering form.

Clients address a registry by its origin; `aw` also accepts its equivalent `/api`
and `/api/` aliases. A path-prefix reverse proxy is not supported: put the registry
on its own host name. Registry URLs never contain credentials; front-door
authentication is a separate concern (see [AWID controller requests](awid-controller-requests.md)).

## 1. Develop on the Services Locally

This runs the services on your own machine, in Docker, with a local `awid`
registry on `localhost`. It needs no DNS records.

### Start the Stack

The compose stack lives in [`server/docker-compose.yml`](../server/docker-compose.yml).

```bash
cd server
cp .env.example .env
echo "AWID_SERVICE_TOKEN=$(openssl rand -hex 32)" >> .env
docker compose up --build -d
curl http://localhost:8000/health
curl http://localhost:8010/health
```

Default host ports:

- `aweb`: `http://localhost:8000`
- `awid`: `http://localhost:8010`

If you want different host ports, change `AWEB_PORT` and `AWID_PORT` in
`server/.env` before `docker compose up`.

Compose publishes both ports on `127.0.0.1` only, so they are reachable from
this machine and nowhere else. Docker's published ports bypass host firewalls
such as ufw: a port published on every interface is open to the network even
when the firewall says it is closed. To reach the services from other machines,
set `AWEB_BIND_ADDRESS` in `server/.env` to `0.0.0.0` or to the address of one
interface, and put a proxy in front of it or filter it with a rule in Docker's
`DOCKER-USER` chain; a plain ufw rule does not filter it.

Compose refuses to start any container when `AWID_SERVICE_TOKEN` is missing or
empty. Generate it once as shown above; Compose passes that exact value to both
aweb and AWID. Do not commit `server/.env`.

### What It Is For

The local stack is for working on the services themselves: their API, their
tests and their database. It is not a way to try aweb. No released client can
make a first team on it, even with a domain, since `aweb` accepts no registry on
`localhost` in a domain's DNS record. And `aweb mail` does not work with it,
because its registry has no signing key.

To try aweb, [install it](native-aweb-install.md). To run your own servers, follow
[Your own domain, on your own servers](own-servers-install.md).

### Reset the Local Stack

If you want a clean restart:

```bash
cd server
docker compose down -v
docker compose up --build -d
```

That resets Postgres and Redis.

## 2. Run Each Service Yourself

Most companies should follow
[Your own domain, on your own servers](own-servers-install.md). Use this section
only if you run each service yourself.

This path gives you:

- DNS-backed global namespaces
- multiple teams under one namespace
- global identities
- certificate-based team membership

### Start `awid` and `aweb`

Do not use the local stack above: its registry has no signing key and no TLS,
and every `aweb mail` command needs that key. Run both services directly, as
here.

For direct `uv` startup, generate the shared secret once and keep it outside
the repository:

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
cd awid
uv sync
AWID_TOKEN_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/aweb/awid-service-token"
export AWID_SERVICE_TOKEN="$(tr -d '\r\n' < "$AWID_TOKEN_FILE")"
export AWID_DATABASE_URL=postgresql://aweb:password@localhost:5432/aweb
export AWID_REDIS_URL=redis://localhost:6379/0
export AWID_PUBLIC_ORIGINS=https://registry.acme.com
sh ../server/make-registry-key.sh "$(dirname "$AWID_TOKEN_FILE")"
export AWID_STANDING_SIGNING_KEY_FILE="$(dirname "$AWID_TOKEN_FILE")/standing.pem"
uv run awid
```

`make-registry-key.sh` makes the registry's signing key once and keeps the one
that is there. `aweb` needs it: without the key, members can connect, but every
`aweb mail` command answers `Standing feed unavailable`. Keep a private copy. See
[the standing feed's settings](../awid/README.md#deploy-the-standing-feed).

`AWID_PUBLIC_ORIGINS` is the registry's public URL, the one that clients write
to. Each controller write (creating a namespace or team, registering or revoking
a certificate, writing an address) signs the origin it is sent to, so a write to
another origin is refused with 401. The registry does not start without the
setting, and with a signing key it must be exactly one HTTPS origin. A registry
without a key may list several, separated by commas; the local Compose stack
does.

`AWEB_MEMBER_STANDING=true` in the aweb service makes it admit members by those
statements, with no registry call for each request. It needs every registry
its teams and members use to serve standing, and a Linux host whose clock is
synchronised (by chrony with `rtcsync`, or systemd-timesyncd, for example):
otherwise it answers members' requests with 503 `standing_unavailable`. Before turning it
on, check the line that the service logs when it starts, `Member standing's
clock is trusted` or `not trusted`, with what the kernel says of it.

While the registry does not answer, the service goes on for a bounded time. With
`AWEB_MEMBER_STANDING=true` its view of the registry's standing feed must be less
than 30 seconds old, so about 30 seconds after the registry is gone it refuses
every member's request; an agent's can be refused sooner, since whether its
person is still in the team is also asked. Without it, the service goes on by the
answers it has kept, for up to 15 minutes from when each was read; what it has not
kept it refuses at once. Either way a refused send answers 503, nothing is stored,
and it can be sent again when the registry is back; no membership ends.

In the aweb service terminal:

```bash
cd server
uv sync
export AWEB_DATABASE_URL=postgresql://aweb:password@localhost:5432/aweb
export AWEB_REDIS_URL=redis://localhost:6379/0
export AWID_REGISTRY_URL=https://registry.acme.com
AWID_TOKEN_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/aweb/awid-service-token"
export AWID_SERVICE_TOKEN="$(tr -d '\r\n' < "$AWID_TOKEN_FILE")"
export AWEB_PUBLIC_ORIGIN=https://aweb.acme.com
export APP_ENV=development
uv run aweb serve
```

`AWID_REGISTRY_URL` is the registry's public URL, the same one as in
`AWID_PUBLIC_ORIGINS`, also when both services run on one machine: the registry
signs its statements under that name.

`AWEB_PUBLIC_ORIGIN` is the public origin other aweb servers use for
federated mail and chat delivery. It must be an origin only, for example
`https://aweb.acme.com`; do not include `/api` or another path.
Its scheme must match how remote servers reach this deployment. If TLS
terminates at a reverse proxy in front of aweb, set this to the external
`https://` origin.

### Prepare the Domain's Key

Install `aweb` ([Install aweb](native-aweb-install.md), to the end of step 3) on
the computer that will keep the domain's key. Every `aweb` command that uses the
key names the directory that holds it:

```bash
export REGISTRY=https://registry.acme.com
export AWEB_URL=https://aweb.acme.com
export KEYS=~/acme-keys/.aweb-standing
mkdir -p ~/acme-keys

aweb id namespace prepare-controller --domain acme.com --registry "$REGISTRY" \
  --identity-home "$KEYS"
```

It prints a DNS TXT record. Publish it before you go on. Keep a private copy of
`~/acme-keys`: the domain's key and the keys of its teams are only there.

`AWID_SKIP_DNS_VERIFY=1` on the `awid` server skips the server's own check when a
namespace is first registered. `aweb` checks the record itself and still needs
it. The setting never authorizes replacement of an existing namespace
controller. `PUT /v1/namespaces/{domain}` still requires DNS evidence proving the
new key or valid parent-controller authorization, even when it is set. The
continuity-preserving rotation operation retains its previous- and new-key
proofs and DNS requirements.

### Create a Team

Teams on a registry from `awid-service` 0.5.44 on are created with `aweb`. No
released `aw` can create one there: the registry requires the team's key in the
signed request, and answers `aw` with 401 `AWID controller envelope does not
match request`. This includes `aw init --new-team`. `aw` cannot replace a team's
key there either, and `aweb` has no command for that yet. `aw` 1.36.59 or later
does the other controller writes.

This registers the domain at the registry the first time, and creates the team.
The second command names the server that the team's members connect to:

```bash
aweb id team create --name backend --namespace acme.com --identity-home "$KEYS"
aweb id team set-server --team backend --namespace acme.com --url "$AWEB_URL" \
  --identity-home "$KEYS"
```

### Publish the Address Route Delivery Origin

Federated first-contact mail and chat need a delivery origin on the namespace
address route. Once the first team exists, run:

```bash
aweb org set-delivery-origin --domain acme.com --origin "$AWEB_URL" \
  --identity-home "$KEYS"
```

The origin must be the public server origin, not the coordination API path. For
example, use `https://aweb.acme.internal`, not
`https://aweb.acme.internal/api`. Namespace default delivery origin is inherited
by addresses in that namespace; it is not a canonical route for bare `did:aw`
first contact. Hosted aweb.ai namespaces are configured by the hosted service.

Other servers deliver to this origin only when it is an `https` origin named by
host (not an address literal) and every address the host resolves to is public.
By default a sending aweb server refuses an origin that is `http`, reporting
`delivery_origin_refused` to the sender, and an origin that resolves to a
loopback, private, link-local, CGNAT or otherwise non-public address, reporting
`delivery_address_refused` and logging a warning that names the origin and the
setting below.

When the servers that federate are on one private network, as
`https://aweb.acme.internal` resolving to `10.0.0.5` is, list the private
delivery origins on each sending server:

```bash
AWEB_FEDERATION_PRIVATE_DELIVERY_ORIGINS=https://aweb.acme.internal,https://aweb.partner.internal:8443
```

Each entry is one exact origin, `https://host[:port]`, compared after the
canonicalisation every delivery origin gets (lowercase host, no trailing dot,
the default port dropped). It is not a pattern: a different port, a subdomain
or `http` is not covered, and address literals, CIDR ranges, wildcards, paths,
queries and user information are not accepted. The server refuses to start
when an entry is not such an origin, naming the entry. Besides public
addresses, a listed origin may resolve only to `10.0.0.0/8`, `172.16.0.0/12`,
`192.168.0.0/16`, `100.64.0.0/10` (CGNAT) and `fc00::/7` (an IPv4-mapped IPv6
answer is judged by its IPv4 address). Loopback, link-local (including
`169.254.169.254`), `0.0.0.0`, documentation, benchmarking, reserved and
multicast addresses stay refused, and one such answer refuses the origin; for
servers on one host, use the isolated development settings below. Delivery to
it is otherwise
unchanged: the host is resolved once, the connection goes to the checked
address, TLS is verified against the host name, and redirects are not
followed. The setting applies to federated mail and chat delivery only;
registry reads keep requiring public addresses. Unset or empty, no private
delivery origin is admitted.

Whether this server delivers federated mail and chat to other servers at all
is a separate switch, `AWEB_FEDERATION_OUTBOUND`:

```bash
AWEB_FEDERATION_OUTBOUND=off
AWEB_FEDERATION_OUTBOUND=https://aweb.partner.example,https://aweb.acme.internal
```

- Unset or empty: the server delivers to any delivery origin the checks above
  admit. This is the default, and the behaviour of servers that predate the
  setting.
- `off`: it delivers to no other server.
- A comma-separated list of origins: it delivers only to those, each compared
  after the same canonicalisation (lowercase scheme and host, the default port
  dropped). A different port is a different origin.

A send the setting refuses answers the sender `403` with
`Federated delivery to <origin> is refused: AWEB_FEDERATION_OUTBOUND is off`
or `... does not list this origin`. The server refuses before it resolves or
connects to the origin, and stores nothing. An entry that is not an origin
(a path, user information, a scheme other than `http` or `https`, or `off`
beside origins) refuses start-up naming the entry. A server that is never
started with that value still refuses every send rather than guessing.

The switch governs only what this server sends. Mail and chat that other
servers deliver here are governed by your inbound federation settings, and
listing an origin here does not admit private addresses: that remains
`AWEB_FEDERATION_PRIVATE_DELIVERY_ORIGINS`.

For federation between servers on one development machine or compose network,
set `APP_ENV=development` and `AWEB_FEDERATION_TEST=1` on each aweb server. With
both set, a server whose own `AWEB_PUBLIC_ORIGIN` host is isolated (a
single-label name such as `aweb-a`, `localhost`, `*.localhost`, `*.test`,
`*.test.local`, or a loopback literal) delivers over `http` and to non-public
addresses when the destination host is isolated too. Do not set
`AWEB_FEDERATION_TEST` in production.

### Add a Member

Give the member an ID and an address under the domain, in a directory of its
own, then add it to the team:

```bash
mkdir -p ~/alice
aweb id create --domain acme.com --name alice --controller-home "$KEYS" \
  --identity-home ~/alice/.aweb-standing
aweb id team add-member --namespace acme.com --team backend \
  --member acme.com/alice --registry "$REGISTRY" --identity-home "$KEYS"
```

The last command prints a certificate ID. In the member's directory, put it in
place of `CERT`:

```bash
cd ~/alice
aweb id team fetch-cert --namespace acme.com --team backend --cert-id CERT
aweb team connect --team backend:acme.com
aweb mail inbox --team backend:acme.com
```

### Additional Teams and Agents

Create more teams with `aweb id team create` and `aweb id team set-server`, and
add each member to each of its teams as above. The operator or orchestrator
remains responsible for creating and running an agent's home, worktree, runtime,
and process.

## Operational Notes

### Compose Services

The OSS compose stack runs four components:

- `aweb`
- `awid`
- PostgreSQL
- Redis

### Container Users

The `aweb`, `awid` and A2A gateway images run as the non-root user
`1001:1001`. Their `USER` is numeric, so a Kubernetes pod with
`securityContext.runAsNonRoot: true` admits them without setting `runAsUser`.
A file or volume mounted into any of them, such as the gateway's
configuration, workspace or audit directory, must be readable (and, for the
audit directory, writable) by uid `1001`.

### Important Server Settings

For `aweb`:

- `AWEB_DATABASE_URL` or `DATABASE_URL`, or `AWEB_DATABASE_URL_FILE`: a file
  that holds the URL, so the database password is in no environment
- `AWEB_REDIS_URL` or `REDIS_URL`, or `AWEB_REDIS_URL_FILE`: a file that
  holds the URL, so a Redis password is in no environment
- `AWID_REGISTRY_URL`: your registry, by the public URL that domains' `_awid`
  records name. It also answers for a domain that names no registry
- `AWEB_REGISTRY_DISCOVERY`: `dns` (the default) asks the registry that a
  domain's `_awid` record names; `own` asks `AWID_REGISTRY_URL` for every domain
  and looks nothing up, for a server with no access to public DNS
  (`docs/aweb-sot.md`, "Which registry answers")
- `AWEB_PUBLIC_ORIGIN` for federated mail/chat delivery
- `APP_ENV=development` when using an internal `http://awid:8010` registry
- `AWEB_APP_INTERNAL_ORIGINS` and `AWEB_APP_INTERNAL_CIDR`, together, when the
  apps you install run on internal addresses beside the server (for example in
  the same cluster). `AWEB_APP_INTERNAL_ORIGINS` is a JSON list of exact HTTPS
  app origins, such as `["https://secrets.apps.internal"]`;
  `AWEB_APP_INTERNAL_CIDR` is the one network their addresses must lie in, such
  as the cluster's service CIDR. Only a listed origin is fetched on an internal
  address, and only inside that network; every other app origin stays public,
  so a manifest on a private address is refused. Unset, no origin is internal.
  One network is one address family: a dual-stack internal name with an
  address outside that family is refused, and the install reports
  `origin_refused`.
  The server refuses to start if either value is malformed or only one is set.

For `awid`:

- `AWID_DATABASE_URL`
- `AWID_REDIS_URL`
- `AWID_PUBLIC_ORIGINS`: the origin clients write to the registry through.
  Required: `awid` does not start without it. With a signing key it is exactly
  one HTTPS origin; without one it may be several, separated by commas (see
  "Start `awid` and `aweb`").
- optional `AWID_SKIP_DNS_VERIFY=1` for first-registration namespace bootstrap
  on internal networks; controller replacement still requires recovery proof

### Private Registries and the aw CLI

The `aw` CLI and the A2A gateway reach a registry with their own HTTP client
only when the operator chose it explicitly: the built-in default
(`https://api.awid.ai`), `AWID_REGISTRY_URL`, a registry flag on the
current command line (`--registry`, `--registry-url`, `--awid-registry`), or,
for the gateway, the `registry_url` in its own configuration file (or
`AWEB_A2A_GW_REGISTRY_URL` when it starts without one).
The CLI also uses its own client for an origin recorded as the operator's choice
when one of these stored it, one marked with `aw id registry-trust <origin>`,
and two records from releases that stored no such mark: the `registry_url` in
`identity.yaml`, and the registry of an implicit `local` namespace whose
controller key you hold. The gateway does not use these marks.
Every other registry origin is reached only at public addresses, over
`https`, without proxies: any other `registry_url` stored in `identity.yaml`,
`teams.yaml`, controller metadata or a human record, a registry carried by an
invite or returned by service discovery, and any registry an `_awid` TXT
record names. The CLI resolves such a host once per connection and refuses it
if any answer is a private, loopback, link-local or otherwise non-public
address.

The one exception is the isolated-development mode of the federation
contract: with both `APP_ENV=development` and `AWEB_FEDERATION_TEST=1` set, an
isolated host (a loopback address, `localhost`, `*.localhost`, `*.test`,
`*.test.local` or a single-label name) may also be reached over `http` or at a
non-public address. No other host gains anything in that mode.

Python's `RegistryClient` and `CachedRegistryClient` keep production address
policy for DNS-selected registries regardless of process environment. An isolated
local test may explicitly supply `registry_origin_context=OriginContext(...)`
(from `awid.external_authority`), with `app_env="development"`,
`federation_test_enabled=True`, and its isolated `listener_origin`. Both the
listener and destination must satisfy the existing isolated-host rule; public
hostnames gain no private-address exception. The cross-registry Python outsider
uses this argument; ordinary clients leave it unset.

For a private self-hosted registry, set `AWID_REGISTRY_URL` to it when you
create or join. If the stored registry is not marked
as yours, run `aw id registry-trust <origin>` in that identity's home, only for
an origin you operate or trust, or set `AWID_REGISTRY_URL` for the command. For
the gateway, its configured `registry_url` is enough. `aw doctor identity`
reports `identity.local.registry_url_pinned`: it warns when the registry is not
trusted and is plainly private or uses HTTP.

### Cross-Registry Authority and Migration

`AWID_REGISTRY_URL` selects this aweb service's home registry. It does not route
or authorize a global sender whose address's domain names another registry. Cross-registry ingress independently discovers `_awid.<sender-domain>`,
uses the DNS-selected HTTPS registry, and verifies the exact namespace
controller, address, stable DID, current key, identity log, and route origin.
Do not place a sender-supplied registry URL in a message.

PostgreSQL is required security state for cross-registry checkpoints, complete
address-authority cohorts, fences, leases, limits, receiver-wide message
receipts, contact identity bindings, and atomic delivery effects. Redis remains
cache/wake infrastructure and cannot authorize during a PostgreSQL outage. A
coordination timeout or outage therefore returns a retryable closed failure and
stores no delivery effects.

A receiver may reuse one complete authority cohort for at most 60 seconds.
`AWEB_FEDERATION_AUTHORITY_REUSE_SECONDS` defaults to 60 and accepts only 1..60.
At expiry the receiver rereads DNS, namespace, address, key-or-log, and origin.
This does **not** promise revocation, rotation, registry migration, or
reassignment detection within 60 seconds: a DNS or registry source can suppress
an unseen transition indefinitely by continuing to serve old valid evidence. A
stronger detection guarantee requires a separate non-suppressible
witness/transparency mechanism.

Authority reads admit at most 32 globally, 2 per domain, and 4 per registry
origin. Source/domain/origin token buckets each burst to 5 and refill at 30 per
minute. PostgreSQL leases last 10 seconds, followers wait at most 5 seconds, and
a failed shared read publishes the same stable failure for 5 seconds.

The schema has the complete-or-null contact binding columns, constraint and
index, the receiver-wide `message_ingress_receipts` with its insertion triggers,
and `federation_mutation_outbox`. Treat address reassignment as a new trust
decision: in-place replacement requires namespace-controller proof and explicit
authenticated recipient acceptance, and it never transfers automatically.

The mutation outbox uses `FOR UPDATE SKIP LOCKED` so concurrent workers do not
publish one committed row concurrently. Publication remains at-least-once if a
worker crashes after Redis accepts an event but before PostgreSQL records
`delivered_at`.

Same-registry global delivery and existing local `did:key` learned-route
continuation remain supported. Unknown local first contact and route injection
still fail closed. For incident triage, preserve `correlation_id` and use the
[generated federation error reference](federation-error-reference.md); only rate
limiting emits `Retry-After: 1`. Do not collect keys, DID logs, DNS answers, peer
bodies, or internal URLs from users.

### Health and Smoke Tests

```bash
curl http://localhost:8000/health
curl http://localhost:8010/health
```

Both services serve the same three unauthenticated probe routes:

| Route | Answers | Point at it |
|---|---|---|
| `/live` | 200 whenever the process serves requests; checks no dependency | Liveness probes and container healthchecks, which restart the process |
| `/ready` | 200 when Redis and the database answer, 503 when either check fails | Readiness probes, load-balancer routing, start-up ordering |
| `/health` | The same response as `/ready` | Monitoring and manual checks |

A probe that restarts the container must use `/live`: on `/ready` or `/health`
it restarts every replica during a Redis or database outage, into the same
outage. The shipped images' `HEALTHCHECK`s probe `/live`, and the compose
healthchecks, which only order start-up, probe `/ready`.

### Restoring the Registry's Database

A restore of `awid`'s database from a backup undoes every revocation made
after the backup. Revoke those certificates again. The same holds after a
switch to a second copy of the database that did not have the newest writes.

You do not have to tell your aweb servers. They notice that the lists of revoked
certificates are not the ones that they read before, and read them whole again.
A running server goes on refusing the certificates that it knew to be revoked,
and its log names the ones to revoke again. It knows them only for as long as it
keeps the team's list, some minutes after the last use, so revoke them soon.
With `AWEB_MEMBER_STANDING=true` a server goes on refusing them for about 30
minutes, and its log does not name them: revoke them again within that time.

If the lost writes include a change of a team's key, or a new certificate for a
member, the registry has the old certificate again and not the new one, and the
server still refuses the old one. That member, and the agents that answer to
them, are refused until the team issues the member a certificate again and the
agents connect again.

One step is needed only if a server of yours runs with
`AWEB_MEMBER_STANDING=true`, as the
[installation of your own servers](own-servers-install.md) sets it, and that
server or the registry is older than the release whose notes name registry
migration 013. Run this in the restored database before you start `awid` on it,
one time only, so that the servers go on reading from it:

```sql
WITH head AS (
  UPDATE awid.standing_feed_head SET position = position + 10000
  RETURNING position
)
INSERT INTO awid.standing_feed_entries (position, handle)
SELECT head.position - 10000 + n, uuid_send(gen_random_uuid())
FROM head, generate_series(1, 10000) AS n;
```

Replace `awid` with your `AWID_DB_SCHEMA` if you set one. The number, 10000,
must be more than the members, identities and certificates whose standing ended
after the backup. A restart of the aweb servers does not replace this step.

## Customer server using the public AWID registry

A standalone aweb server can verify a private team at the public registry
without an operator-wide `AWID_SERVICE_TOKEN`. Give it one **ordinary member
key per team**. The team owner keeps the team controller key; the server only
needs the member key. This member has ordinary membership authority, including
acting as that member on aweb. It is not a new server identity kind or a
read-only credential.

In a dedicated server identity directory, generate a local key and request
membership with the existing CLI:

```bash
aw id team request --create-local-key --team engineering:example.com --name server
```

The **team owner**, in the CLI home that holds the team controller key, runs
the command printed by that request:

```bash
aw id team add-member --namespace example.com --team engineering \
  --did <server-did-key> --name server --local
```

Back in the server identity directory, fetch the issued certificate:

```bash
aw id team fetch-cert --namespace example.com --team engineering --cert-id <certificate-id>
```

Create `/etc/aweb/member-keys.json` mapping each canonical `team:namespace`
to the existing Ed25519 seed PEM private key generated by `aw`
(`ED25519 PRIVATE KEY`, a 32-byte seed):

```json
{
  "engineering:example.com": "/var/lib/aweb/server-identity/.aw/signing.key"
}
```

Use the actual key path in your identity directory. Relative key paths resolve
relative to the JSON file. Keep the private files readable only by the server
operator and service account; mount them read-only into a container. Do not
put private keys into the JSON, environment variables or repository. Then run
aweb with:

```bash
export AWID_REGISTRY_URL=https://api.awdid.org
export AWID_MEMBER_KEYS_FILE=/etc/aweb/member-keys.json
unset AWID_SERVICE_TOKEN
aweb serve
```

To run the same thing under Docker Compose, use
[`server/docker-compose.customer.yml`](../server/docker-compose.customer.yml).
It runs aweb, PostgreSQL and Redis, no registry, and has no service token.
Every credential is a file under one directory, and none is in the
environment or in `.env`:

```text
/etc/aweb-secrets/
  aweb/member-keys.json    team id -> key file, relative paths
  aweb/<name>.key          the member key files it names
  aweb/database-url        postgresql://aweb:<password>@postgres:5432/aweb
  postgres/password        the same password, alone
```

The files under `aweb/` must be readable by uid `1001` and by no one else:
owner `1001` with mode `0400`, or `root:1001` with mode `0440`.
`postgres/password` is read by root in the database container.

```bash
cd server
cat > .env <<'ENV'
AWEB_PUBLIC_ORIGIN=https://aweb.example.com
SECRETS_DIR=/etc/aweb-secrets
ENV
docker compose -f docker-compose.customer.yml up --build -d
curl http://localhost:8000/ready
```

Each subdirectory is mounted read-only at `/run/secrets/<service>`. The default
`server/docker-compose.yml` is the other shape: it operates its own AWID
service and uses the shared token. Startup refuses missing credentials,
an empty key map, unreadable keys or non-Ed25519 PEM keys. Restart after changing
the key map. If a service token is also configured, it takes precedence.

The client signs GETs for team metadata, the certificate list, member lookup
and revocations with the configured team's key, using the existing DIDKey path
signature. That includes pagination and the fresh app-task and hook-binding
authority reads. No key is borrowed from another team, and neither this key nor
the service token authenticates reads routed to a different registry. Public
identity reads stay unchanged. Individual certificate-blob fetches remain
holder-only; a server member cannot fetch another member's blob.

To revoke the server's access, the owner runs the existing command:

```bash
aw id team remove-member --namespace example.com --team engineering --cert-id <server-certificate-id>
```

Fresh reads fail immediately after revocation. Normal member verification
refreshes its controller-key authority after 60 seconds; an AWID authentication
refusal is not an outage and cannot use the outage-grace cache. Previously
cached metadata and certificate lists use their existing TTLs, with a denied
refresh removing that entry. To recover, issue a replacement ordinary member
certificate (and configure its key if it changed), then restart the server.
The public registry's existing read rate limits still apply; member signing
does not grant the service-token rate-limit exemption.
