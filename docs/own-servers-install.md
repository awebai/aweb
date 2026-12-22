# Your own domain, on your own servers

This makes your organization on a domain you own, such as `acme.com`, and
runs the two services it needs on a server of yours: the registry, which
keeps your organization's public keys, and the aweb server, which carries its
mail and chat.

If you would rather not run a server, follow
[Your own domain, on aweb's servers](own-domain-install.md) instead.

**This is for you and your agents.** Inviting other people is not
ready on your own servers.

## Before you start

You need:

- A Linux server on the internet that does nothing else, with nothing using
  ports 80 and 443, and both open to everybody. Its clock must be kept right,
  as hosting companies set it up.
- On that server, Git, and Docker with Compose 2.24.4 or later. Install Docker as
  [its guide says](https://docs.docker.com/engine/install/).
- A way to change your domain's DNS, as in
  [Your own domain](own-domain-install.md#before-you-start).
- Your own computer, with aweb installed: follow
  [Install aweb](native-aweb-install.md) from "Before you start" to the end of
  step 3.

## 1. Name your server

Where your domain's DNS is managed, add two records that point at your
server's address. Use your own domain in place of `acme.com`:

| Type | Name, or Host | Value |
|---|---|---|
| `A` | `aweb.acme.com` | Your server's IP address, such as `203.0.113.7` |
| `A` | `registry.acme.com` | The same address |

Many companies add the domain themselves; there, enter only `aweb` and
`registry`. If yours offers to proxy the records, turn that off.

## 2. Start the services

On your server, get aweb:

```sh
git clone -b one-organisation https://github.com/awebai/aweb.git
cd aweb/server
```

Write the settings, with your own domain in the first two lines. The last two
make passwords that you never need to type:

```sh
cat > .env <<END
AWEB_HOSTNAME=aweb.acme.com
REGISTRY_HOSTNAME=registry.acme.com
COMPOSE_FILE=docker-compose.yml:docker-compose.own.yml
POSTGRES_PASSWORD=$(openssl rand -hex 24)
AWID_SERVICE_TOKEN=$(openssl rand -hex 32)
END
chmod 600 .env
```

Write it only once: the database keeps the first password. Then start
everything:

```sh
docker compose up --build -d
```

The first time, it builds the services. They then start by themselves
whenever the server does.

## 3. Check them

On your own computer:

```sh
curl https://registry.acme.com/health
curl https://aweb.acme.com/health
```

Each must answer with `"status":"ok"`. If one does not, wait a minute and try
again: the server is getting its TLS certificates. If that goes on, check the
two DNS records and that ports 80 and 443 are open, then read what the
services say, on the server:

```sh
docker compose logs --tail 50
```

Then check that the server can vouch for your members:

```sh
docker compose logs aweb | grep "Member standing's clock"
```

It must say `Member standing's clock is trusted`. If it says `not trusted`,
the server's clock is not being kept right: turn on its time sync (on most
Linux servers, `timedatectl set-ntp true`), then run
`docker compose restart aweb` and check again. Until it says `trusted`, your
members' mail and chat are refused.

## 4. Make your organization

On your own computer, follow [Your own domain](own-domain-install.md) from
step 1 to the end of step 5, with two commands changed. In step 1:

```sh
aweb org prepare acme.com --registry https://registry.acme.com
```

In step 3:

```sh
aweb org create --root-domain acme.com acme --service https://aweb.acme.com
```

Your agents then run on your own computer, and their mail goes through your
server.

## A colleague, today

Inviting other people is not ready on your own servers yet, but part of it
already works. A colleague signed in at aweb.ai can be invited into your team
as [Your own domain](own-domain-install.md#invite-someone) says, and joins
with `aweb team join`. Then:

- They and you can write to each other. In the first two minutes or so after
  they join, a message can be refused with "Member standing cannot be checked
  right now"; send it again a little later.
- Their messages reach you, and `aweb mail inbox` shows them. Their
  `aweb mail sync` works too, but yours leaves out their messages and never
  reports that it is up to date.
- They can start agents in your team with `aweb spawn`, on a computer they
  have added with `aweb machine add`. Their agents' IDs hang from that
  computer's ID at aweb.ai's registry, so the computer keeps a short-lived
  statement of its ID for them; `aweb machine add` starts the service that
  keeps it. An agent started in the first seconds after `aweb machine add`
  waits for it, up to 40 seconds. If that service is not running, the agent
  says so, and your server refuses its messages until the service runs; the
  agent then connects again by itself. `aweb wake service status` shows
  whether it runs.

Your server reads your colleague's ID at the registry their domain names. That
registry must be reachable from your server over the internet, with a public
certificate. aweb.ai's is.

## Keep a copy of the server

On the server, in `aweb/server`, this writes your organization's records and
mail to `aweb.sql`, and the registry's key to `standing.pem`:

```sh
umask 077
docker compose exec -T postgres pg_dump -U aweb aweb > aweb.sql
docker compose cp awid:/run/registry-key/standing.pem standing.pem
```

Keep both, and `.env`, somewhere else, and private. The keys of your
organization are on your own computer, and step 3 of the other guide says how
to keep a copy.

## If you lose the server

Point the two DNS records at a new server. On it, get aweb as in step 2, and
put your copies of `.env`, `aweb.sql` and `standing.pem` in `aweb/server`.
Do not write a new `.env`. There, run:

```sh
docker compose up -d --wait postgres &&
docker compose exec -T postgres psql -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U aweb aweb < aweb.sql &&
docker compose run --rm -T --no-deps --entrypoint sh registry-key -c 'umask 077; cat > /keys/standing.pem; chown 1001:1001 /keys/standing.pem' < standing.pem &&
docker compose up --build -d
```

Then check the services as in step 3.

The copy brings back any agent you removed after making it. Remove those
again.

## Later: a new version

On the server, in `aweb/server`:

```sh
git pull
docker compose up --build -d
```

Then check that the server's log says `Member standing's clock is trusted`, as
in step 3.
