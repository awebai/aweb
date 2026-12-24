# Your own domain, on your own servers

This makes your organization on a domain you own, such as `acme.com`, and
runs the two services it needs on a server of yours: the registry, which
keeps your organization's public keys, and the aweb server, which carries its
mail and chat.

If you would rather not run a server, follow
[Your own domain, on aweb's servers](own-domain-install.md) instead.

It is for you and your agents first. [Give your people IDs](#give-your-people-ids)
says how to give the people you invite IDs under a domain of yours.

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

On your server, get this version of aweb, 1.27.58:

```sh
git clone -b own-servers-v1.27.58 https://github.com/awebai/aweb.git
cd aweb/server
```

Each version has a tag like this one. [Later: a new version](#later-a-new-version)
says how to move to a newer one.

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

## Give your people IDs

You can give the people you invite an ID of their own under a domain of
yours, the way aweb.ai gives its people IDs under `pilot.aweb.ai`. Choose a
name under your domain that you use for nothing else; this guide uses
`people.acme.com`. Your organization and its teams stay as they are, with
their keys on your own computer.

A new key signs these IDs, and it lives on your server, in a service called
the key holder. That key can issue, revoke and replace people's IDs under
`people.acme.com`, and nothing else. A second service, the mail check, mails
each invited person a code through a mail account of yours, to prove the
invitation reached them.

You need a mail account that can send from an address of yours, such as
`ids@acme.com`: its server's name, and a username and password for sending,
on port 587.

### Name the two services

Where your domain's DNS is managed, add two more records that point at your
server's address:

| Type | Name, or Host | Value |
|---|---|---|
| `A` | `holder.acme.com` | Your server's IP address |
| `A` | `verify.acme.com` | The same address |

### Add the settings

On your server, in `aweb/server`, with your own names and mail account:

```sh
cat >> .env <<END
HOLDER_HOSTNAME=holder.acme.com
VERIFIER_HOSTNAME=verify.acme.com
SMTP_HOST=smtp.example.net
MAIL_FROM=ids@acme.com
END
sed -i 's|^COMPOSE_FILE=.*|COMPOSE_FILE=docker-compose.yml:docker-compose.own.yml:docker-compose.people.yml|' .env
```

Then write the mail account's username and password, each in its own file,
and hand them to the mail check:

```sh
umask 077
printf '%s' 'YOUR-MAIL-USERNAME' > smtp-username
printf '%s' 'YOUR-MAIL-PASSWORD' > smtp-password
docker compose run --rm -T --no-deps -v "$PWD/smtp-username:/s/u" -v "$PWD/smtp-password:/s/p" --entrypoint chown registry-key 1001:1001 /s/u /s/p
```

### Make the two keys

The mail check's own key, which the key holder trusts:

```sh
docker compose run --rm -T mailbox-verifier init
echo "VERIFIER_KEY=$(docker compose run --rm -T mailbox-verifier public-key | sed 's/.*"\(did:key:[^"]*\)".*/\1/')" >> .env
```

The key of `people.acme.com`:

```sh
docker compose run --rm -T key-holder init --organisation people.acme.com
```

It prints a line with `"did_key":"did:key:..."`. Where your domain's DNS is
managed, add a `TXT` record for `_awid.people.acme.com` whose value is the
following, with that key in place of `THE-KEY`:

```
awid=v1; controller=THE-KEY; registry=https://registry.acme.com;
```

When the record is there, register the domain at your registry, with the
same key in place of `THE-KEY`:

```sh
echo '{"operation":"namespace_register","domain":"people.acme.com","controller_did":"THE-KEY"}' | docker compose run --rm -T key-holder --registry-origin https://registry.acme.com --origin https://holder.acme.com registry
```

### Start them

```sh
docker compose up --build -d
docker compose ps key-holder mailbox-verifier
```

Both must show `running`. If one does not, read what it says with
`docker compose logs key-holder mailbox-verifier`.

### Give yourself an ID there

You invite people with an ID of your own under `people.acme.com`. On your
own computer:

```sh
aweb id human init --domain people.acme.com
```

It prints your new ID, the `Human:` line, and its key, the `Key:` line. On
the server, with those in place of `YOUR-ID` and `YOUR-KEY`:

```sh
docker compose run --rm -T key-holder --registry-origin https://registry.acme.com --origin https://holder.acme.com issue-person --person YOUR-ID --identity-key YOUR-KEY > issued.json
```

Copy `issued.json` to your own computer and register it there:

```sh
aweb id human register issued.json --human YOUR-ID --human-domain people.acme.com
```

### Invite someone

On your own computer, with their mail address, the name of their address
under `people.acme.com` in lower case, and your ID:

```sh
aweb id invite bob@example.com --name bob --domain people.acme.com --issuer https://holder.acme.com --human YOUR-ID --human-domain people.acme.com
```

Send Bob the invitation it prints, privately. Bob follows
[Install aweb](native-aweb-install.md) to the end of step 3, then runs:

```sh
aweb id enroll
```

He pastes the invitation, chooses a passphrase, and types the code the mail
check sends to his address. It ends with `Registered your ID did:aw:... under
people.acme.com` and his address, `people.acme.com/bob`. He sends you that ID in this form, his ID in place of
`HIS-ID`:

```
HIS-ID --human-domain people.acme.com
```

Invite him into your team by that line, as
[Your own domain](own-domain-install.md#invite-someone) says. Always invite by
the ID he sends, not by his address alone. Keep the `Certificate:` line the
invitation command prints: it is how you remove him from the team later. He
joins, naming his ID, since he did not sign in at aweb.ai:

```sh
cd ~
aweb team join --human HIS-ID --human-domain people.acme.com
```

He adds the same `--human HIS-ID --human-domain people.acme.com` to his
`aweb mail` commands.

The mail check sends at most 20 codes an hour for everyone together, and 5 an
hour to one address.

### Keep a copy of the key holder

The key holder's key is in its own storage on the server. To keep a copy,
in `aweb/server`, which stops the key holder for a moment:

```sh
umask 077
docker compose stop key-holder &&
docker compose run --rm -T --no-deps --entrypoint tar key-holder -C /var/lib/aweb-key-holder -cf - state > key-holder.tar &&
docker compose start key-holder
```

Keep `key-holder.tar` as you keep the server's copy: somewhere else, and
private.

If that key is stolen, whoever holds it can make IDs under `people.acme.com`
that look like your people's, but they join none of your teams unless you
invite them. They can also revoke your people's IDs, and point a person's
address under `people.acme.com` at an ID of theirs. Your teams and the
contacts people have already made name each person's ID, not their address,
so those still reach the right person.

### If the key holder's key is lost or stolen

A key you can restore is not lost. If the server or its storage fails, put
the copy back, in `aweb/server`:

```sh
docker compose stop key-holder &&
docker compose run --rm -T --no-deps --entrypoint tar key-holder -C /var/lib/aweb-key-holder -xf - < key-holder.tar &&
docker compose start key-holder
```

Only a key that is gone, with no copy, or that someone else may have, needs
replacing. Replacing the key ends every ID under `people.acme.com`, yours
included. Each person needs a new ID: remove their old one from each team,
invite them again, and add the new ID to their teams. Your organization and
its teams are not affected.

To replace it, set the old key aside and make a new one, in `aweb/server`:

```sh
docker compose stop key-holder &&
docker compose run --rm -T --no-deps --entrypoint mv key-holder /var/lib/aweb-key-holder/state /var/lib/aweb-key-holder/state.replaced &&
docker compose run --rm -T --no-deps key-holder init --organisation people.acme.com
```

It prints the new `"did_key"`. Change the `TXT` record for
`_awid.people.acme.com` so that its `controller=` names that key. When the
record is there, make the new key the domain's, and start the key holder
again:

```sh
docker compose run --rm -T key-holder --registry-origin https://registry.acme.com --origin https://holder.acme.com recover --organisation people.acme.com &&
docker compose start key-holder
```

The old key can issue nothing from then on. Give yourself an ID there again,
as above. Then, for each person, remove their old ID from the team, on your
own computer, with the `Certificate:` line you kept in place of `CERT`:

```sh
aweb id team remove-member --team main --namespace acme.com --cert-id CERT --founder-home ~/.config/aw/founder/acme.com
```

For any other team they are in, run it again with that team's name after
`--team` and the `Certificate:` line from that invitation. Until you do,
their old ID keeps their name in the team, and inviting the new one by that
name is refused. Then invite each person again, as above, and
keep a new copy of the key holder.

## A colleague, today

A colleague signed in at aweb.ai, rather than given an ID of yours, can be invited into your team
as [Your own domain](own-domain-install.md#invite-someone) says, and joins
with `aweb team join`. Then:

- They and you can write to each other. In the first two minutes or so after
  they join, a message can be refused with "Member standing cannot be checked
  right now"; send it again a little later.
- Their messages reach you, and `aweb mail inbox` shows them. Their
  `aweb mail sync` works too, but yours leaves out their messages, and tries
  them again while it runs.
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

On the server, in `aweb/server`, this makes the directory `copy`, with your
organization's records and mail in `aweb.sql`, the registry's key in
`standing.pem`, and the version the server runs in `version`. The new copy
is made beside the earlier one and takes its place only once it is
complete; the earlier one is then kept as `copy.old`. If a step before the
last line fails, `copy` stays as it was. If the last line fails, the earlier
copy may be in `copy.old` with no `copy`: run this again, or put the earlier
one back with `mv copy.old copy`. A run that finds no `copy` leaves
`copy.old` as it is:

```sh
umask 077 &&
rm -rf copy.new && mkdir copy.new &&
docker compose exec -T postgres pg_dump -U aweb aweb > copy.new/aweb.sql &&
grep -q '^-- PostgreSQL database dump complete' copy.new/aweb.sql &&
docker compose cp awid:/run/registry-key/standing.pem copy.new/standing.pem &&
git describe --tags --match 'own-servers-v*' --always --abbrev=40 > copy.new/version &&
{ test ! -e copy || { rm -rf copy.old && mv copy copy.old; }; } && mv copy.new copy
```

Keep `copy`, and `.env`, somewhere else, and private. The keys of your
organization are on your own computer, and step 3 of the other guide says how
to keep a copy.

## If you lose the server

Point the two DNS records at a new server. On it, get aweb as in step 2, and
put your copies of `.env` and of the directory `copy` in `aweb/server`. Do
not write a new `.env`. There, run this. Its first line moves to the version
your copy came from, because a copy only goes back into that version:

```sh
git checkout "$(cat copy/version)" &&
docker compose up -d --wait postgres &&
docker compose exec -T postgres psql -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U aweb aweb < copy/aweb.sql &&
docker compose run --rm -T --no-deps --entrypoint sh registry-key -c 'umask 077; cat > /keys/standing.pem; chown 1001:1001 /keys/standing.pem' < copy/standing.pem &&
docker compose up --build -d
```

Then check the services as in step 3. If there is a newer version, move to
it afterwards, as in [Later: a new version](#later-a-new-version).

The copy brings back any agent you removed after making it. Remove those
again.

## Later: a new version

A new version changes your database as it starts, and the version you had
cannot use the changed database. So take a copy first: it is how you go back.

Before you start, read this section in the new version's guide. If the new
version needs a new setting or step, it says so here. The newest version's
tag is the last line of:

```sh
git fetch --tags && git tag -l 'own-servers-v*' --sort=v:refname
```

First take a copy, as in [Keep a copy of the server](#keep-a-copy-of-the-server).
If you give your people IDs, also take the copy in
[Keep a copy of the key holder](#keep-a-copy-of-the-key-holder). Keep these
until the new version has run for a while.

Then move to the new version and start it. On the server, in `aweb/server`,
with its tag in place of `NEW-TAG`:

```sh
git checkout NEW-TAG &&
docker compose up --build -d
```

Check the services as in [step 3](#3-check-them), including the line
`Member standing's clock is trusted`. Then check, on your own computer, that
`aweb mail inbox` still shows your mail.

### If the new version does not work

Go back to the version you had and put your copy back. The copy you took
before moving, in `copy`, names that version in `copy/version`. On the
server, in `aweb/server`, run this. Its first two lines check that the copy
is complete; without it, nothing is stopped or removed:

```sh
grep -q '^-- PostgreSQL database dump complete' copy/aweb.sql &&
test -s copy/version &&
docker compose stop &&
git checkout "$(cat copy/version)" &&
docker compose up -d --wait postgres &&
docker compose exec -T postgres dropdb -h 127.0.0.1 -U aweb --force aweb &&
docker compose exec -T postgres createdb -h 127.0.0.1 -U aweb aweb &&
docker compose exec -T postgres psql -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U aweb aweb < copy/aweb.sql &&
docker compose up --build -d
```

If you give your people IDs, put the key holder's copy back too, with the
first command in
[If the key holder's key is lost or stolen](#if-the-key-holders-key-is-lost-or-stolen),
the one that restores the copy. Do not replace its key. Then check the
services as in step 3.

Anything done after the copy, such as mail sent, people invited or agents
added or removed, is gone. Do it again.
