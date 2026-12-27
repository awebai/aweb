# Your own domain, on your own servers

This makes your organization on a domain you own, such as `acme.com`, and
runs the two services it needs on a server of yours: the registry, which
keeps your organization's public keys, and the aweb server, which carries its
mail and chat.

If you would rather not run a server, follow
[Your own domain, on aweb's servers](own-domain-install.md) instead.

It is for you and your agents first. If the people you invite should get IDs
under your domain, read [Give your people IDs](#give-your-people-ids) before
step 4: it replaces that step.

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

On your server, get the newest release of aweb:

```sh
git clone https://github.com/awebai/aweb.git
cd aweb/server
git checkout "$(git tag -l 'aweb-v*' --sort=-v:refname | grep -v rc | head -1)"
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

If the people you invite should get an ID under your domain from you, such as
`acme.com/bob`, skip this step and follow
[Give your people IDs](#give-your-people-ids) instead: it makes your
organization another way, and this guide has no way to change one made here
to it. Read its first paragraphs to decide.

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

Do this in place of step 4. It makes your organization so that you can give
each person you invite an ID of their own under your domain, with an address
there such as `acme.com/bob`, the way aweb.ai gives its people theirs.

For that, your organization's own key lives on your server, in a service
called the key holder, and not on your computer. The key holder uses it for a
short list of things: to make the organization for the founder you name, to
give a person an ID when one of your admins invites them, and to change the
organization's settings, add a team or name its mail server when an admin
asks. The keys of your teams stay on your own computer, so only you add
members and agents to them.

A second service, the mail check, mails each invited person a code through a
mail account of yours, to prove the invitation reached them.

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

Your organization's key:

```sh
docker compose run --rm -T key-holder init --organisation acme.com
```

### Start them

```sh
docker compose up --build -d
docker compose ps key-holder mailbox-verifier
```

Both must show `running`. If one does not, read what it says with
`docker compose logs key-holder mailbox-verifier`.

### Make your organization

On your own computer, make a new directory for your organization, outside any
other team's directory:

```sh
mkdir -p ~/acme
cd ~/acme
aweb org prepare acme.com --registry https://registry.acme.com --holder https://holder.acme.com
```

It prints a DNS record, and a command that ends with your new ID, after
`--person`, and its key, after `--identity-key`. Add the record where your
domain's DNS is managed, as
[Your own domain](own-domain-install.md#2-add-the-dns-record) says.

Then tell the key holder that you are the founder. On the server, in
`aweb/server`, with that ID and key in place of `YOUR-ID` and `YOUR-KEY`:

```sh
docker compose run --rm -T key-holder found --person YOUR-ID --identity-key YOUR-KEY
```

The key holder makes the organization for that ID only, and only once.

Back on your own computer, in the same directory, choose a short name in
lowercase letters, such as `acme`:

```sh
aweb org create --root-domain acme.com acme --service https://aweb.acme.com
```

If it says the DNS record is not there yet, wait some minutes and run it
again. When it is ready, it tells you where the keys of your teams are.
**Make a copy of that directory and keep it private**, and copy
`aweb-org.yaml` too, as [Your own domain](own-domain-install.md#3-make-your-organization)
says. Every computer that opens that directory needs aweb 0.1.9 or later. Then follow that guide's steps 4 and 5.

### Invite someone

On your own computer, with their mail address, the name of their address
under `acme.com` in lower case, the team they are to be in, and your ID:

```sh
aweb id invite bob@example.com --name bob --team main --domain acme.com --issuer https://holder.acme.com --human YOUR-ID
```

Send Bob the invitation it prints, privately. Bob follows
[Install aweb](native-aweb-install.md) to the end of step 3, then runs:

```sh
aweb id enroll
```

He pastes the invitation, chooses a passphrase, and types the code the mail
check sends to his address. It ends with `Registered your ID did:aw:... under
acme.com`, his address, `acme.com/bob`, and `You are in main:acme.com, and
connected.` He did not sign in at aweb.ai, so he adds
`--human HIS-ID --human-domain acme.com` to his `aweb mail` commands, with that
ID in place of `HIS-ID`.

It is your computer that lets him into the team, so it must be on, with the
background service that `aweb machine add` set up. If it is off, Bob still gets
his ID and address, and is told that he is not in the team yet. When your
computer is on again, he runs `aweb id enroll` once more with the same
invitation. Your computer lets in one person for each invitation, and nobody
once it has expired, after 7 days.

`aweb id invite` also prints a command that shows what came of the invitation,
and, until Bob is in, how to stop your computer letting him in.

A team that runs your organization, such as `admin`, is not joined this way.
Leave out `--team`, and once Bob has his ID, invite him to it by that ID, as
[Your own domain](own-domain-install.md#invite-someone) says.

The mail check sends at most 20 codes an hour for everyone together, and 5 an
hour to one address.

### Remove someone

To remove a person from a team, on your own computer, run the command that
`aweb id invite` printed for them, and put the `Certificate:` it shows in place
of `CERT`:

```sh
aweb id team remove-member --team main --namespace acme.com --cert-id CERT --founder-home ~/.config/aw/founder/acme.com
```

For any other team they are in, run it again with that team's name after
`--team` and the `Certificate:` line from that invitation.

To end a person's ID, as when their key is lost or stolen, on the server, in
`aweb/server`, with their ID in place of `THEIR-ID`:

```sh
docker compose run --rm -T key-holder --registry-origin https://registry.acme.com --origin https://holder.acme.com revoke-person --person THEIR-ID
```

Nothing signed with that ID is accepted from then on. To give them a new one,
remove the old ID from their teams, then invite them again.

### Keep a copy of the key holder

Your organization's key is in the key holder's own storage on the server. To
keep a copy, in `aweb/server`, which stops the key holder for a moment:

```sh
umask 077
docker compose stop key-holder &&
docker compose run --rm -T --no-deps --entrypoint tar key-holder -C /var/lib/aweb-key-holder -cf - state > key-holder.tar &&
docker compose start key-holder
```

Keep `key-holder.tar` as you keep the server's copy: somewhere else, and
private.

If the server or its storage fails, put the copy back, in `aweb/server`:

```sh
docker compose stop key-holder &&
docker compose run --rm -T --no-deps --entrypoint tar key-holder -C /var/lib/aweb-key-holder -xf - < key-holder.tar &&
docker compose start key-holder
```

Without a copy, aweb cannot give that key back, and nobody can be given an
ID under your domain again. And whoever has that key, or controls the server
it is on, controls your organization: they can make IDs under `acme.com`, end
your people's IDs, point an address there at an ID of theirs, and change which
team its admins are. They cannot add anyone to a team you have: those keys
are on your own computer. Your teams and the contacts people have already
made name each person's ID, not their address, so those still reach the right
person.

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

On the server, in `aweb/server`, this makes a directory named by the time, such
as `copy-20261227-101500`, with your organization's records and mail, the
registry's key, and the version of aweb that they belong to:

```sh
umask 077 && COPY="copy-$(date +%Y%m%d-%H%M%S)" && mkdir "part-$COPY" &&
docker compose exec -T postgres pg_dump -U aweb aweb > "part-$COPY/aweb.sql" &&
docker compose cp awid:/run/registry-key/standing.pem "part-$COPY/standing.pem" &&
git rev-parse HEAD > "part-$COPY/version" &&
test ! -e "$COPY" && mv "part-$COPY" "$COPY"
```

A directory whose name starts with `part-` is a copy that did not come to its
end.

Keep it, and `.env`, somewhere else, and private. The keys of your
organization are on your own computer, and step 3 of the other guide says how
to keep a copy.

If you gave your people IDs, your organization's own key is on the server:
keep `key-holder.tar` as well, which
[Keep a copy of the key holder](#keep-a-copy-of-the-key-holder) makes, and
the two mail account files, `smtp-username` and `smtp-password`.

## If you lose the server

Point the two DNS records at a new server. On it, get aweb as in step 2, and
put your `.env` and your copy in `aweb/server`. Do not write a new `.env`.
There, run this, with your copy's name in the first line. It moves aweb to the
version that the copy belongs to:

```sh
COPY=copy-20261227-101500
git checkout "$(cat $COPY/version)" &&
docker compose up -d --wait postgres &&
docker compose exec -T postgres psql -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U aweb aweb < $COPY/aweb.sql &&
docker compose run --rm -T --no-deps --entrypoint sh registry-key -c 'umask 077; cat > /keys/standing.pem; chown 1001:1001 /keys/standing.pem' < $COPY/standing.pem &&
docker compose up --build -d
```

Then check the services as in step 3.

If you gave your people IDs, put `key-holder.tar` there too, and write the
two mail account files again, with the second command of
[Add the settings](#add-the-settings), before you run it. Afterwards, put the
key holder's copy back, as
[Keep a copy of the key holder](#keep-a-copy-of-the-key-holder) says, and
give the mail check a new key:

```sh
docker compose run --rm -T mailbox-verifier init &&
sed -i "s|^VERIFIER_KEY=.*|VERIFIER_KEY=$(docker compose run --rm -T mailbox-verifier public-key | sed 's/.*"\(did:key:[^"]*\)".*/\1/')|" .env &&
docker compose up -d --force-recreate key-holder mailbox-verifier
```

`docker compose ps key-holder mailbox-verifier` must then show both
`running`.

The copy brings back any agent you removed after making it. Remove those
again.

## Later: a new version

A new version changes your database when it starts, and the version you had
can't use it afterwards. So first take a copy, as in
[Keep a copy of the server](#keep-a-copy-of-the-server), and one of
[the key holder](#keep-a-copy-of-the-key-holder) if you gave your people IDs.
Then, on the server, in `aweb/server`, move to the newest release:

```sh
git fetch --tags &&
git checkout "$(git tag -l 'aweb-v*' --sort=-v:refname | grep -v rc | head -1)" &&
docker compose up --build -d
```

Check the services as in step 3, and that the server's log says
`Member standing's clock is trusted`.

If the new version does not work, go back, with your copy's name in the first
line. This looks at the copy first, puts it into a database of its own, and
only then takes that one into use. Nothing is deleted: the new version's
database is kept as `aweb_new`:

```sh
COPY=copy-20261227-101500
test -s $COPY/aweb.sql && git cat-file -e "$(cat $COPY/version)^{commit}" &&
{ ! docker compose exec -T postgres psql -Atl -h 127.0.0.1 -U aweb aweb | grep '^aweb_new|'; } &&
docker compose exec -T postgres createdb -h 127.0.0.1 -U aweb aweb_copy &&
docker compose exec -T postgres psql -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U aweb aweb_copy < $COPY/aweb.sql &&
docker compose stop &&
git checkout "$(cat $COPY/version)" &&
docker compose up -d --wait postgres &&
docker compose exec -T postgres psql -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U aweb postgres -c 'ALTER DATABASE aweb RENAME TO aweb_new; ALTER DATABASE aweb_copy RENAME TO aweb' &&
docker compose up --build -d
```

If it stops at once and names `aweb_copy` or `aweb_new`, an earlier try left
that database, and nothing was changed. Look whether you still need it, delete
it with the command below, and run this again.

Then check the services again. What was done after the copy, such as mail that
was sent or people who were invited, is only in `aweb_new`. When you no longer
need that, delete it:

```sh
docker compose exec -T postgres dropdb -h 127.0.0.1 -U aweb aweb_new
```
