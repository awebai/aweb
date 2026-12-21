# Manual case ox: your own servers, with a colleague from aweb.ai

This case is run by hand and is never a gate lane. The founder's organisation
runs on its own registry and server, with member standing on. The colleague is
a person signed in at aweb.ai, whose ID is at aweb.ai's live registry. They are
invited into the founder's team, join, add a computer, connect, exchange and
sync mail, and are removed.

Gate case o keeps the same journey with the colleague's ID at the founder's own
registry. The cross-registry colleague can't be a gate case: the
organisation's server reads the colleague's ID at the registry their domain's
`_awid` record names. It reads that registry only on a public address
(awid `registry_transport.py`, `RegistryOverrideTransport`), and a test world's
registries are private. This case puts the colleague's ID at the live
registry instead. The world's server is not changed:
- its production address policy;
- no test switch;
- the public roots for the live registry's certificate. A non-home registry
  read uses `httpx.AsyncHTTPTransport(trust_env=False)`, so `SSL_CERT_FILE`,
  the world's CA, applies only to its own registry.

## What it touches outside the world

- **The live service.** One sign-up for a test address whose mailbox the
  operator can read, at dashboard.aweb.ai. Its ID is created at the live
  registry by the sign-in itself. Nothing else is written there: the run reads
  that ID's key and status.
- **The test address's mailbox,** read only for the sign-in codes sent to
  that address.
- **The sign-in code** is typed into the colleague's terminal. It is never
  written to a file, a pane log, a mail, a card or a note. The pane is not
  captured while the code is on screen.
- **The colleague's key** is born in the world's CLI container on the VM and
  stays there until the proof is closed. The world is not taken down before
  then.

## Before the run

1. On the VM: outbound DNS and HTTPS. `getent hosts dashboard.aweb.ai` and
   `getent hosts api.awdid.org` resolve to public addresses, and
   `curl -sS -o /dev/null -w '%{http_code}\n' https://api.awdid.org/health`
   answers.
2. The admitted pair under `PAIR_DIR`, with the four `AWEB_GATE_PAIR_*` pins
   set, as for the installed lane.

## The run

1. `scripts/e2e/manual/own_servers_colleague.py up PAIR_DIR OUT`
   - It starts the forwarding world: the founder's own registry and server,
     with member standing on.
   - It runs the founder's half: the organisation made and the founder in
     main, then her wake service, whose key holder holds main's key.
   - It prints `manual.json`, which names the two terminals. Each runs in its
     own tmux pane on the VM.
2. **Colleague's terminal:** `aweb auth login ADDRESS`, with the test address.
   Read the code from the mailbox and type it into the pane, then `clear`.
   Then `aweb who`, which shows their ID and the domain it is under.
3. **Founder's terminal:**
   `aweb team invite DID --human-domain DOMAIN --name bob`, with what step 2
   showed. Note whether `DOMAIN` is the guide's `aweb.ai` or the one `aweb who`
   showed.
4. **Colleague's terminal:** `cd ~; aweb team join`. Paste only the
   invitation, then type the code when asked and `clear`. The founder's server
   reads the colleague's ID at the live registry here. This is the connect
   that case o's world refused.
5. Mail both ways, then sync on each side:
   - the colleague runs `aweb mail send --to founder --subject Hello --body 'From Bob'`;
   - the founder runs `aweb mail inbox`, then replies with `aweb mail send`;
   - the colleague runs `aweb mail inbox`;
   - each runs `aweb mail sync`. The colleague's sync goes through the server's
     standing, read at the live registry.
6. **Colleague's terminal**, in the directory the join named:
   `aweb machine add`, then `aweb spawn aweb-agent --no-launch`. The founder's
   key holder lets the agent into main. Then mail both ways between the agent
   and the founder.
7. **Founder's terminal:** remove the colleague, then their agent, with
   `aweb id team remove-member`. Each is then refused when it sends.
8. Record each step's command and output in the run's record, without the
   code. The record is the evidence.

## After the proof is closed

`scripts/e2e/manual/own_servers_colleague.py down OUT` takes the world down and
removes `OUT/cases/ox`. Then list the live objects for the service owner:
- the test address's ID, and what the sign-in made under it;
- anything the run created at the live service.

Removing them is a deletion on production, so it is the service owner's
decision.
