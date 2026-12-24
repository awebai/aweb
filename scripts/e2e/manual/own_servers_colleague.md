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

These checks are the VM's. `up` repeats them from inside the world.

## What is typed and what is kept

The two terminals are private. What appears there while you type is not
evidence and is never captured:
- the test address;
- the sign-in and join codes;
- any passphrase;
- the invitation.

The run's record keeps only:
- IDs (`did:aw`, team, certificate, message);
- aliases and roles;
- each step's outcome, and screened error codes and reasons.

The steps say which fields to copy from each `--json` answer. Reading the
mailbox for a code is the operator's own step, outside the record.

## The run

1. `python3 scripts/e2e/manual/own_servers_colleague.py up PAIR_DIR OUT`
   - It starts the forwarding world: the founder's own registry and server,
     with member standing on.
   - It runs the founder's half: the organisation made and the founder in
     main, then her wake service, whose key holder holds main's key.
   - It runs the forwarding checks from inside the world's CLI container:
     - `dashboard.aweb.ai` and `api.awdid.org` resolve to public addresses
       through the world's DNS;
     - their TLS verifies with the container's trust, its `SSL_CERT_FILE` and
       `SSL_CERT_DIR`;
     - the world's own server still resolves to its private front and
       verifies with the world's CA.

     The results go to `OUT/cases/ox/forwarding-check.json`, which is kept.
   - Only then does it print `manual.json`, which names the two terminals and
     what removal needs. Open each terminal in its own tmux pane on the VM.
   - If it fails, it prints the `down` command for the world it left. Run it,
     and do not go on.
2. **Colleague's terminal:** `aweb auth login ADDRESS`, with the test address.
   Type the code from the mailbox, then `clear`. The sign-in gives no ID: in a
   new, empty directory, `aweb org create NAME` makes the colleague's own
   organization, which issues it. Then `aweb who --json`, and keep `id` and
   `domain`.
3. **Founder's terminal:**
   `aweb team invite ID --human-domain DOMAIN --name bob --json`, with step 2's
   `id` and `domain`.
   - Keep `certificate_id`, `member_did_aw`, `team_id` and `alias`; the
     `invitation` is not kept.
   - Note whether `DOMAIN` is `NAME` under the guide's `aweb.ai`.
4. **Colleague's terminal:** `cd ~; aweb team join --json`. Paste only the
   invitation, type the code if asked, then `clear`.
   - Keep `team_id`, `alias`, `certificate_id` and `connected`.
   - **`connected` must be `true` for `team_id` equal to manual.json's
     `team`.** This is the connect that case o's world refused: the founder's
     server reads the colleague's ID at the live registry. The CLI exits 0
     after installing the membership even when the connect fails
     (`team_invite.go`, `connectJoined`).
   - On `false`, stop. Keep the screened refusal, and have the operator keep
     the server's log for this connect, screened, before the world goes down.
5. Mail both ways, then sync on each side. Each command takes `--json`; keep
   the message ID and the outcome.
   - The colleague runs
     `aweb mail send --team TEAM --to founder --subject Hello --body 'From Bob' --json`.
   - The founder runs `aweb mail inbox --json` and keeps that message's ID and
     verification, then replies with `aweb mail send`.
   - The colleague runs `aweb mail inbox --json`.
   - Each runs `aweb --json mail sync --team TEAM`. The colleague's sync goes
     through the server's standing, read at the live registry.
6. **Colleague's terminal**, in the directory the join named: `aweb machine add`,
   then `aweb --json spawn aweb-agent --no-launch`.
   - The founder's key holder lets the agent into main.
   - Keep the agent's `certificate_id` from its admission: the agent home's
     `.aweb-seat-binding-v1/07-result.json`, at `admission.certificate_id`.
   - Then mail both ways between the agent and the founder, as in step 5, with
     the agent's `--identity-home`.
7. **Founder's terminal**, with manual.json's `team_name`, `namespace` and
   `founder_home`, for the colleague's certificate and then the agent's:

   ```sh
   aweb id team remove-member --team TEAM_NAME --namespace NAMESPACE \
     --cert-id CERTIFICATE_ID --founder-home FOUNDER_HOME --json
   ```

   Keep each answer's revoked certificate ID. Then each of them sends to the
   founder with `--json`. That send counts as refused only with a nonzero exit
   and one error envelope:
   - `certificate_revoked`; or
   - `reason` `revoked`; or
   - `standing_denied` with the team invalidated (`check_refused_send`).

   Any other failure is not the removal. Keep its code and try again, within
   the same bound the gate journey uses (`refused_send`).
8. The record is the evidence: each step's command, without its private
   values, and the fields kept above.

## After the proof is closed

`python3 scripts/e2e/manual/own_servers_colleague.py down OUT` takes down the
world that `up` claimed in OUT, and nothing else, and removes `OUT/cases/ox`. Then list the live objects for the service owner:
- the test address's ID, and what the sign-in made under it;
- anything the run created at the live service.

Removing them is a deletion on production, so it is the service owner's
decision.
