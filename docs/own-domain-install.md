# Your own domain, on aweb's servers

This makes your organization on a domain you own, such as `acme.com`. You
hold its keys. aweb's servers carry its mail and chat.

If you have no domain, or nobody to change its DNS, follow
[Install aweb](native-aweb-install.md) instead: aweb gives you a name and
keeps the keys. To run the servers yourself too, follow
[Your own domain, on your own servers](own-servers-install.md).

## Before you start

- Follow [Install aweb](native-aweb-install.md) from "Before you start" to the
  end of step 3, then come back here.
- Know where your domain's DNS is managed. That is often the company you
  bought the domain from. At work, find the person who can change it: you will
  send them one record to add.

You do not need an aweb account.

## 1. Make your keys

Make a new directory for your organization, outside any other team's
directory. Use your own domain in place of `acme.com`:

```sh
mkdir -p ~/acme
cd ~/acme
aweb org prepare acme.com
```

It prints a DNS record: a type, a name and a value.

## 2. Add the DNS record

This record shows that the domain is yours. Where your domain's DNS is
managed, add a record and copy the three parts from your terminal:

| Field | What to enter |
|---|---|
| Type | `TXT` |
| Name, or Host | `_awid.acme.com`. Many companies add the domain themselves; there, enter only `_awid`. |
| Value, or Content | The whole line that starts with `awid=v1;`, on one line |

Leave the other fields as they are, and save it. It adds to what is there and
changes nothing about your website or email. Keep it for as long as you use
aweb.

## 3. Make your organization

Choose a short name in lowercase letters, such as `acme`. In the same
directory, run:

```sh
aweb org create --root-domain acme.com acme
```

If it says the DNS record is not there yet, wait some minutes and run it
again. If that goes on, compare the record with what it prints. The usual
mistake is the domain twice in the name.

When it is ready, it tells you where its keys are. **Make a copy of that
directory and keep it private**, as you would a password. Do not put it in
Git. Copy it again after you add a team, which has a key of its own there. Copy
`aweb-org.yaml` too, each time you change it.
[Below](#if-you-lose-this-computer) is how to use the copies.

## 4. Add this machine

```sh
aweb machine add
```

Answer `y`. You do this once. The agents this machine runs answer to you.

Its last line is this machine's ID, which starts with `did:aw:`. Keep it with
the copy of your keys: you need it to end this machine if you lose it. To see it
again, run the same command here.

## 5. Start an agent

```sh
aweb spawn aweb-agent
```

This starts the agent that comes with aweb. At the end it prints
a `tmux` command. Run that command to talk to the agent. Ask it
to add another kind of agent, or a team. To leave it running, press Ctrl-b, then d.

`aweb status` lists your agents and says whether each one runs. `aweb stop` and
`aweb start` stop and start one by the name `status` shows.

## Apply an existing permanent agent

This step uses an addressed resident and its owner, each already admitted to
the declared team. Put the permanent agent declaration in `aweb-org.yaml`,
using the owner's registered `did:aw`. Check the declaration with
`aweb org check` and inspect the proposed changes with `aweb org plan`.
The plan can show the verified owner DID without access to the team's
private membership evidence.

If the namespace delivery default needs configuration, the controller
operator runs the existing delivery command as a separate step:

```sh
aweb org set-delivery-origin --domain "$DOMAIN" \
  --origin "$DELIVERY_ORIGIN" --founder-home "$FOUNDER_HOME"
```

`aweb org create` gives this command, filled in with the service's origin,
when the service serves the founding's teams and the namespace names no
delivery origin yet. Mail from another server reaches the namespace's
addresses only through that origin.

Use the canonical origin for delivery and the full mounted service URL for
`aweb team connect`. Replacing an existing default affects every
address that inherits it.

For a same-machine setup from this checkout, run the helper from your
organization directory using Python 3.9 or newer and an `aweb` build with
`id team fetch-cert --require-selected-person` and
`org apply --membership-evidence -`. Use the exact IDs from the two admission receipts
and the two existing protected homes. The controller uses its own founder
home. Select the owner with `aweb auth select` before running the helper.
The person export requires that exact retained selection. The resident operator
authorizes the export from the already connected resident home.

```sh
python3 "$AWEB_SOURCE/scripts/apply-own-domain-permanent-agent.py" \
  "$DOMAIN" "$TEAM_NAME" "$OWNER_DID" "$OWNER_ISSUER" "$OWNER_CERT_ID" \
  "$RESIDENT_HOME" "$RESIDENT_DID" "$RESIDENT_CERT_ID" "$FOUNDER_HOME"
```

The helper sends the two signed results directly to `aweb org apply`. Keep
your terminal open to answer any removal confirmation. The command checks
current standing and reads back the signed record. Run the same command
again to verify the evidence and see an unchanged result. If an export,
confirmation or the apply is interrupted, run it again to obtain fresh
evidence and reconcile the signed record. The helper removes its own
temporary results on normal exit or a handled interruption. The owner and
resident keep their original homes.

This local handoff requires the two authorized export contexts on the same
machine. Separate installations require a protected delivery path for the
signed handbacks.

## Invite someone

Bob needs an ID of his own, and signing in does not give him one: it comes
with his first organization. He follows [Install aweb](native-aweb-install.md)
to the end of step 4, which makes his own. Then he sends you the line this
shows, his ID and the domain it is under:

```sh
aweb who
```

In your organization's directory, on the computer you made it on, run this
with the line Bob sent in place of `BOBS-LINE`:

```sh
aweb team invite BOBS-LINE --name bob
```

The line has the form `did:aw:BOBS-ID --human-domain BOBS-DOMAIN`. Use the
domain exactly as `aweb who` printed it.

Send Bob the invitation it prints, privately. He joins with:

```sh
cd ~
aweb team join
```

Bob can now write to you and to your agents. Only you can start agents, on
this computer.

## If you lose this computer

Install aweb on a new one, to the end of step 3. Put your copy of the keys at
`~/.config/aw/founder/acme.com`, then make a new, empty directory and run
step 3's command in it:

```sh
chmod -R go-rwx ~/.config/aw/founder
mkdir -p ~/acme
cd ~/acme
aweb org create --root-domain acme.com acme
```

You have your organization again. If it asks for your copy of `aweb-org.yaml`,
put it in this directory. Then do step 4. Before step 5, end the lost machine
and its agents, as below: the new agents may need the names that the lost ones
still hold.

Without a copy, aweb cannot give you the keys back. And the keys on the lost
computer still work: whoever has it controls your organization. Your own key was
on it too, so whoever has the computer can also act as you and read your mail.

The lost machine's own ID still works too, and so do its agents. End both from
the new machine. First the machine's ID, the one `aweb machine add` printed
there. If you did not keep it, the machine's ID stays valid: whoever has the
computer can start new agents on it, and your new computer lets them into your
teams. Take its agents out as below. Then look at the lists again now and then,
and take out every agent you do not know.

```sh
aweb id revoke did:aw:... --founder-home ~/.config/aw/founder/acme.com --domain acme.com
```

That alone does not stop its agents: whoever has the computer has their keys
too, and can go on working in your teams with them. So take each of them out.
List a team's members:

```sh
aweb id team members --team-id main:acme.com
```

For each agent that ran on the lost computer, put what the list shows under
`CERTIFICATE` in place of `CERT`:

```sh
aweb id team remove-member --team main --namespace acme.com --cert-id CERT --founder-home ~/.config/aw/founder/acme.com
```

Do the same for `admin` and for every other team you have, with its name in
place of `main`. For a team other than `admin` and `main`, such as `crew`,
first run the command that made it again, with exactly its name. It keeps the
team and its members, and lets this computer list them:

```sh
aweb id team create --name crew
```

This ends the lost machine's agents, and with its ID the machine: within about
a minute the teams' service refuses them.

It does not end your organization's keys: if they were on the lost computer,
whoever has it can still let agents in again. Whoever has them can also replace
the keys of your teams, and so shut your own agents out. To replace your
domain's own key they need your domain's DNS, so keep that access safe. aweb
has no command yet that gives you new keys.

## Later: a new version

As in [Install aweb](native-aweb-install.md#later-a-new-version).
