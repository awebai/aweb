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

aweb keeps the keys it writes out of your commits. A copy that you make
yourself it does not know of.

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

## Make a permanent agent

A permanent agent keeps its name, its address, its notes and its mail while it
is stopped and started again. Run this at your own terminal, in your
organization's directory, on the computer where you made it and which you added
(step 4):

```sh
aweb spawn aweb-agent --team main --permanent librarian
```

`aweb-agent` is the soul that it runs; `librarian` is the name that you choose.
When `aweb-org.yaml` doesn't name it yet, the command shows what it will add
and what applying the file does, and asks once. After your yes it

- adds the agent to the file, with you as its owner, and commits that change
  alone. A directory that is not in Git yet gets a Git history of its own, with
  only `aweb-org.yaml` in it. aweb pushes nothing. When your organization has
  other computers, push that branch, without squashing it: they look for this
  very commit;
- creates the agent, takes it into the team, and applies the file;
- starts it.

After a no, everything is as it was. Where something else in the file waits to
take effect, nothing is written: you get the entry to add yourself, and
`aweb org plan` shows what waits. If a run stops on the way, the agent isn't
running yet: run the same command again to go on.

You can also write the entry yourself and commit it, then run the same command.
`owner:` is a registered `did:aw`:

```yaml
teams:
  main:
    souls: [aweb-agent]
    permanent-agents:
      librarian: {soul: aweb-agent, owner: did:aw:...}
```

Later, `aweb stop librarian` and `aweb start librarian` stop and start it in the
same place, with its notes and files.

### An agent of somebody else's, or one step at a time

While the agent does not exist yet, `aweb org plan` refuses and gives the
command that comes next. For an agent that somebody else is to own, that is the
`aweb id create` that creates it in a directory of its own. Run at your own terminal, it asks once whether you
take responsibility for the agent. If someone else is to own
it, answer no: the command then gives the `aweb id child invite` its owner
starts with. The team admits the agent with
`aweb id team add-member --member "$DOMAIN/NAME"`, which asks who signed for
it and refuses an agent nobody signed for.

Then apply the file:

```sh
aweb org apply
```

Apply signs the definition only. It shows the verified owner, admits nobody
and reads no team membership: the agent's and the owner's membership are
checked when the agent starts. It shows what the file changes first, and asks
once.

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

### End it for good

```sh
aweb retire librarian --for-good
```

Run this at your own terminal, in your organization's directory. It says what
happens and asks once; it can't be undone. After your yes it stops the agent
here and copies its notes and files, and tells you where to. Then it ends the
agent's ID, so that it can do nothing more on any computer, takes it out of its
team, frees its address, and takes it out of `aweb-org.yaml` with the
automations that run it, commits that and applies it. Only the agent's owner can
do this.

It works when the agent's computer is lost: run it on another computer that has
your organization's directory and key. Without the key it ends the ID, and says
what is left to do where the key is. If a run stops on the way, run the same
command again to go on.

People who wrote to the old agent can't read a new one of the same name, so
give a new agent another name.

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

## If Git has your organization's keys

Your organization's keys must never be in a Git repository. If the folder
`.aweb-founder` was committed, whoever has the repository, or a copy of it,
controls your organization. In this order:

1. **Stop the reading.** Make the repository private and take out everybody who
   doesn't need it. A key that was public has to be taken for known.
2. **Copy the folder `.aweb-founder` to a safe place outside of Git.** It may be
   your only one, and step 3 deletes it on every other computer that pulls.
3. Run `git rm -r --cached .aweb-founder`, and commit that. The files stay on
   this computer. The earlier commits still hold the keys: don't share this
   repository again, start a new one from the files of today.
4. **Look who is in your teams:** `aweb id team members --team-id admin:acme.com`,
   and the same for every other team. Take out whom you don't know, as in
   [If you lose this computer](#if-you-lose-this-computer).
5. **Keep your domain's DNS safe.** Only with it can the domain's own key be
   replaced. Until aweb has a command for new keys, look at step 4 again now and
   then.

## Later: a new version

As in [Install aweb](native-aweb-install.md#later-a-new-version).
