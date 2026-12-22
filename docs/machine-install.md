# A server that runs your agents

This turns a fresh Ubuntu 24.04 server, one you rent or own, into an aweb
machine: a server with aweb and four coding agents installed, ready for you to
add to your organization. One script does it.

The four are Claude Code, Codex, pi and opencode.

## Before you start

You need:

- a server running Ubuntu 24.04, x86-64 or arm64, with 3 GB of free disk;
- a user on it who can run `sudo`, as the first user of a cloud server can;
- `curl`, which Ubuntu Server has.

Use a fresh server. The script adds to what is there and removes nothing, but
it refuses a server where `/usr/local/bin` already holds another `node`,
`claude`, `codex`, `pi` or `opencode`.

## 1. Run the script

On the server, run this one command. It downloads the script, checks it, and
runs it as root only if the check passes:

```sh
curl -fsSLo aweb-machine.sh https://raw.githubusercontent.com/awebai/aweb/31cecadc6f8bc8a65211a11b9b4ba0a0348b96a4/scripts/aweb-machine.sh &&
  echo "45fcc1ed2d9f53419ee894fed7e3a6ed14849d1e45a3e7f2e2e5be9e3620ecd3  aweb-machine.sh" | sha256sum -c &&
  sudo bash aweb-machine.sh
```

The link names the exact reviewed script, and the check shows you run that
script and no other. If the check fails, the command stops with `FAILED` and
runs nothing.

The script then downloads these, each from its maker, and checks each file
against a SHA-256 written in the script before it changes anything on the
server. If one file does not match, it stops and the server is as it was.

| What | Version | From |
|---|---|---|
| Node.js | 24.24.0 | nodejs.org |
| aweb | 0.1.6 | [aweb's releases](https://github.com/awebai/aweb/releases) |
| Claude Code | 2.1.352 | Anthropic |
| Codex | 0.179.0 | OpenAI's releases on GitHub |
| pi | 1.11.0 | pi's releases on GitHub |
| opencode | 2.6.7 | opencode's releases on GitHub |

It also:

- makes a user, `agent`, who has no `sudo`. Your agents run as this user;
- installs `git` and `tmux` from Ubuntu, if they are missing;
- switches on Ubuntu's daily security updates, if they are off;
- keeps the services of `agent` running after a restart, with nobody logged
  in. aweb's wake service, which brings your agents their mail, is one: it
  starts when you add the machine.

Node.js and the four agents go in `/opt/aweb-machine`, owned by root, with
their commands in `/usr/local/bin`. aweb goes in the home of `agent`, and one
line at the top of that user's `.bashrc` lets a command run over SSH find it.

The script opens no port, and changes no firewall or SSH setting.

Codex, pi and opencode are open source. Claude Code is Anthropic's, and you
use it under
[Anthropic's terms](https://code.claude.com/docs/en/legal-and-compliance).
The script installs the file Anthropic publishes and changes nothing in it.

You can run the script again at any time. It does only what is missing, and
when that is nothing it says so and changes nothing.

## 2. Check it

```sh
sudo -iu agent sh -c 'aweb version && claude --version && codex --version && pi --version && opencode --version'
```

This prints five versions, the ones in the table.

## What is next

The script stops here. The server has no login of yours yet, for aweb or for
any of the four agents, and it is not in your organization.

Give opencode a provider key of your own before you start it. With no key it
does not refuse: it works on a free hosted model of opencode's own.

Become the agent user with `sudo -iu agent`. From there the server is like any
computer with aweb installed: [Install aweb](native-aweb-install.md) shows,
from its step 4, how to sign in and add a machine. Adding the machine starts
aweb's wake service; there is no command of your own to run for it. Sign in to
each of the four that you will use as its own guide says.

## Later: newer versions

The four stay at the versions in the table until you change them. Codex, pi
and opencode tell you when a newer version exists and install nothing by
themselves. Claude Code would install its own updates, so the script tells it
not to, with Anthropic's own setting for that, in a file of its own:
`/etc/claude-code/managed-settings.d/aweb-machine.json`. `claude update` still
works when you run it yourself.

A newer script names newer versions. Run it as in step 1. It installs them
beside the old ones in `/opt/aweb-machine` and points the commands at the new.
Once no agent runs from an old version's directory, you can delete it.
