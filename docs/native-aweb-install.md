# Install aweb

This installs `aweb`, the new client, on macOS (Apple silicon) or Linux
(x86-64 or arm64). It changes nothing in an `aw` you already have.

To use a domain you own, such as `acme.com`, read
[Your own domain](own-domain-install.md), which sends you here to install.

## Before you start

You need Node.js, Git and tmux, and curl to install. On macOS, which has curl,
with Homebrew:

```sh
brew install node git tmux
```

On Ubuntu or Debian, get Node.js 24 from
[nodejs.org](https://nodejs.org/en/download), and the rest with:

```sh
sudo apt install curl git tmux
```

Tell Git who you are:

```sh
git config --global user.name "Your Name"
git config --global user.email you@example.com
```

An agent runs in Claude Code, Codex or Pi (0.85.1 or newer): you need one of
them. For Claude
Code, install it as
[its guide says](https://code.claude.com/docs/en/setup), run `claude` once,
and sign in. For Codex or Pi, install it, run `codex` or `pi` once, and sign
in.

## 1. Install

In a terminal, run this one command. It downloads the installer, checks it,
and runs it only if the check passes. On macOS:

```sh
curl -fsSLo install-aweb.sh https://raw.githubusercontent.com/awebai/aweb/e95ff7e38e895a11a07a86c087279776368e135c/scripts/install-aweb.sh &&
  echo "b41770ad770cfbd652dbdcdb53bfe2a121bf7cdf2cf53779e0027ef0361d6354  install-aweb.sh" | shasum -a 256 -c &&
  sh install-aweb.sh
```

On Linux:

```sh
curl -fsSLo install-aweb.sh https://raw.githubusercontent.com/awebai/aweb/e95ff7e38e895a11a07a86c087279776368e135c/scripts/install-aweb.sh &&
  echo "b41770ad770cfbd652dbdcdb53bfe2a121bf7cdf2cf53779e0027ef0361d6354  install-aweb.sh" | sha256sum -c &&
  sh install-aweb.sh
```

The link names the exact reviewed installer, and the check shows you run that
installer and no other. If the check fails, the command stops with `FAILED`
and runs nothing.

The installer downloads the newest aweb release for your machine from
[aweb's releases](https://github.com/awebai/aweb/releases). It checks every file
against the release's `checksums.txt` before it installs anything. If the
checksums are missing, or a file doesn't match them, it stops and installs
nothing.

Releases after aweb 0.1.2 also carry a GitHub build attestation on every file,
from aweb's release workflow; 0.1.2 and earlier have none. To check a file you
downloaded, with the [GitHub CLI](https://cli.github.com), name its release in
both places:

```sh
gh attestation verify aweb-1.2.3-darwin-arm64.tar.gz --repo awebai/aweb --signer-workflow awebai/aweb/.github/workflows/aweb-release.yml --source-ref refs/tags/aweb-v1.2.3
```

To install a particular release, name it in the last line. On macOS:

```sh
curl -fsSLo install-aweb.sh https://raw.githubusercontent.com/awebai/aweb/e95ff7e38e895a11a07a86c087279776368e135c/scripts/install-aweb.sh &&
  echo "b41770ad770cfbd652dbdcdb53bfe2a121bf7cdf2cf53779e0027ef0361d6354  install-aweb.sh" | shasum -a 256 -c &&
  AWEB_VERSION=1.2.3 sh install-aweb.sh
```

On Linux:

```sh
curl -fsSLo install-aweb.sh https://raw.githubusercontent.com/awebai/aweb/e95ff7e38e895a11a07a86c087279776368e135c/scripts/install-aweb.sh &&
  echo "b41770ad770cfbd652dbdcdb53bfe2a121bf7cdf2cf53779e0027ef0361d6354  install-aweb.sh" | sha256sum -c &&
  AWEB_VERSION=1.2.3 sh install-aweb.sh
```

Install with these commands, not by downloading the files in a browser: until
the Mac build is signed, macOS blocks a copy a browser downloaded.

## 2. If the installer stopped

aweb runs only a Node.js that nobody but you or root can change. If the
installer stopped there, it named every file and directory in the way, with
its owner.

On Linux, a directory your own private group can write is fine. Ubuntu gives
every user such a group and makes new directories group-writable, which is why
Node.js from nvm and `~/.local` usually are. aweb accepts that group's write
once it has checked that nobody else can be in the group: the group is yours,
no other account has it, it lists no other member, and the system takes
accounts, groups and group memberships only from its own files
(`/etc/nsswitch.conf` naming `files`, or `files systemd`, for each). The
installer then needs no `chmod`.

If it printed a `chmod` command for your own files, run that command, then run
the same command from step 1 again. When the group was not accepted, the line
for that directory says why, such as another member in the group or accounts
that come from a directory service.

For files someone else owns, it prints no command: use a Node.js you installed
yourself, such as the download from
[nodejs.org](https://nodejs.org/en/download), or ask whoever administers them.
For example, if you unpacked the nodejs.org download into `/usr/local` as root
yourself, the files it names there keep the owner of whoever built the
download, and `sudo chown root` on each of those paths fixes them.
`aweb machine add` applies the same rule and says the same.

If it refused a directory because its group can write to it and the line says
why that group was not accepted, run `chmod g-w` on that directory and try
again.

The check sees only memberships the system's accounts and groups list. One
that root grants some other way, such as a group password, a PAM rule or a
service's extra groups, is not seen. Only root can grant those, and aweb
already trusts root.

If it says aweb has no release for your machine, aweb runs on macOS with Apple
silicon and on Linux (x86-64 or arm64) only.

## 3. Put it on your PATH

Run the line that step 1 printed, and add it to `~/.zshrc` (macOS) or
`~/.bashrc` (Linux), so that new terminals find `aweb` too. If it printed no
line, there is nothing to do. Then this shows the version you installed:

```sh
aweb version
```

## 4. Sign in and make your organization

Choose a short name for your organization, such as `acme`. Make a new directory
for it, outside any other team's directory:

```sh
mkdir -p ~/acme
cd ~/acme
aweb auth login you@example.com
aweb org create acme
```

`auth login` emails you a code. Type it when it asks. `org create` writes
`aweb-org.yaml` there. Run the rest of this guide in this directory.

## 5. Add this machine

```sh
aweb machine add
```

Answer `y`. You do this once. The agents this machine runs answer to you.

## 6. Start an agent

```sh
aweb spawn aweb-agent
```

With Codex or Pi and no Claude Code, add `--harness codex` or `--harness pi`;
step 5 printed the command that fits your machine.

This starts the agent that comes with aweb. At the end it prints
a `tmux` command. Run that command to talk to the agent. Ask it
to add another kind of agent, or a team. To leave it running, press Ctrl-b,
then d.

`aweb status` lists your agents and says whether each one runs. `aweb stop` and
`aweb start` stop and start one by the name `status` shows. A start begins
a new conversation; `aweb start NAME --continue` goes on in the last one. After a restart of
the computer an agent does not come back by itself: `aweb status` names the
command that starts it. One that you made always on does come back; on Linux
before you sign in only after `loginctl enable-linger NAME`, with your login's
name.

You can also mail an agent, by that same name:

```sh
aweb mail send --to aweb-agent-1 --subject Hello --body "What can you do?"
```

It answers by mail. Read the answer with:

```sh
aweb mail inbox
```

## Invite someone

```sh
aweb team invite bob@example.com
```

Send Bob the invitation it prints, privately. Bob follows this guide as far as
step 3, then joins:

```sh
cd ~
aweb team join --address bob@example.com
```

`team join` asks for the invitation, then for the code it emails him. If Bob
has no ID yet, your organization gives him one. Then it makes a directory named after
the organization, and prints the commands that start an agent of Bob's there.

## Later: a new version

Do steps 1 to 3 again, which installs the newest release. When this machine
runs the wake service, the install updates it to the new release too. If it
cannot (for example, when it runs in an agent's shell rather than yours), it
says so and prints the one command to run in your own terminal:
`aweb wake service install`. From 0.1.11 on, the same step also moves the timer
that runs your organization's automations to the new version. When you update to
0.1.10 or an earlier version, do that yourself: run `aweb machine add` again in
the organization's directory. Keep the old version's directory while any agent
you started with it is still there.

A permanent agent that you started with 0.1.10 or earlier does not hear new
messages until you end it and start it anew once:

```sh
aweb --identity-home HOME retire RUN
aweb --identity-home HOME spawn SOUL --team TEAM --permanent NAME
```

HOME is the agent's identity directory, the one that `aweb id create` made. SOUL,
TEAM and NAME are as you started it. To find RUN, run this in your organization's
directory, with the agent's address, and keep both kinds of quotes:

```sh
grep -l '"DOMAIN/NAME"' agents/*/instances/*/instance.json
```

RUN is the directory's name before `/instance.json`. Check it: `retire` ends
whichever agent you name.

The agent keeps its name and its mail. Its notes and files don't come along: `retire`
prints the folder where it keeps a copy. Copy what it needs into its new home.
What it wrote in your organization's directory stays where it was.

Upgrading Node.js does not stop the wake service when Node comes from
Homebrew, or from fnm's default alias. With nvm or asdf, the wake service
uses the version that was first on `PATH` when you installed it. After you
remove that version, run `aweb wake service install` again with the version
you want first on `PATH`.
