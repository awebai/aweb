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

Your first agent runs in Claude Code. Install it as
[its guide says](https://code.claude.com/docs/en/setup), run `claude` once,
and sign in.

## 1. Install

In a terminal, run this one command. It downloads the installer, checks it,
and runs it only if the check passes. On macOS:

```sh
curl -fsSLo install-aweb.sh https://raw.githubusercontent.com/awebai/aweb/f7c280800dbb979e57ea29625ab7a2c1ca84ee04/scripts/install-aweb.sh &&
  echo "d4ea8ab738654a0f26f9df81b4884850c7a10eca34789790831ebbf7c16eb3d2  install-aweb.sh" | shasum -a 256 -c &&
  sh install-aweb.sh
```

On Linux:

```sh
curl -fsSLo install-aweb.sh https://raw.githubusercontent.com/awebai/aweb/f7c280800dbb979e57ea29625ab7a2c1ca84ee04/scripts/install-aweb.sh &&
  echo "d4ea8ab738654a0f26f9df81b4884850c7a10eca34789790831ebbf7c16eb3d2  install-aweb.sh" | sha256sum -c &&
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
curl -fsSLo install-aweb.sh https://raw.githubusercontent.com/awebai/aweb/f7c280800dbb979e57ea29625ab7a2c1ca84ee04/scripts/install-aweb.sh &&
  echo "d4ea8ab738654a0f26f9df81b4884850c7a10eca34789790831ebbf7c16eb3d2  install-aweb.sh" | shasum -a 256 -c &&
  AWEB_VERSION=1.2.3 sh install-aweb.sh
```

On Linux:

```sh
curl -fsSLo install-aweb.sh https://raw.githubusercontent.com/awebai/aweb/f7c280800dbb979e57ea29625ab7a2c1ca84ee04/scripts/install-aweb.sh &&
  echo "d4ea8ab738654a0f26f9df81b4884850c7a10eca34789790831ebbf7c16eb3d2  install-aweb.sh" | sha256sum -c &&
  AWEB_VERSION=1.2.3 sh install-aweb.sh
```

Install with these commands, not by downloading the files in a browser: until
the Mac build is signed, macOS blocks a copy a browser downloaded.

## 2. If the installer stopped

aweb runs only a Node.js that nobody but you or root can change. If the
installer stopped there, it named every file and directory in the way, with
its owner.

If it printed a `chmod` command for your own files, as Node.js installed with
nvm on Ubuntu needs, run that command, then run the same command from step 1
again.

For files someone else owns, it prints no command: use a Node.js you installed
yourself, such as the download from
[nodejs.org](https://nodejs.org/en/download), or ask whoever administers them.
For example, if you unpacked the nodejs.org download into `/usr/local` as root
yourself, the files it names there keep the owner of whoever built the
download, and `sudo chown root` on each of those paths fixes them.
`aweb machine add` applies the same rule and says the same.

If it refused a directory because its group can write to it, as some Linux
systems set up `~/.local`, run `chmod g-w` on that directory and try again.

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

This starts the agent that comes with aweb. At the end it prints
a `tmux` command. Run that command to talk to the agent. Ask it
to add another kind of agent, or a team. To leave it running, press Ctrl-b,
then d.

`aweb status` lists your agents and says whether each one runs. `aweb stop` and
`aweb start` stop and start one by the name `status` shows.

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
step 3, then signs in and joins:

```sh
cd ~
aweb auth login bob@example.com
aweb team join
```

`team join` asks for the invitation. Then it makes a directory named after
the organization, and prints the commands that start an agent of Bob's there.

## Later: a new version

Do steps 1 to 3 again, which installs the newest release. When this machine
runs the wake service, the install updates it to the new release too. If it
cannot (for example, when it runs in an agent's shell rather than yours), it
says so and prints the one command to run in your own terminal:
`aweb wake service install`. Keep the old version's directory while any agent
you started with it is still there.

Upgrading Node.js does not stop the wake service when Node comes from
Homebrew, or from fnm's default alias. With nvm or asdf, the wake service
uses the version that was first on `PATH` when you installed it. After you
remove that version, run `aweb wake service install` again with the version
you want first on `PATH`.
