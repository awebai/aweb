# Install aweb

This installs `aweb`, the new client, on macOS (Apple silicon) or Linux
(x86-64). It changes nothing in an `aw` you already have.

To use a domain you own, such as `acme.com`, read
[Your own domain](own-domain-install.md), which sends you here to install.

## Before you start

You need Node.js, Git and tmux. On macOS, with Homebrew:

```sh
brew install node git tmux
```

On Ubuntu or Debian, get Node.js 24 from
[nodejs.org](https://nodejs.org/en/download), and the rest with:

```sh
sudo apt install git tmux
```

Tell Git who you are:

```sh
git config --global user.name "Your Name"
git config --global user.email you@example.com
```

Your first agent runs in Claude Code. Install it as
[its guide says](https://code.claude.com/docs/en/setup), run `claude` once,
and sign in.

The person giving you aweb sends you four files, and their checksums,
`SHA256SUMS`, in a message. Do not take the checksums from where the files
are: whoever could change the files there could change the checksums too. If
you fetch the files yourself, use `scp` rather than a browser: macOS blocks
this build when a browser downloaded it.

## 1. Check the files

Save `SHA256SUMS` beside the four files. In a terminal, go to that directory
and run this on macOS:

```sh
shasum -a 256 -c SHA256SUMS
```

or this on Linux:

```sh
sha256sum -c SHA256SUMS
```

Stop unless there are four lines and each says `OK`.

## 2. Install

```sh
sh install.sh
```

If it stops and prints a `chmod` command, run that command, then run step 2
again. Node.js installed with nvm on Ubuntu needs this.

If it refuses a directory because its group can write to it, as some Linux
systems set up `~/.local`, run `chmod g-w` on that directory and try again.

## 3. Put it on your PATH

Run the line that step 2 printed, and add it to `~/.zshrc` (macOS) or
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

This starts the agent that comes with aweb. Near the end it prints
`attach:` and a `tmux` command. Run that command to talk to the agent. Ask it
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

Do steps 1 to 3 with the new files, then run `aweb wake service install`. Keep
the old version's directory while any agent you started with it is still there.
