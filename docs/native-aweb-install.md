# Install aweb

This installs `aweb`, the new client, on macOS (Apple silicon) or Linux
(x86-64). It changes nothing in an `aw` you already have.

You need:

- the three files you were given: `aweb-VERSION-SYSTEM.tar.gz`,
  `aweb-release-pair` and `build-receipt.json`;
- their checksums, `SHA256SUMS`, in a message from the person who gave you the
  files. Do not take them from where the files are: whoever could change the
  files there could change the checksums too;
- Node.js 22.13 or later in version 22, or 23.4 or later;
- Git, with your name and email set (`git config --global user.name "You"`
  and `git config --global user.email you@example.com`);
- tmux, and Claude Code, signed in;
- on Linux, a Secret Service keyring, as a desktop has.

If you fetch the files yourself, use `scp` rather than a browser: macOS blocks
this build when a browser downloaded it.

## 1. Check the files

Save `SHA256SUMS` beside the three files. In a terminal, go to that directory
and run:

```sh
shasum -a 256 -c SHA256SUMS
```

On Linux, use `sha256sum -c SHA256SUMS`. Stop unless every line says `OK`.

## 2. Install

In the same terminal:

```sh
field() { node -p "JSON.parse(require('fs').readFileSync('build-receipt.json')).$1"; }
DEST="$HOME/.local/share/aweb/$(field version)"
chmod u+x aweb-release-pair
(umask 077; mkdir -p "$HOME/.local/share/aweb" &&
  ./aweb-release-pair install "$(field archive)" "$DEST" "$(field framework.bundle_sha256)")
```

It prints nothing when it works. If it refuses a directory because its group
can write to it, as some Linux systems set up `~/.local`, run `chmod g-w` on
that directory and try again. Keep `aweb` and `framework` together in that
directory.

## 3. Put it on your PATH

In the same terminal:

```sh
mkdir -p "$HOME/.local/bin"
ln -sfn "$DEST/aweb" "$HOME/.local/bin/aweb"
export PATH="$HOME/.local/bin:$PATH"
aweb version
```

Add the `export` line to `~/.zshrc` (macOS) or `~/.bashrc` (Linux), so that
new terminals find `aweb` too. The version must be the one in
`build-receipt.json`.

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

An agent starts from a soul: a directory in a Git repository that says what the
agent is for. This makes a repository with one soul, `helper`:

```sh
mkdir -p ~/acme-agents/souls/helper
cd ~/acme-agents
cat > souls/helper/soul.yaml <<'SOUL'
schemaVersion: 2
name: helper
description: Our first agent
work: directory
SOUL
echo 'You are the helper of this team.' > souls/helper/AGENTS.md
git init -b main
git add -A
git commit -m "Our first soul"
echo "file://$PWD"
cd ~/acme
```

In `aweb-org.yaml`, change two lines, using the address it printed:

```yaml
repositories: [file:///Users/you/acme-agents]
```

```yaml
  admin: {souls: [helper]}
```

Then check the file and start the agent:

```sh
aweb org check
aweb spawn helper --team admin --harness claude
aweb status
```

`aweb status` lists the agent and says whether it runs. `aweb stop` and
`aweb start` stop and start it by the name `status` shows.

## Later: a new version

Do steps 1 to 3 with the new files, then run `aweb wake service install`. Keep
the old version's directory while any agent you started with it is still there.
