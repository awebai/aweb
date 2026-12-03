---
name: oats-getting-started
description: >-
  The way into OATS (Open Agent Team Specification) for a person who has only
  a coding agent. Asks about their project, writes a new workspace's
  skeleton (or joins this machine to an existing workspace), spawns the
  workspace's setup expert, which does the rest, and opens the Desktop on
  it. At this review checkpoint, installing OATS from this release and
  setting up messaging are not available: the skill says so where it
  reaches them, and stops.
  Use for "get started with OATS", "set up / install / adopt OATS", "set up
  OATS for this project", "join our OATS workspace", or when someone gives
  you this file. Read this file whole and follow it as written: a summary of
  it is not the procedure.
---

**Read this whole file, never a summary of it.** If you only have a summary
(a web fetch that summarises, say), get the whole file again from where you
were given it, and follow it as written.

# Getting started with OATS

## At this review checkpoint

This copy of the skill belongs to the framework imported into the aweb
repository, under review. Three things it used to do are not available yet.
Each step that reaches one says so, and you stop there:

- **Installing or upgrading OATS from this release.** The release that
  ships this framework (the aweb executable with its private framework
  bundle, and its clean install and upgrade) is not published. That work is
  the aweb release task (aweb-adyk.2).
- **Messaging setup.** Agent addresses, mail and wake for this release come
  from aweb's native setup over its standing client, which is not built yet
  (aweb-adyx.25).
- **A machine found-list.** The machine's steward needs a messaging
  address.

Never use the frozen OATS line's commands in their place: its npm package
`@awebai/oats`, its Desktop releases, the `oats.aweb` provider and
`oats aweb setup` install and configure a different product. What this skill
describes beyond that is a limited workspace without messaging: its agents
have no address, mail or wake.

You are the person's own coding agent. This skill takes them from nothing to
a running **setup expert**: an OATS agent of their workspace that does the
rest of the setup with them (their repositories, their own coordination
and knowledge capabilities, a tracker they already use, their first
agents). You ask, install,
write a few files and spawn it. Then you are done.

A **workspace** is one Git repository declaring which repositories belong to
an organisation and which packages it trusts. A **soul** is a durable agent
role defined in Git; an **instance** is a soul at work, in its own home and
terminal. A new workspace's setup expert is `oats.framework`'s soul
`oats-setup-expert` (capabilities `oats.setup` and `oats.onboarding`, and
`oats.coordination-setup` from oats.framework 1.23.0),
spawned as `<workspace>-oats-setup-expert`.

**A machine found-list** (a JSON file in your prompt whose
`machine.platform` is set) **is not served at this review checkpoint**
(above): tell the person in one sentence that this machine's steward needs
messaging, which this release can't set up yet, and stop.

**How to work.**
- **Ask first, then run.** Ask everything in one round (step 1), then run the
  steps yourself and read back what each did. Touch nothing you were not
  asked to (see "Never").
- **The time budget.** The whole setup should take a few minutes, and only
  seconds of the person's time: their answers, a login to approve, a secret
  to type. Don't wait more than about a minute for the Desktop's background
  download once the CLI is installed: if it hasn't verified by then, go on
  without the Desktop and record that in the hand-over (the person can
  install it later with the setup expert, through `/oats-upgrade`).
- **Talk to a newcomer, in everyday words.** They may not know what a
  repository, Git, a terminal or a command is. Talk about their projects,
  code and folders: "your agents' shared setup" (the workspace), "the setup
  assistant" (the setup expert), "the group your agents talk in" (the team),
  "the folder where your agents live" (`D`), and GitHub as "where your code
  is kept online, so your agents and your colleagues can reach it". Unless
  they ask or use the word first, don't say repository, workspace file,
  soul, instance, root, harness, readiness, deployment, capability, CLI or
  token, and don't show a file path, a command, an error code or raw output,
  except the name the Desktop shows for the setup expert, which they click.
  When a command fails, say in one sentence what it means and what you do
  next. Keep a check's output and exit status for yourself
  (`2>&1; echo "exit=$?"`), and don't show an expected failure as an error.
  Before a step that takes over half a minute, say what it does and about
  how long it takes.
- **One yes covers the changes to their computer.** Step 1's message lists
  them in plain words, and their yes covers every one: don't ask again step
  by step. The list, from step 2's checks: the tools you install (on Linux
  per user, under `~/.local`; on macOS with Homebrew), the line that puts
  them on their PATH in their shell's startup file (`~/.local/bin` on Linux;
  on macOS, Homebrew's `brew shellenv` line, only when Homebrew is new), the
  folder where their agents
  live (`D`, spelled out) marked as trusted by their coding agent, OATS
  Desktop with its app-launcher entry, each system package step 2 found
  missing, with what it is for, Git told to use their GitHub login (`gh auth
  setup-git`, in `~/.gitconfig`), on Linux npm's per-user folder (in
  `~/.npmrc`), and, for a new workspace whose host step 6 creates, the
  private repository `<owner>/<repo>` on GitHub, or, when the host is an
  existing repository (a monorepo), the two setup files committed and
  pushed straight to `<owner>/<repo>`'s default branch, which runs its
  automatic checks or deploys if it has any (or a pull request, step 7).
  Name each change by what and where, not by kind: a permission check that
  reads the conversation lets a step through only when their yes named it.
  Run each change on the list as its own command, never batched with other
  changes, so that check sees it by the name their yes gave it (a fenced
  block below that makes one change on the list counts as one).
  Never run `sudo` for something that was not on that list, even where no
  password is asked; if they say no to a system package, tell them what will
  not work without it.
- **When your harness's permission check stops a step on the list** and
  asks the person to approve, tell them it is one of the changes they said
  yes to. If it refuses the step outright, never run it another way
  (another shell, a script, a window you open), and never split it into
  pieces or re-run its parts, `sudo` included: ask the person once, naming
  the change, whether you may make it, and try again once on their yes.
  Still refused: tell them in one sentence which change is missing and what
  won't work without it, and go on where you can. Never ask them to type a
  command with `!`.
- **Secrets.** The person types only what you must never hold: passwords,
  tokens and logins, by a browser device flow you start (GitHub, step 3) or
  by the exact command in their own terminal, which you open for them (a
  `sudo` or Homebrew password; below). Never ask for a
  secret in the conversation or write one to a file ("Never").
- **Your shell may keep nothing between commands** (many harnesses start
  each command in a new shell, in the same starting folder). Run each fenced
  block below as one command, and write in literally any value an earlier
  one found (a path, say).
- **Sandboxes.** If your harness sandboxes commands, these steps need network
  access and writes in the home folder: ask the person to approve them.
  Starting the Desktop and opening a terminal also run outside the sandbox.
- **Their own terminal, opened by you.** Write the command to a file
  (`mktemp`; it holds no secret) after a first line
  `export PATH="<node dir>:<oats dir>:<harness dir>:$HOME/.local/bin:$PATH"`,
  with the folders `command -v node`, `command -v oats` and `command -v
  <harness>` print written in (a window may load no shell startup file), and
  a last line `printf '\nDone: close this window.\n'; read -r _`. Then open
  a window that runs it, with `F` the file's path written in:
  - **macOS:** `osascript -e 'tell application "Terminal" to do script "sh F"'`.
    The first time, macOS may ask the person to let you control Terminal.
  - **Linux:** `systemd-run --user --collect --quiet -p KillMode=process -E DISPLAY -E WAYLAND_DISPLAY -E XAUTHORITY xdg-terminal-exec sh "F"`,
    or `x-terminal-emulator -e sh "F"` in place of `xdg-terminal-exec` where
    only that exists. Through `systemd-run` the window gets their desktop
    session's environment, not yours. If `systemd-run` fails (for example
    "Failed to connect to bus", when there is no user session bus), start
    the terminal directly, detached, before you give them a command to type:
    `setsid -f xdg-terminal-exec sh "F" </dev/null >/dev/null 2>&1`, or
    `setsid -f x-terminal-emulator -e sh "F" </dev/null >/dev/null 2>&1`.
    It uses the `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY` and
    `XDG_RUNTIME_DIR` your environment already has; when they are unset,
    don't guess them: take "When no window opens".

  Tell them what to type there, and ask whether the window opened (a
  command that started is no proof of one). Check the result with a
  read-only command, never by reading the window, then delete the file.
  When no window opens: for a secret, a login or a `sudo` or Homebrew
  password, give them the command to run in a terminal of their own, the
  one time a person types a command; otherwise tell them what did not
  happen, and leave it to the setup expert.

## 1. Ask, in one round

**First, step 2's checks.** They only read, so run them before the message
(not its installs): the changes to their computer that the message lists
are what they found missing. On Linux x64 they include the Desktop's system
libraries: a missing one goes on the list as a system package, dropped if
they decline the Desktop, so the Desktop's install needs no second yes.

**No GitHub account.** Their agents' shared setup and their projects live
on GitHub. When gh is not logged in, ask in the same message whether they
have a GitHub account. Without one, they make one, free, in their browser
at step 3, and nothing else changes: gh goes on the list of changes like
any missing tool, and you install it.

**The message.** Ask three things, and in the same message propose
everything else as defaults they accept with "ok" or change:
1. What they want their agents to help with (the use case), and where their
   notes and documentation live today, if anywhere (a docs repository, a
   wiki, Notion, Confluence).
2. Which projects the agents should work on: the folders on this computer,
   or where the code is kept online. Work out the rest yourself (where
   each is cloned, whether it's private: `git -C <dir> remote -v`,
   `gh repo view <owner>/<repo> --json visibility`); ask only what you
   can't find.
3. Whether they're starting fresh, or joining agents that someone on their
   team already set up (then the reference that person gives them).

Then the defaults, one plain line each: the workspace name, where its two
files live (the host, in plain words: "kept with your notes-app code on
GitHub", or "in a new private space on your GitHub, `<workspace>-oats`"),
the folder where their agents live, OATS Desktop
installed and opened, the name on their commits (only when Git has none),
and the changes to their computer ("How to work"). Don't ask for the GitHub
owner (below), or for the coding agent the setup expert runs on: it is you,
when you are `claude`, `codex` or `pi`. When an answer changes a default (a
name, a host, a fresh start or a join), derive every default again and show
the final values in one short message before you go on. The rules:

- **A new workspace, or an existing one?**
  - Existing: its repository reference, for example
    `git:github.com/acme/acme-oats`, from whoever runs that workspace. Until
    step 8, take its name from the reference's repository name without a
    trailing `-oats` (`acme`), for the folder `D` only. Step 8 gives its real
    name, which `A` and the setup expert's name use.
  - New: the **workspace name**: lowercase letters and digits, words joined
    by single `-` (`^[a-z0-9]+(?:-[a-z0-9]+)*$`), for example `acme`. Refuse
    `agents`: OATS keeps instance homes in a folder of that name. Default:
    their project's name: its repository's name when it has one, else its
    folder's (the repository's wins when they differ), lowercased, with every character outside `[a-z0-9-]` turned into `-`,
    with repeated `-` collapsed and a leading or trailing
    `-` dropped (`My_App_` gives `my-app`); with no project, ask for a name.
- **New workspace: the host,** the one repository that holds the
  workspace's files:
  - **One repository (a monorepo):** that repository, the files at its root;
    its owner and name come from its remote.
  - **Several repositories:** a dedicated host repository, private, created
    in step 6 and named `<workspace>-oats`. Its owner is the one their
    repositories share, when they share one; otherwise their GitHub login.
  - **No repositories yet:** their first one, created in step 6, named
    `<workspace>`, under their GitHub login.

  The GitHub login is `gh api user --jq .login`: now, if gh is logged in,
  else after step 3; until then the line says "your GitHub account". If any
  repository of theirs is private, the host is private: the workspace file
  names every member.
- **Messaging between agents:** not available at this review checkpoint
  (above). Say so in one line: the workspace starts without messaging, and
  its agents have no address, mail or wake until this release can set it
  up.
- **The harness for the setup expert:** `claude`, `codex` or `pi`. Default:
  the one you are, if it is one of these.
- **The deployment directory `D`:** where OATS lives on this machine.
  Default: `<home>/Agents/<workspace>`; any folder but their home folder
  itself works (`oats onboard` lists it in `~/.oats/config/deployments.json`,
  where the Desktop and the TUI find it). Write `D` everywhere as an absolute
  path, with the home folder spelled out: never `~`, which the shell does not
  expand inside quotes.
- **OATS Desktop:** installed and started unless they decline. Offer the TUI
  (`oats tui`, a terminal client, preview) only if they ask for a terminal
  client or decline the Desktop.
- **The name on their commits:** whenever step 2's checks printed
  `NO_GIT_IDENTITY`, and only for a new workspace (step 7 commits only for
  one). Default: the name Git already has (`git config --global user.name`),
  when it has one; else their computer account's full name
  (`getent passwd "$(id -un)" | cut -d: -f5 | cut -d, -f1` on Linux, `id -F`
  on macOS); when that is empty or just their login name capitalised
  (`Ubuntu` for `ubuntu`), their GitHub profile name, found after step 3
  (`gh api user --jq '.name // .login'`), and the line says "your GitHub
  name". Step 7 uses it without asking again.

**This machine's name** (an existing workspace only, below) is its short
hostname (`hostname -s`, never the full domain name), lowercased, with every character outside `[a-z0-9-]` turned into `-` (`Ada's-Laptop` gives `ada-s-laptop`). When that is a name many machines share
(`localhost`, `ubuntu`, `debian`, `fedora`, `raspberrypi`, or a model name
such as `macbook-pro`), add `-` and the first eight characters of a keyed
hash of the machine's id: `ubuntu-7d41e0c9`. Never the id itself: the whole
team sees this name, and the id is confidential (machine-id(5)). Linux:

```bash
printf 'oats-machine-name:%s' "$(cat /etc/machine-id)" | sha256sum | cut -c1-8
```

macOS:

```bash
printf 'oats-machine-name:%s' "$(ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformUUID/{print $4}')" | shasum -a 256 | cut -c1-8
```

## 2. Check, and install what is missing

You ran this step's checks (the commands that only read) before step 1's
message. Install now what they found missing, as step 1's yes allows.
`sudo -n true` is not one of those checks: it runs after the yes, right
before the first line that needs `sudo`.

```bash
uname -sm; node --version; git --version; tmux -V; gh --version; npm prefix -g; { git config --global user.name && git config --global user.email; } >/dev/null || echo NO_GIT_IDENTITY
```

On Linux x64, also check the Desktop's system libraries, ALSA and FUSE 2
(what a missing one means is under "The Desktop's system libraries", below):

```bash
for l in libasound.so.2 libfuse.so.2; do PATH="$PATH:/sbin:/usr/sbin" ldconfig -p | grep -q "$l" || echo "MISSING $l"; done
```

- **Versions:** Node 22.13+ on 22.x, 23.4+ on 23.x, or a newer major; Git
  2.45 or later recommended (partial caches; older Git works with whole-tree
  fetches); `gh` 2.49 or later
  (step 3 uses `gh attestation`).
- **The harness** they chose must be installed and logged in (`claude
  --version`, `codex --version` or `pi --version`).
- **macOS:** with Homebrew (`brew --version`), `brew install node git tmux gh`.
  - **Without Homebrew,** it asks for their password, so it installs in
    their own Terminal, which you open for them ("How to work"), with the
    command under “Install Homebrew” on <https://brew.sh>. Then add its
    `brew shellenv` line to their `~/.zprofile` yourself, as its “Next
    steps” say, and start each later command of yours with
    `eval "$(/opt/homebrew/bin/brew shellenv)"` (`/usr/local/bin/brew` on
    Intel): your running process does not see their new PATH.
- **Linux:**
  - **Packages:** the distribution's, for git and tmux.
  - **gh:** from GitHub's own apt or rpm repository
    (<https://github.com/cli/cli/blob/trunk/docs/install_linux.md>), not the
    distribution's, which is too old.
  - **Node 22:** distributions ship older ones (Debian 13 has 20, Ubuntu
    24.04 has 18). On Debian and Ubuntu, x64 or arm64, from NodeSource:

    ```bash
    curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - && sudo apt-get install -y nodejs
    ```
  - **Git 2.45 (recommended):** Debian 13's is new enough. Ubuntu 24.04
    ships 2.43; on Ubuntu, x64 or arm64, from the git-core PPA:

    ```bash
    sudo add-apt-repository -y ppa:git-core/ppa && sudo apt-get update && sudo apt-get install -y git
    ```
  - **The Desktop's system libraries** (x64), from the check above, run
    before step 1's message:
    - **ALSA missing:** the Desktop needs it, so step 1's list names its
      package, to install with the other system packages: `libasound2t64`
      on Ubuntu 24.04 and Debian 13, `libasound2` before them, `alsa-lib` on
      Fedora.
    - **FUSE 2 missing:** install nothing. Step 10 starts the AppImage with
      `--appimage-extract-and-run`, which needs no FUSE.
  - **Passwords:** a line that needs `sudo` runs only after their yes in
    step 1, and goes to their own terminal unless `sudo -n true` succeeds.
- **Then check again** with `node --version` and `git --version`. Node still
  under 22 (another distribution, or where that route does not apply): stop,
  tell the person the minimum and the version found, and go no further until
  they have installed it. Git under 2.45 is no stop: tell them it works with
  whole-tree fetches, and go on.
- **npm's global folder** must be writable for step 4's installs
  (`test -w "$(npm prefix -g)/lib"`). If it is not (a system Node under
  `/usr`, as NodeSource installs it), make the two changes step 1's list
  named for it (when Node will come from NodeSource, the list names the
  per-user folder and its PATH line), each as its own command, never
  joined into one:
  - **npm's per-user folder** (in `~/.npmrc`):

    ```bash
    npm config set prefix ~/.local
    ```
  - **The line that puts it on their PATH** in their shell's startup file:
    `~/.zshrc` when `$SHELL` ends in `zsh`, else `~/.bashrc` (for fish,
    `fish -c 'fish_add_path ~/.local/bin'` instead), so their own terminal
    finds `oats` too. Tell them which file.

    ```bash
    RC="$HOME/.bashrc"; case "$SHELL" in *zsh) RC="$HOME/.zshrc";; esac; grep -qsF '$HOME/.local/bin' "$RC" || printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$RC"; echo "$RC"
    ```

  Your own shell doesn't read their startup file, so start each later
  command of yours with `export PATH="$HOME/.local/bin:$PATH"`.
- **Windows** is not supported.

## 3. Log in to GitHub

Always run this check, even when step 2 just installed gh (an existing gh
config or `GH_TOKEN` may already log it in), and start the device login
below only if it says gh is not logged in.

```bash
gh auth status
```

If it is logged in, let Git use it (without this, step 6's push and step 8
fail with "could not read Username"), then go on below:

```bash
gh auth setup-git
```

**When they have no GitHub account** (step 1), open GitHub's sign-up page
in their browser first: `open https://github.com/signup` on macOS,
`xdg-open https://github.com/signup` on Linux, or give them the URL if that
fails. Tell them it is free, and that they choose a username, an email and a
password there, in their browser, never in this conversation; GitHub emails
them a code to confirm the address. Wait until they say the account is
made, then start the login below.

If not logged in, start the login yourself, detached and without a terminal (your
harness's background mode if it has one); gh prints a one-time code and a
URL instead of opening a browser, and waits:

```bash
nohup gh auth login --web --hostname github.com --git-protocol https --skip-ssh-key </dev/null >"$HOME/.oats-gh-login.txt" 2>&1 &
```

In a separate command, a few seconds later, read the code and the URL:

```bash
cat "$HOME/.oats-gh-login.txt"
```

- **Give the person the code, and open the URL** in their browser
  (`open https://github.com/login/device` on macOS, `xdg-open …` on Linux;
  give them the URL if that fails). They enter the code (not a secret) and
  approve. It expires after about 15 minutes; then start again.
- **Once they say they approved,** check the login and let Git use it:

```bash
gh auth status && gh auth setup-git && rm -f "$HOME/.oats-gh-login.txt"
```

The token stays in gh's store and never reaches you. That is all the Git
setup this needs: an SSH key, commit signing and the DCO sign-off are the
setup expert's `/oats-git-setup`, when Git access is broken or the person
wants them.

**The OATS release and the Desktop download are not available at this
review checkpoint** (above). Don't look up a version or start a download.

## 4. Install OATS Desktop and the CLI

**Not available at this review checkpoint** (above): this framework's
release is not published, so neither its CLI nor its Desktop can be
installed. Stop here. Tell the person in one sentence that OATS for this
release can't be installed yet, and that nothing changed on their computer
beyond steps 2 and 3. Never install the frozen OATS line in its place.

**Once this release can be installed, a new workspace needs
`oats.framework` 1.19.0 or later.** Read the installed CLI's catalog:

```bash
node -e 'const c=require(process.argv[1]);console.log(c.packages["oats.framework"].ref)' "$(oats root)/package-catalog.json"
```

It prints the framework's ref, for example `framework/v1.32.0`. If its
version (after the last `/`) is below `1.19.0`, this OATS release is older
than this skill: stop, and tell the person to wait for the next OATS
release. Never write a setup soul into the workspace in its place.

## 5. Optional: the team on your own aweb account

**Not available at this review checkpoint** (above): it is messaging setup.
Skip it.

## 6. The host repository

**New workspace,** by step 1's case; `<repo>` is the host's name.
- **A dedicated host, or the first repository:** create it inside `D`,
  private unless every repository of theirs is public. `D/<repo>` must not
  exist yet: its files would end up in the first commit.

  ```bash
  mkdir -p "D" && cd "D" && test ! -e "<repo>" && gh repo create "<owner>/<repo>" --private --clone && ls -a "<repo>"
  ```
- **A monorepo:** clone it into `D`, where the setup expert's tools find it,
  or use the clone of it already at `D/<repo>`.

  ```bash
  mkdir -p "D" && cd "D" && test ! -e "<repo>" && gh repo clone "<owner>/<repo>" "<repo>" && git -C "<repo>" status --short --branch
  ```

  Its root must not hold `oats-workspace.yaml` or `oats-membership.yaml`
  yet: if it does, stop and ask the person.

The workspace reference `W` is then `git:github.com/<owner>/<repo>`
(`git:github.com/acme/acme-oats`).

**Existing workspace.** `W` is the reference they gave. Write nothing in its
repositories.

## 7. The skeleton

**New workspace.** Write two files at the root of `D/<repo>`, in one commit,
with the person's own workspace name and host in place of the
example's (`acme`, hosted in `acme/acme-oats`).

**At this review checkpoint the skeleton has no messaging.** The catalog
carries no messaging package, and messaging setup for this release is not
available yet (step 9). The workspace this writes is a limited setup: its
agents have no address, mail or wake until that work lands.

`oats-workspace.yaml`:

```yaml
schemaVersion: 2
name: acme
members:
  - git:github.com/acme/acme-oats     # the host; the setup expert adds the others
packages:
  oats.framework: v1.32.0             # the installed CLI's catalog version (below)
defaults:
  capabilities:
    oats.core: { from: package }
```

- **The version** is the one step 4 printed: the framework's (after the
  last `/`).
- **No messaging lines:** no `oats.aweb` package, `messaging` default,
  `teams` or `defaultTeam`. The catalog has no package for them.
- **Add nothing else:** no soul (the setup expert is `oats.framework`'s), no
  knowledge; the setup expert authors those with the person.

`oats-membership.yaml`:

```yaml
schemaVersion: 2
workspace: git:github.com/acme/acme-oats
```

**Commit and push.**
- **A repository created in step 6:** straight to its default branch (it
  is the person's own, just created).
- **A monorepo:** push the commit to its default branch on step 1's yes,
  which named it, without asking again; show the person the files only if
  they ask. When others can push to the repository (`gh api
  repos/<owner>/<repo>/collaborators --jq length` prints more than 1, or
  fails), its default branch `<branch>` is protected (`gh api
  repos/<owner>/<repo>/branches/<branch> --jq .protected` prints `true`,
  `gh api repos/<owner>/<repo>/rules/branches/<branch> --jq length` prints
  more than 0, or either fails), or the push is refused: push a branch
  instead, open a pull request, tell them, and stop until it is merged. A
  403 from the rules read saying the feature needs an upgrade ("Upgrade to
  GitHub Pro or make this repository public") is not a failure: the
  repository's plan has no rulesets, so it counts as 0.
- If `git config user.name` or `git config user.email` prints nothing in
  `D/<repo>`, commit with the name step 1's yes covered:
  `-c user.name="<their name>" -c user.email="<their noreply address>"`,
  the address from `gh api user --jq '"\(.id)+\(.login)@users.noreply.github.com"'`.

```bash
cd "D/<repo>" && git add oats-workspace.yaml oats-membership.yaml && git commit -m "OATS workspace acme: workspace" && git push -u origin HEAD
```

## 8. Onboard this machine

```bash
oats onboard D --workspace W --json
```

- **Effects:** it writes `D/oats-local.yaml` and `D/agents/`, reads every
  member over Git and locks the packages.
- **The host must be `confirmed`;** a host that can't be read is a GitHub
  access problem (step 3). Another member with `cannot-read` is an access
  question for the setup expert, not a reason to stop.
- **On Git under 2.45** (step 2; Ubuntu 24.04 ships 2.43), a warning
  that this Git can't keep a partial cache, so OATS fetches whole trees, is
  expected. A recent OATS prints it at most once per command that starts or
  rebuilds caches; an older one prints it once for each repository it
  starts a cache for. Either form is harmless. Don't show it to the person
  as an error, and don't try to fix it now: a Git of 2.45 or later,
  installed later, removes it, and caches already made with whole trees
  stay that way.
- **`E_ALREADY_ONBOARDED`:** `D` already is a deployment. Stop and ask the
  person whether to use it as it is or to choose another directory.

**The setup expert, `S`, and its spawn line.** `result.next.spawn` is the
line to spawn it with, and `S` is the soul it names. For a new workspace
that is `oats.framework`'s `oats-setup-expert` with
`--name <workspace>-oats-setup-expert`; for another name or no `--name`,
the text output of `oats onboard` says why.
- **An existing workspace's name** is its `--name` without the trailing
  `-oats-setup-expert` or `-oats-setup` (`acme`); with no `--name` there,
  keep step 1's.
- **An existing workspace with no setup soul** (`next.spawn` is `null`):
  stop, and say that its owner pins `oats.framework` 1.19.0 or later. Once
  that is merged, run `oats sync --dir D` and
  look again.

**The clone.** `oats-setup-expert` needs none. A soul with `work: worktree`
needs a clone of its repository at `D/<repo name>`: for an existing
workspace whose setup soul is its own, run the `git clone` line
`oats onboard` printed for it, if it says it is missing.

**Record the harness for every soul** on this machine: a package soul names
none, and without this every later check (readiness, harness trust) and
every spawn would use the default, pi, for `S` and for each soul the setup
expert spawns later. `'*'` is every soul without an entry of
its own, `S` among them, and souls added later that name no harness of
their own:

```bash
oats soul launch set '*' --harness <harness> --dir D --plan
oats soul launch set '*' --harness <harness> --dir D
```

`'*'` wins over a soul's own `launch:` on this machine. So read
`oats souls --dir D --json` first, in a new workspace too (a package soul
may name its harness). For each row whose `launch.declared.harness`
differs from `<harness>` and whose declared harness is installed and
logged in here (`claude --version`, `codex --version` or `pi --version`,
as in step 2), give that soul its own entry with its declared harness, so
it keeps its choice. A declared harness that isn't installed here stays
under `'*'`, so the soul can run; name it in the hand-over ("For the
person, later"). Use the row's `key` (`<package>/<soul>`
for a package's soul, so the name is never ambiguous), add
`--model <its model>` only when `launch.declared.model` names one, and plan
first:

```bash
oats soul launch set <key> --harness <its harness> --model <its model> --dir D --plan
oats soul launch set <key> --harness <its harness> --model <its model> --dir D
```

Check a reviewer soul by its model too, since `'*'` replaces the model as
well as the harness: where it declares `<harness>` but another model, give
it its own entry the same way, with `--harness <its harness> --model <its
model>`. Then its `oats spawn <key> --preview --json --dir D` must show a
`launch.effective` model from a family other than the developers'. Where
its declared model can't run here, set one that can, from another family;
with none, name it in the hand-over ("For the person, later"): its reviews
share the developers' model.

`S` is the exception: it always keeps `<harness>`, the person's choice in
step 1. When `S` declares another harness, give it its own entry with
`<harness>` instead:

```bash
oats soul launch set S --harness <harness> --dir D --plan
oats soul launch set S --harness <harness> --dir D
```

## 9. Messaging on this machine

**Not available at this review checkpoint** (above). Set up no messaging:
no account, team, identity, channel or wake broker. The setup expert starts
without messaging.

## 10. Spawn the setup expert, then show it

**Write the hand-over** to `D/.oats-handover.md`. It holds no secret.

```markdown
# Onboarding hand-over from the getting-started skill

- Workspace: <workspace> (W), new | existing; deployment directory: D
- Host: <owner>/<repo>, a monorepo | a dedicated host | the first repository
- Setup expert: S, instance <name>, harness <harness> (this machine's
  harness for every soul without its own)

## The person's answers
<step 1's answers, in their words: use case, repositories and where they
are cloned, knowledge tools, messaging wanted or not>

## Done by the getting-started skill
- Installed: OATS <V> (oats version), OATS Desktop <V> | not installed (why)
- GitHub: gh logged in over https as <login>; no SSH key or signing set up
- New workspace only: host <owner>/<repo>, skeleton committed (pushed |
  merged from <url>)
- Messaging: not set up (not available at this review checkpoint)
- Harness channel mode: none (no messaging)
- For the person, later: <what they may want to know but the hand-off
  message leaves out, such as a version, a skipped step and why>

## Left to you
Everything else, starting with /oats-setup-expert.
```

**Claude and Codex only: trust the deployment directory first,** so the first
start doesn't stop at the folder-trust question (`codex` for Codex):

```bash
oats harness trust --dir D --harness claude --plan
oats harness trust --dir D --harness claude
```

- **If the trust command itself refuses a file** (on macOS,
  `~/.claude.json` can carry a mark the writer refuses), don't edit the file
  or its attributes. Open their own terminal ("How to work") running
  `cd "D" && claude` (or `codex`), and tell them to answer yes when it asks
  whether to trust the folder where their agents live, then close the
  window. A refusal by your harness's permission check is "How to work"'s
  case instead.
- **Then check** that the `harness-trust` item of
  `oats readiness --soul S --dir D --json` passes.

**An existing workspace names the setup expert after this machine,** since
every member's machine has its own in the same team, and two of one name
can't share it: put
`-<this machine's name>` (step 1) before `-oats-setup-expert` in
`next.spawn`'s `--name`, giving
`--name <workspace>-<this machine's name>-oats-setup-expert`. Over 64
characters, cut characters from the end of this machine's name until it fits
(then any `-` left last), so a rerun derives the same name and finds its own setup expert
(`E_INSTANCE_NAME_TAKEN`, below). A renamed machine gets a new setup expert;
its agent retires the old one. When `next.spawn` has no `--name` (a very
long workspace name), before spawning, look in `oats status --dir D --json` for a setup
expert of `S` already here, and open that one instead of spawning a second.
A new workspace keeps `next.spawn` as it is.

**Preview the spawn, read it, then spawn,** with step 8's `next.spawn` line
and the hand-over:

```bash
<next.spawn> --task-file D/.oats-handover.md --preview
<next.spawn> --task-file D/.oats-handover.md
```

For example, `oats spawn oats-setup-expert --dir D --name acme-oats-setup-expert --task-file D/.oats-handover.md`.

- **The preview** shows what the spawn would create. If it reports a
  problem, stop and tell the person what it says.
- **The spawn** prints the instance's home `H` and its name. Then delete the
  hand-over file (the home has it as `TASK.md`).
- **`E_SPAWN_INCOMPLETE`:** don't spawn again. Run `oats session inspect
  --home H --json` and tell the person what it shows.
- **`E_INSTANCE_NAME_TAKEN`** (the preview or the spawn): the setup expert
  already exists; don't spawn another. Its home `H` is in the error; if it
  is stopped, start it with `oats session start --home H`. Either way, open
  it in the Desktop below.

**The Desktop**, if installed, opens on the new deployment with the setup
expert selected. `I` is its instance name: the `--name` you spawned with
(after `E_INSTANCE_NAME_TAKEN`, that same `--name`), else the one the spawn
printed. Always pass `--instance`: a Desktop that does not know it ignores
it.
- **macOS:**

  ```bash
  open -n -a "OATS Desktop" --args --dir "D" --instance "I"
  ```

  A Desktop already running takes `--dir` and `--instance` from it.
- **Linux:** start it through their session manager, so it gets their
  desktop session's environment, not yours (with your harness's variables
  and sandbox, which it would pass to every agent):

  ```bash
  U="oats-desktop-$(date +%s)"; LOG="$(mktemp)"; systemd-run --user --collect --quiet --unit "$U" -p KillMode=process -p StandardOutput="file:$LOG" -p StandardError="file:$LOG" -E DISPLAY -E WAYLAND_DISPLAY -E XAUTHORITY "$HOME/.local/opt/oats-desktop/OATS-Desktop.AppImage" --dir "D" --instance "I" && for i in $(seq 30); do pgrep -u "$(id -u)" -x oats-desktop >/dev/null && break; sleep 1; done; sleep 3; if pgrep -u "$(id -u)" -x oats-desktop >/dev/null; then echo STARTED; else echo FAILED; tail -n 20 "$LOG"; fi
  ```

  - **`STARTED`:** it shows `D`, with `I` selected.
  - **A FUSE message:** see step 4, then start it again.
  - **Anything else,** or no `systemd-run`: tell the person what it printed;
    they open **OATS Desktop** from their app launcher, which lists `D` in
    its switcher.

**The TUI:** open their own terminal ("How to work") running
`oats tui --dir "D"` when they asked for it in step 1, or have no Desktop
and say yes to it in the hand-over below.

**Hand over to the setup expert,** in a short message in plain words:
- what is ready: their agents' shared setup, kept on GitHub, and the setup
  assistant running; their agents can't message each other yet;
- **where to go now:** "Switch to the OATS Desktop window. Click
  **<I's display form>** under Instances on the left, if it isn't
  selected: it has already started and will ask you its first question
  there. You can close this chat." `I`'s display form is how the Desktop
  lists it: `-` turned into spaces, the first letter capitalised
  (`acme-oats-setup-expert` shows as "Acme oats setup expert"). Without the
  Desktop, offer to open a terminal window where they can talk to it (the
  TUI, above), and say the same about it there. When neither opens, tell
  them the setup assistant is running, and the OATS Desktop, once
  installed, shows it;
- what the setup assistant does next, in one line: it learns how they work,
  then sets up their projects and their first agents with them, and it
  opens a small hidden prompt when they need to type a password or a key.

Keep this message in plain words. Don't list homes, paths or commands, and
name no versions (Git's, OATS's or any other), no package sources (a PPA,
say) and no internal flags or codes (a "development-channel flag", a
"channel-not-connected", say). When you name the setup expert as the
Desktop lists it, use its display form, never its instance name. Anything they may want to know later goes in the hand-over file, for
the setup expert, not in this message. You are done.

## Never

- **Ask for, read, print or store a secret,** or suggest Claude Code's
  `! <command>` for one: its command and output enter your context. If the
  person pastes one anyway, don't repeat it, and tell them to rotate it.
- **Overwrite or re-onboard** a deployment, edit an existing deployment's
  files (`oats-local.yaml`, `oats-lock.json`, `agents/`), touch `D/.aw`, or
  push to a repository other than the new workspace's host they agreed to in
  step 1 (step 6 creates or clones it).
- **Write a setup soul into the workspace:** the setup expert is
  `oats.framework`'s.
- **The Desktop:** never download it through a browser, skip a verification
  step, strip quarantine without asking, or start it with an emptied
  environment (`env -i`: it loses HOME, and Git the person's login).
- **Put an absolute path or a credential** in `oats-workspace.yaml`,
  `oats-membership.yaml` or a soul.
- **Spawn** before `oats onboard` confirmed the host.
