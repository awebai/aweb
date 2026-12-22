#!/usr/bin/env bash
# Turns a fresh Ubuntu 24.04 server into an aweb machine: a server that runs
# your agents. Run it as root, as docs/machine-install.md says. Running it
# again is safe: it does only what is missing, and says so when that is nothing.
#
# What it puts on the server:
#   - from Ubuntu: git, tmux, CA certificates and unattended-upgrades, with the
#     daily security updates switched on;
#   - the user `agent`, who has no sudo, and whose services keep running when
#     nobody is logged in (systemd lingering);
#   - Node.js, Claude Code, Codex, pi and opencode, each as the one file its
#     maker publishes, in /opt/aweb-machine and on PATH from /usr/local/bin;
#   - aweb, for `agent`, on PATH in that user's shells, a command run over
#     SSH included.
# It stops before `aweb machine add`, which is yours to run once you have
# signed in, and which starts aweb's wake service.
#
# Every file it downloads is pinned below: its version, its SHA-256, and where
# that digest was read. It downloads and checks them all before it changes
# anything, so a file that does not match stops it with the server untouched.
# Ubuntu's own packages are the exception: apt checks them against Ubuntu's
# signing key, and pinning them would hold back their security fixes.
set -euo pipefail
umask 022

# Node.js 24, the line docs/native-aweb-install.md asks for.
# Digests: https://nodejs.org/dist/v24.24.0/SHASUMS256.txt
NODE_VERSION=24.24.0
NODE_SHA256_x64=dde10a3a9dc4b3a942ecd0aef322dd9ed3ad869eebe7988cfba8101efd6ea937
NODE_SHA256_arm64=b6f6681e3560e4d61ffbcd6686e25640624276f4b6b28015647bbeee0fb9a5a8

# Claude Code, the version Anthropic's stable channel named on 22 Dec 2026
# (https://downloads.claude.ai/claude-code-releases/stable). It is not open
# source: Anthropic's terms for it are at
# https://code.claude.com/docs/en/legal-and-compliance
# Digests: platforms.linux-x64.checksum and platforms.linux-arm64.checksum in
# https://downloads.claude.ai/claude-code-releases/2.1.352/manifest.json
CLAUDE_VERSION=2.1.352
CLAUDE_SHA256_x64=8bc94a846d365351c589c3e249b3c15de0f4fa7b17e32b903ad137d9cfdfa2fa
CLAUDE_SHA256_arm64=c8cb45c2b0d99c8ff8c8d5c82bee3164a367da500de74635afb656278edf8588

# Codex (Apache-2.0).
# Digests: the files' own, as GitHub lists them at
# https://github.com/openai/codex/releases/tag/rust-v0.179.0
CODEX_VERSION=0.179.0
CODEX_SHA256_x64=8b465d21c85547983e2b4c789f5c05075b746fcff7cd67455b65481c78c93e74
CODEX_SHA256_arm64=822d7addc8c196cb61a6e34a6f5f95bbd8a60932c348784e70d6535582097a04

# pi (MIT).
# Digests: https://github.com/earendil-works/pi/releases/download/v1.11.0/SHA256SUMS
PI_VERSION=1.11.0
PI_SHA256_x64=347e2f9f2a33eca08b60587e227ea9262772bf1f344708a9b7fc31f7d2bcb6ba
PI_SHA256_arm64=d13dfb0ea87bbac2b740b7a290e44aeded314aef8376a709cb01254528186ca9

# opencode (MIT).
# Digests: https://github.com/anomalyco/opencode/releases/download/v2.6.7/SHA256SUMS
OPENCODE_VERSION=2.6.7
OPENCODE_SHA256_x64=528ca8f31e1260ac12e3a1898227637fec5254fd0286f0b56dbe740b8ba87217
OPENCODE_SHA256_arm64=0dfa90d9c80b232d017b6d14432306e47ed491eb9e99efdf2a8c2b4e261ee184

# aweb, by the installer docs/native-aweb-install.md pins, at that commit and
# with that digest. The installer checks the release it downloads against the
# release's checksums.txt, and installs nothing that does not match.
AWEB_VERSION=0.1.6
AWEB_INSTALLER_COMMIT=3c3fd80c4aab4c27a48bb6783110fe62cd0c8f0e
AWEB_INSTALLER_SHA256=9e9a045f7d683c3a4944ce10a8816eafebf9bb69363aa6cb41ffe21bd84d1d8f

AGENT=agent
PREFIX=/opt/aweb-machine
BIN=/usr/local/bin

stop() { echo "aweb-machine.sh: $1" >&2; exit 1; }
# did TEXT: say what was just changed. A run that never calls it changed nothing.
changed=0
did() { changed=1; echo "$1"; }

[ "$(id -u)" -eq 0 ] || stop "run it as root: sudo bash aweb-machine.sh"
[ "$(. /etc/os-release 2>/dev/null && echo "$ID $VERSION_ID")" = "ubuntu 24.04" ] \
  || stop "this script is for Ubuntu 24.04, which this server does not run"
[ -d /run/systemd/system ] || stop "this server does not run systemd, which keeps the agents running"
command -v curl >/dev/null || stop "install curl first: apt-get install -y curl"
case "$(uname -m)" in
  x86_64) arch=x64 codex_arch=x86_64 ;;
  aarch64) arch=arm64 codex_arch=aarch64 ;;
  *) stop "there is no build of every harness for $(uname -m): this script runs on x86-64 and arm64" ;;
esac

# The digest pinned for NAME on this machine.
digest() { local pin="$1_SHA256_$arch"; echo "${!pin}"; }

# Every file: its name here, its digest and its URL, in the order they are
# downloaded and checked.
downloads() {
  cat <<EOF
aweb-installer $AWEB_INSTALLER_SHA256 https://raw.githubusercontent.com/awebai/aweb/$AWEB_INSTALLER_COMMIT/scripts/install-aweb.sh
node $(digest NODE) https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-linux-$arch.tar.gz
claude $(digest CLAUDE) https://downloads.claude.ai/claude-code-releases/$CLAUDE_VERSION/linux-$arch/claude
codex $(digest CODEX) https://github.com/openai/codex/releases/download/rust-v$CODEX_VERSION/codex-$codex_arch-unknown-linux-musl.tar.gz
pi $(digest PI) https://github.com/earendil-works/pi/releases/download/v$PI_VERSION/pi-linux-$arch.tar.gz
opencode $(digest OPENCODE) https://github.com/anomalyco/opencode/releases/download/v$OPENCODE_VERSION/opencode-linux-$arch.tar.gz
EOF
}

# The agent's home, once the user exists.
agent_home() { getent passwd "$AGENT" | cut -d: -f6; }

# Whether NAME is already in place. Each directory under $PREFIX is moved in
# whole, so one that exists is complete.
present() {
  case "$1" in
    aweb-installer)
      id "$AGENT" >/dev/null 2>&1 || return 1
      local home; home=$(agent_home)
      [ "$(readlink "$home/.local/bin/aweb" 2>/dev/null || true)" = "$home/.local/share/aweb/$AWEB_VERSION/aweb" ] ;;
    node) [ -d "$PREFIX/node-$NODE_VERSION" ] ;;
    claude) [ -d "$PREFIX/claude-$CLAUDE_VERSION" ] ;;
    codex) [ -d "$PREFIX/codex-$CODEX_VERSION" ] ;;
    pi) [ -d "$PREFIX/pi-$PI_VERSION" ] ;;
    opencode) [ -d "$PREFIX/opencode-$OPENCODE_VERSION" ] ;;
  esac
}

# A command of someone else's with one of these names is left alone.
for name in node npm npx claude codex pi opencode; do
  if [ -e "$BIN/$name" ] || [ -L "$BIN/$name" ]; then
    case "$(readlink "$BIN/$name" || true)" in
      "$PREFIX"/*) ;;
      *) stop "$BIN/$name is not this script's, so it is left as it is; move it away first" ;;
    esac
  fi
done

# Download what is missing and check every file, before anything changes.
# HTTPS only, redirects included, as scripts/install-aweb.sh fetches.
stage=""
trap '[ -z "$stage" ] || rm -rf "$stage"' EXIT
while read -r name pinned url; do
  present "$name" && continue
  if [ -z "$stage" ]; then
    stage=$(mktemp -d /var/tmp/aweb-machine.XXXXXX)
    chmod 0755 "$stage"
  fi
  echo "Downloading $url"
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 -o "$stage/$name" "$url" \
    || stop "could not download $url; nothing was installed or changed"
  echo "$pinned  $stage/$name" | sha256sum --check --status \
    || stop "$name, from $url, does not match its pinned checksum: it was changed, or did not download whole; nothing was installed or changed"
done < <(downloads)

# 1. Ubuntu's packages. Just after a first boot Ubuntu's own daily update may
# hold apt: wait for it, ten minutes at most.
installed() { [ "$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null || true)" = "install ok installed" ]; }
packages=()
for package in ca-certificates git tmux unattended-upgrades; do
  installed "$package" || packages+=("$package")
done
apt_busy() {
  local unit
  for unit in apt-daily.service apt-daily-upgrade.service; do
    case "$(systemctl is-active "$unit" || true)" in
      active|activating) return 0 ;;
    esac
  done
  return 1
}
if [ "${#packages[@]}" -gt 0 ]; then
  waited=0
  while apt_busy; do
    [ "$waited" -lt 600 ] || stop "Ubuntu's own daily update has held apt for ten minutes; run this again when it ends"
    [ "$waited" -gt 0 ] || echo "Waiting for Ubuntu's own daily update to finish..."
    sleep 5
    waited=$((waited + 5))
  done
  export DEBIAN_FRONTEND=noninteractive
  apt-get -q -o DPkg::Lock::Timeout=600 update
  apt-get -q -y -o DPkg::Lock::Timeout=600 install --no-install-recommends "${packages[@]}"
  did "Installed ${packages[*]} from Ubuntu."
fi

# 2. Security updates, every day, by Ubuntu's unattended-upgrades. Its own
# settings stay as they are when they already say so.
periodic() { [ "$(apt-config shell value "APT::Periodic::$1")" = "value='1'" ]; }
if ! periodic Update-Package-Lists || ! periodic Unattended-Upgrade; then
  cat > /etc/apt/apt.conf.d/52aweb-machine <<'EOF'
// Written by aweb-machine.sh: install Ubuntu's security updates every day.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
  did "Switched on Ubuntu's daily security updates."
fi
for timer in apt-daily.timer apt-daily-upgrade.timer; do
  if ! systemctl is-enabled --quiet "$timer"; then
    systemctl enable --quiet --now "$timer"
    did "Enabled $timer, which runs the security updates."
  fi
done

# 3. The user the agents run as.
if ! id "$AGENT" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash "$AGENT"
  did "Made the user $AGENT."
fi
home=$(agent_home)

# 4. Node.js and the harnesses. unpack starts an empty directory, and place
# moves it to $PREFIX/NAME-VERSION whole, so a run that is killed leaves no
# half of one. Files are root's, whoever built the archive.
unpack() {
  rm -rf "$PREFIX/.unpacking"
  mkdir -p "$PREFIX/.unpacking"
}
untar() { tar -xzf "$stage/$1" -C "$PREFIX/.unpacking" --no-same-owner --no-same-permissions "${@:2}"; }
place() {
  mv "$PREFIX/.unpacking" "$PREFIX/$1-$2"
  did "Installed $1 $2 in $PREFIX/$1-$2."
}
# link NAME FILE: $BIN/NAME is FILE.
link() {
  if [ "$(readlink "$BIN/$1" 2>/dev/null || true)" != "$2" ]; then
    ln -sfn "$2" "$BIN/$1"
    did "Put $1 on PATH, as $BIN/$1."
  fi
}

if ! present node; then
  unpack
  untar node --strip-components=1
  place node "$NODE_VERSION"
fi
for name in node npm npx; do
  link "$name" "$PREFIX/node-$NODE_VERSION/bin/$name"
done

if ! present claude; then
  unpack
  install -m 0755 "$stage/claude" "$PREFIX/.unpacking/claude"
  place claude "$CLAUDE_VERSION"
fi
link claude "$PREFIX/claude-$CLAUDE_VERSION/claude"

if ! present codex; then
  unpack
  untar codex
  mv "$PREFIX/.unpacking/codex-$codex_arch-unknown-linux-musl" "$PREFIX/.unpacking/codex"
  place codex "$CODEX_VERSION"
fi
link codex "$PREFIX/codex-$CODEX_VERSION/codex"

if ! present pi; then
  unpack
  untar pi --strip-components=1
  place pi "$PI_VERSION"
fi
link pi "$PREFIX/pi-$PI_VERSION/pi"

if ! present opencode; then
  unpack
  untar opencode
  place opencode "$OPENCODE_VERSION"
fi
link opencode "$PREFIX/opencode-$OPENCODE_VERSION/opencode"

# Claude Code is the one of the four that installs its own updates in the
# background. Newer versions come with a newer script instead, so it is told
# not to, with Anthropic's setting for that (DISABLE_AUTOUPDATER,
# https://code.claude.com/docs/en/setup) in a managed-settings file of this
# script's own (https://code.claude.com/docs/en/managed-settings). Nothing
# else of Claude Code is set, and `claude update` still works.
policy=/etc/claude-code/managed-settings.d/aweb-machine.json
setting='{"env": {"DISABLE_AUTOUPDATER": "1"}}'
if [ "$(cat "$policy" 2>/dev/null || true)" != "$setting" ]; then
  mkdir -p "$(dirname "$policy")"
  echo "$setting" > "$policy"
  did "Told Claude Code not to update itself, in $policy."
fi

# 5. aweb, in the agent's own home, as the agent: nothing of this script's
# environment reaches it.
as_agent() {
  (cd "$home" && runuser -u "$AGENT" -- env -i HOME="$home" USER="$AGENT" LOGNAME="$AGENT" \
    PATH="$home/.local/bin:$BIN:/usr/bin:/bin" "$@")
}
if ! present aweb-installer; then
  as_agent env AWEB_VERSION="$AWEB_VERSION" sh "$stage/aweb-installer"
  did "Installed aweb $AWEB_VERSION for $AGENT."
fi

# aweb is in the agent's ~/.local/bin. A login shell puts that on PATH; a
# command given to SSH (`ssh agent@server aweb ...`) gets a shell that does
# not. Ubuntu's bash reads ~/.bashrc for such a command, so the line goes
# there, and first, because that file stops early in a shell nobody types in.
rc="$home/.bashrc"
line='case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) PATH="$HOME/.local/bin:$PATH" ;; esac # aweb-machine.sh'
if ! grep -qxF "$line" "$rc" 2>/dev/null; then
  as_agent sh -c 'touch "$2" && { printf "%s\n" "$1"; cat "$2"; } > "$2.new" && mv "$2.new" "$2"' sh "$line" "$rc"
  did "Put aweb on PATH for a command run as $AGENT over SSH, in $rc."
fi

# 6. The agent's services run from boot, with nobody logged in: aweb's wake
# service, once `aweb machine add` has started it.
if [ ! -e "/var/lib/systemd/linger/$AGENT" ]; then
  loginctl enable-linger "$AGENT"
  did "Switched on lingering for $AGENT, so its services run with nobody logged in."
fi

if [ "$changed" -eq 0 ]; then
  echo "This server is already an aweb machine: nothing to change."
else
  echo
  echo "This server is now an aweb machine. Its agents run as the user $AGENT:"
  echo "  sudo -iu $AGENT"
  echo "Next, as $AGENT, sign in with: aweb auth login EMAIL"
  echo "Then add this server with: aweb machine add. That starts aweb's wake service."
fi
