# Install the native aweb review candidate

The new implementation runs as `aweb`. For this review, its source is
`6817858dce1a9045ac6b6742e7ab7b47fe805b08` and its version is
`0.0.0-dev.6817858d`. It is an internal development review build. The npm
package `@awebai/aw` and `cli/go/install.sh` install the existing `aw` line;
they do not install this candidate.

## Get the review inputs

The review owner supplies an approved recipient with these three files for
their operating system and architecture, together with trusted SHA-256 pins:

- `aweb-0.0.0-dev.6817858d-OS-ARCH.tar.gz`: the application and its private
  `framework/` directory;
- `aweb-release-pair`: the installer for that same platform;
- `build-receipt.json`: the version, source, framework binding and artifact
  hashes.

The distribution channel and recipients have not been selected. Until the
review owner announces that approved channel, request the packet from that
owner; there is no public download URL for this candidate. Do not publish or forward the
packet. Installing a review build does not qualify it as a release.

The approved **linux/amd64** packet has these pins. They do not apply to a
macOS or other-platform packet.

| File | SHA-256 |
| --- | --- |
| `aweb-0.0.0-dev.6817858d-linux-amd64.tar.gz` | `b7d78de7cdbcf5e36c6aaee752cf112e6e904d8651232f4f9418700fa1b4aea5` |
| `aweb-release-pair` | `1e4f9b41ec7c9e4a872dc72e0f24d1d748e8029b2a8916f36ad495b3098647c7` |
| `build-receipt.json` | `b3089481e16cedc586a168e20f07ded51374139b997a006e0d0b82dbdd715eeb` |

Its framework bundle pin is
`sha256-53da4492001797f6d5a31428c488645510ac06011e3120d81a8ad8ddc88384f5`.
These pins identify supplied bytes; obtaining the pins through a trusted
handoff is separate from checking that a download matches them.

## Install in your own home

Use your own shell and a fresh destination. No administrator access or
existing aweb identity is needed. Put the received files in a directory you
own. Replace the path below with its absolute path; choose the archive that
matches your platform.

```sh
REVIEW_DIR="/absolute/path/to/your/review-packet"
ARCHIVE="$REVIEW_DIR/aweb-0.0.0-dev.6817858d-linux-amd64.tar.gz"
DEST="$HOME/.local/share/aweb/0.0.0-dev.6817858d"
BUNDLE_SHA256="sha256-53da4492001797f6d5a31428c488645510ac06011e3120d81a8ad8ddc88384f5"
```

Before running the installer, compare all three file hashes with the trusted
pins. Use `sha256sum` on Linux, or `shasum -a 256` on macOS:

```sh
sha256sum "$REVIEW_DIR/build-receipt.json" "$REVIEW_DIR/aweb-release-pair" "$ARCHIVE"
```

Stop on a mismatch. Check that the verified receipt names your platform,
the version and source above, and the same bundle pin. Then install:

```sh
umask 077
mkdir -p "$HOME/.local/share/aweb"
chmod u+x "$REVIEW_DIR/aweb-release-pair"
"$REVIEW_DIR/aweb-release-pair" install "$ARCHIVE" "$DEST" "$BUNDLE_SHA256"
AWEB="$DEST/aweb"
"$AWEB" version --json
```

`DEST` must not already exist. Its directory chain must be owned by you or
root and must not be writable by other users. The installer extracts into
that fresh directory and verifies the framework digest. Keep `aweb` and
`framework/` together; copying the executable alone loses its paired
framework. See the [bundle contract](design/aweb-cli.md#281-version-2-of-the-standing-wake-unit-the-framework-launcher-proposed-amendment).

The version answer must say `version: 0.0.0-dev.6817858d`,
`commit: 6817858dce1a9045ac6b6742e7ab7b47fe805b08` and
`commit_repo: github.com/awebai/aweb`. The linux/amd64 installed `aweb`
SHA-256 must be
`b186f9d3a8aed92f985d5a26965fb1eb523e6d50fd0ec8a1fee3410307e4dc20`.
Use this absolute `AWEB` path to avoid selecting an older command from
`PATH`. This procedure changes no existing `aw` installation.

## Find the founder and Bob commands

These help commands read no identity and contact no service:

```sh
"$AWEB" --help
"$AWEB" org prepare --help
"$AWEB" org create --help
"$AWEB" auth login --help
"$AWEB" id invite --help
"$AWEB" id enroll --help
"$AWEB" team invite --help
"$AWEB" team join --help
"$AWEB" id team register --help
"$AWEB" id team set-server --help
"$AWEB" workspace connect --help
"$AWEB" mail --help
```

For a fresh own-domain founder, start with `org prepare --root-domain DOMAIN`
and follow its DNS and `org create` instructions. The
[founder flow](design/aweb-cli.md#founding-an-organisation) explains protected
custody, reruns and the separate hosted `auth login` path. A hosted service
and registry must be supplied by the review owner; installation alone does
not make the public hosted service a review venue.

For Bob, distinguish [ID issuance](design/aweb-cli.md#issue-bob-an-acme-id)
(`id invite`, then `id enroll`) from
[team membership](design/aweb-cli.md#38-inviting-a-person-who-holds-an-id-into-one-team-1162)
(`team invite`, then `team join`). An ID invitation grants no team access.
Enter private ID invitations only at the terminal prompt; do not put them
in command arguments or logs. The keychain person uses a real terminal for
key/passphrase and mailbox prompts; an exactly selected founder can use
their protected custody without a terminal. Use the command-specific help
and the review world's supplied origins, not a token from the existing
`aw` line.

The [founder service-binding flow](design/aweb-cli.md#38-inviting-a-person-who-holds-an-id-into-one-team-1162)
covers `--founder-home`, register/set-server, connect and mail. It requires
the review's actual service binding and membership. Installing the pair and
reading help prove neither onboarding nor mail delivery. Native person
enrollment also needs the platform's supported keychain service; framework
commands need the host Node version stated in the
[framework contract](design/aweb-cli.md#281-version-2-of-the-standing-wake-unit-the-framework-launcher-proposed-amendment).
