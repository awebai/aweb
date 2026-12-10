# Install the native aweb review candidate

The new implementation runs as `aweb`. This guide installs the development
review build supplied by the review owner. The npm package `@awebai/aw` and
`cli/go/install.sh` install the existing `aw` line; they do not install the
new implementation.

## Get the review inputs

The review owner supplies these three files for your operating system and
architecture through a trusted handoff:

- the archive named in `build-receipt.json`: the application and its private
  `framework/` directory;
- `aweb-release-pair`: the installer for that same platform;
- `build-receipt.json`: the version, source, framework binding and artifact
  hashes.

The handoff also supplies trusted SHA-256 pins for all three files, in a
checksum file with filenames relative to the packet directory. Keep that
pins file separately from the packet. There is no public download URL for
this development candidate. Obtain the packet and pins from the review
owner; installing it does not qualify it as a release.

## Check the packet

The examples use Python 3 to read JSON, plus `sha256sum` on Linux or
`shasum` on macOS. No existing aweb identity or administrator access is
needed. Put the received files in a directory you own. Replace both paths
below with absolute paths to your packet and its trusted pins file:

```sh
REVIEW_DIR="/absolute/path/to/your/review-packet"
PINS_FILE="/absolute/path/to/your/review-pins.sha256"
(
    cd "$REVIEW_DIR"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c "$PINS_FILE"
    else
        shasum -a 256 -c "$PINS_FILE"
    fi
)
```

Stop if any file is missing or mismatched. Continue only after all three
checks say `OK`. These checks bind the packet to the trusted handoff; the
receipt inside it is the source of its version, source and bundle values.
Read that verified receipt and confirm that its `target` matches your
operating system and architecture:

```sh
python3 -m json.tool "$REVIEW_DIR/build-receipt.json"
receipt_field() {
    python3 -c '
import json, sys
value = json.load(open(sys.argv[1]))
for key in sys.argv[2].split("."):
    value = value[key]
print(value)
' "$REVIEW_DIR/build-receipt.json" "$1"
}
VERSION="$(receipt_field version)"
ARCHIVE="$REVIEW_DIR/$(receipt_field archive)"
BUNDLE_SHA256="$(receipt_field framework.bundle_sha256)"
DEST="$HOME/.local/share/aweb/$VERSION"
```

## Install in your own home

Use a fresh destination. This subshell keeps `umask` local to installation:

```sh
(
    set -e
    umask 077
    mkdir -p "$HOME/.local/share/aweb"
    chmod u+x "$REVIEW_DIR/aweb-release-pair"
    "$REVIEW_DIR/aweb-release-pair" install "$ARCHIVE" "$DEST" "$BUNDLE_SHA256"
)
AWEB="$DEST/aweb"
```

`DEST` must not already exist. Its directory chain must be owned by you or
root and must not be writable by other users. For example, a destination
under `/tmp` or a group-writable directory is refused. The installer
extracts into that fresh directory and verifies the framework digest. Keep
`aweb` and `framework/` together; copying the executable alone loses its
paired framework. See the [bundle contract](design/aweb-cli.md#281-version-2-of-the-standing-wake-unit-the-framework-launcher-proposed-amendment).

Check the installed executable's hash and its actual `version --json`
answer against the verified receipt:

```sh
python3 - "$REVIEW_DIR/build-receipt.json" "$AWEB" <<'PYTHON'
import hashlib, json, pathlib, subprocess, sys
receipt = json.loads(pathlib.Path(sys.argv[1]).read_text())
executable = pathlib.Path(sys.argv[2])
if hashlib.sha256(executable.read_bytes()).hexdigest() != receipt["executable_sha256"]:
    raise SystemExit("installed aweb hash mismatch")
answer = json.loads(subprocess.check_output([str(executable), "version", "--json"], text=True))
expected = {"version": receipt["version"], "commit": receipt["framework"]["source_revision"],
            "commit_repo": "github.com/awebai/aweb"}
for field, value in expected.items():
    if answer.get(field) != value:
        raise SystemExit(f"{field} mismatch")
print(json.dumps(answer, indent=2))
PYTHON
```

Stop on a mismatch. Use this absolute `AWEB` path to avoid selecting an
older command from `PATH`. This procedure changes no existing `aw`
installation.

## Find the founder and Bob commands

These help commands read no identity and contact no service:

```sh
"$AWEB" --help
"$AWEB" org prepare --help
"$AWEB" org create --help
"$AWEB" org check --help
"$AWEB" org plan --help
"$AWEB" org apply --help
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

`org create` writes the organisation's definition, `aweb-org.yaml`. In its
directory, `org check` says whether the file is valid, or what is wrong, on
which line, and what to change. It uses no network and no key, and changes
nothing. `org plan` also reads the registry, and says what applying the file
would change there. It changes nothing either. `org apply` makes those changes:
it signs the definition into the registry with the organisation's key, which
the founder's home holds. It admits and removes nobody, and creates no team.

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
