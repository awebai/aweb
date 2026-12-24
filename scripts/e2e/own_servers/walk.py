#!/usr/bin/env python3
"""Walk docs/own-servers-install.md: its commands, read from the guide itself.

    walk.py PAIR OUT [--from REF]

PAIR is a directory scripts/build-aweb-dev-pair.sh made for this machine's
architecture; OUT, which must not exist, gets the test CA and the services'
logs. It needs Docker, openssl, ports 80 and 443, and the checkout's server/.env
absent. It removes what it made.

The services are this checkout's, built as the guide says. The person is a
container with aweb installed. What differs from a real server: the domain is
own.test, served by a DNS container; a test CA signs the certificate; and
everything is one Docker network. It stops before `aweb spawn`, which needs a
signed-in Claude Code.

With --from REF, the walk starts the services at REF, the version a server
already runs (the previous own-servers-v tag), from REF's own guide. Once the
organization exists it follows this checkout's "Later: a new version" to this
checkout, goes back to REF by "If the new version does not work", and moves
forward again; the rest of the walk then runs on the upgraded server. A real
server moves by `git checkout` in one directory. The walk has REF in a second
directory with the same compose project, so the volumes are the same; it runs
each of those blocks as written except its `git checkout` line, which it
checks and replaces by moving to the other directory. It never runs a
`git checkout` in this checkout: where a block returns to the copy's version,
the walk reads back that `version` names the commit the directory is at.
"""

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "installed"))
sys.path.insert(0, str(HERE.parent))
from dialogue import Rule, terminal  # noqa: E402
from installed_world import MAILPIT_IMAGE, mailpit_api  # noqa: E402

NAME, DOMAIN = "own-servers-walk", "own.test"
SUBNET, DNS = "10.87.53.0/24", "10.87.53.53"
PERSON, RESOLVER, IMAGE = f"{NAME}-person", f"{NAME}-dns", f"{NAME}-person"
BUS = "unix:path=/tmp/bus"


def guides(root):
    """A tree's two guides, with the walk's names in place of the examples."""
    return {
        name: (root / "docs" / name)
        .read_text()
        .replace("acme.com", DOMAIN)
        .replace("smtp.example.net", f"mail.{DOMAIN}")
        for name in ("own-servers-install.md", "own-domain-install.md")
    }


GUIDES = guides(ROOT)
# The files a server's directory holds besides the checkout: the settings, and
# the copies the guide makes. Moving between versions carries them.
KEPT = (".env", "copy", "smtp-username", "smtp-password", "issued.json",
        "key-holder.tar")  # fmt: skip
# The server's copy (the guide's "Keep a copy of the server"): one directory,
# made whole beside the earlier one and renamed into place; the earlier one is
# kept as copy.old, and a copy that failed part way leaves copy.new.
COPY = "copy"
COPIES = (COPY, "copy.old", "copy.new")
# Everything the walk writes in a server directory, and removes at the end.
GENERATED = tuple(dict.fromkeys((*KEPT, *COPIES)))


def leftovers(server):
    """The walk's own files that a server directory already holds: the walk
    refuses to start over them, since its teardown removes them."""
    return [
        name
        for name in GENERATED
        if (server / name).exists() or (server / name).is_symlink()
    ]


# "Later: a new version" and its way back, around their git checkout lines.
FORWARD = "git checkout NEW-TAG &&\ndocker compose up --build -d\n"
# The line that returns a server to the version its copy came from.
TO_COPYS_VERSION = 'git checkout "$(cat copy/version)" &&\n'
# The way back first checks the copy, then stops the new version.
CHECK_COPY = (
    "grep -q '^-- PostgreSQL database dump complete' copy/aweb.sql &&\n"
    "test -s copy/version &&\n"
)
BACK_STOP = "docker compose stop &&\n"
# The people's IDs (the guide's "Give your people IDs"): their domain, Bob's own
# computer, and the company's mail relay, Mailpit with the walk's certificate.
PEOPLE, BOB, MAIL = f"people.{DOMAIN}", f"{NAME}-bob", f"{NAME}-mail"
BOB_ADDRESS = "bob@example.com"
MAILPIT = mailpit_api(DOMAIN)


# Where the walk is, in fixed words of this file only, never output or a
# script: the last section() heading, and the last step's label.
WHERE = {"section": "", "step": "", "terminal": None}


def say(text):
    print(text, flush=True)


def docker_read(*argv):
    """A Docker listing's words, or None when it cannot be read. Its output
    is never printed."""
    read = subprocess.run(["docker", *argv], text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL)  # fmt: skip
    return None if read.returncode else read.stdout.split()


# The CLI's and servers' refusal words a failure record may keep: only
# these, matched whole, as the value of a JSON "reason" or "code"; any other
# value, however it is spelled, stays out.
REASONS = frozenset(
    (
        "address_evidence_unavailable",
        "admin_required",
        "authority_unavailable",
        "awid_team_controller_mismatch",
        "awid_team_not_found",
        "certificate_already_registered",
        "certificate_revoked",
        "custodian_not_registered",
        "database_unavailable",
        "dns_unavailable",
        "grant_expired",
        "grant_freshness_unavailable",
        "grant_issuer_revoked",
        "grant_revoked",
        "grant_subject_inactive",
        "identity_key_changed",
        "invalid_controller_signature",
        "invalid_controller_timestamp",
        "invalid_member_did",
        "issued_at_in_future",
        "member_certificate_not_active",
        "member_not_found",
        "registry_response_unusable",
        "request_invalid",
        "sender_current_key_mismatch",
        "sender_identity_not_found",
        "service_url_mismatch",
        "standing_denied",
        "standing_invalid",
        "standing_required",
        "standing_unavailable",
        "team_key_not_current",
        "validation_error",
    )
)
REASON = re.compile(r'"(?:reason|code|error)"\s*:\s*"([a-z][a-z0-9_]{0,59})"')
# The CLI's status lines (APIError.responseText), at a line's start or after
# the words its caller wraps them in: "aweb: http 403 ..." and "aweb: service
# temporarily unavailable (http 503 ...".
HTTP = re.compile(
    r"^(?:[A-Za-z][\w -]*: )*aweb: "
    r"(?:http |service temporarily unavailable \(http )([1-5]\d\d)\b",
    re.MULTILINE,
)


# The server's member-standing refusals, as the CLI prints them: its coded
# refusal in the server's own sentence, with no status or JSON left
# (codedRefusalText; server/src/aweb/standing_admission.py). Each sentence's
# fixed start names its code; what follows it is detail and stays out.
STANDING = tuple(
    (re.compile(r"^(?:[A-Za-z][\w -]*: )*" + re.escape(start), re.MULTILINE), code)
    for start, code in (
        ("This request needs a member standing statement.", "standing_required"),
        ("The member standing statement was not accepted (", "standing_invalid"),
        ("Member standing is not established here (", "standing_denied"),
        ("Member standing cannot be checked right now (", "standing_unavailable"),
    )
)


# The server's fixed detail phrases inside a standing refusal's parentheses
# (server/src/aweb/standing_admission.py, server/src/aweb/routes/connect.py,
# awid/src/awid/member_standing.py), so a screened record names the cause.
# Only these words are kept, with the statement's role when it has one; a
# phrase the server follows with an exception's text keeps its fixed prefix
# alone, and any other text in the parentheses is never kept.
STANDING_DETAILS = (
    # unavailable (503)
    "the registry feed is not available yet",
    "the registry key is not known yet",
    "the registry key is being re-read",
    "this server is not following a standing feed",
    "this connect's identity evidence names no registered certificate",
    "verifier clock is not qualified",
    "feed prefix is not complete",
    "standing is ahead of the applied feed",
    "feed observation is not fresh",
    "feed range is not an object",
    "feed range is malformed",
    "feed range names another registry",
    "the registry's feed exceeds the retained deny limit",
    # denied (403)
    "credential standing was invalidated",
    "the connected row no longer binds this credential",
    "no live-connect row binds this credential",
    "the connected row binds another certificate",
    "the identity's standing handle changed since connect",
    # invalid (401)
    "standing is not an object",
    "standing is malformed",
    "standing has expired",
    "registry signature does not verify",
    "standing names another registry",
    "standing does not attest this certificate and signer",
    "standing was verified under an earlier registry key",
    "standing predates the admission floor",
    "standing must be an array of one team statement",
    "standing must be an array of the team and ID statements",
    "no live connect recorded this identity's standing handle",
    "a cross-issuer connect carries an array of one ID statement",
)

# A detail is read only where the server puts it: at the opening parenthesis
# of a recognized standing sentence (STANDING, with its line-start and CLI
# prefix match; server/src/aweb/standing_admission.py:96-140). It ends at its
# first fixed phrase, and parentheses later in that sentence are never read.
STANDING_DETAIL = re.compile(
    r"(?:(team|ID) statement: )?("
    + "|".join(map(re.escape, sorted(STANDING_DETAILS, key=len, reverse=True)))
    + r")(?=[):])"
)


def standing_details(out):
    """The closed-list detail phrase of each standing refusal in OUT, once each."""
    found = []
    for start, _code in STANDING:
        for sentence in start.finditer(out):
            if not sentence.group(0).endswith("("):
                continue
            detail = STANDING_DETAIL.match(out, sentence.end())
            if detail is None:
                continue
            role, phrase = detail.groups()
            kept = f"{role} statement: {phrase}" if role else phrase
            if kept not in found:
                found.append(kept)
    return found


def terminal_outcome(answer):
    """A failed terminal call in fixed words: its exit status, the names of
    the walk's rules whose prompts came, in order, and its error's kind. An
    error's own text may carry output, so only its kind is kept. A secret
    that echoed is named by its rule (the dialogue's `echoed`)."""
    error, kinds = answer["error"] or "", []
    echoed = list(answer.get("echoed") or ())
    if echoed:  # the dialogue's own refusal, alone or after the first failure
        error = error.split("a secret answer echoed")[0].rstrip("; ")
    for start, kind in (
        ("terminal deadline; remote", "deadline"),
        ("terminal deadline; an answer", "answer too late"),
        ("terminal output limit", "output limit"),
    ):  # fmt: skip
        if error.startswith(start):
            kinds.append(kind)
    if error and not kinds:
        kinds.append("raised")  # the child's failure, or a rule's answer raised
    if echoed:
        kinds.append("secret echoed")
    out = answer.get("stdout") or ""
    return {"exit": answer["exit"], "prompts": list(answer["prompts"]), "error": kinds, "echoed": echoed,
            "http": sorted({int(n) for n in HTTP.findall(out)}),
            "reasons": sorted(set(REASON.findall(out)) & REASONS
                              | {code for start, code in STANDING if start.search(out)}),
            "details": standing_details(out)}  # fmt: skip


# machine add's refusal on a machine with neither launchd nor systemd, as the
# person's computer is (person.Dockerfile): the machine is added and aweb
# does not run in the background, exit 1
# (cli/go/aweb/cmd/aweb/machine_add.go serviceNotRunning). The whole text,
# as cli/go/aweb/cmd/aweb/wake_service_test.go:307-309 pins it, which
# reportRefusal writes unprefixed to stderr
# (cli/go/aweb/cmd/aweb/errors.go:132-138).
ADDED_WITHOUT_SERVICE = tuple(
    f"This machine is {added}, but aweb could not set up its background service on it.\n"
    "This machine has neither launchd nor systemd, so aweb cannot keep itself running in the"
    " background. Run this in a terminal of your own and leave it open, with the full path of"
    " your Node.js in place of NODE:\n\n  aweb wake run --framework-node NODE\n"
    for added in ("added", "already added")
)


def added_without_service(answer):
    """Whether a terminal ANSWER is machine add's refusal on a machine
    without a service manager, and nothing else: exit 1, no terminal error,
    and the complete refusal as the output's last block, starting at a line
    (what comes before it is the confirmation dialogue)."""
    if answer["exit"] != 1 or answer["error"]:
        return False
    out = (answer.get("stdout") or "").replace("\r\n", "\n").rstrip() + "\n"
    return any(
        out == refusal or out.endswith("\n" + refusal)
        for refusal in ADDED_WITHOUT_SERVICE
    )


def copy_private(source, target):
    """SOURCE's bytes and mode at TARGET, published in one step: written to a
    file beside TARGET that only its owner can read, given SOURCE's mode, then
    renamed over TARGET. A .env or standing.pem is never readable by others,
    whatever the umask, and TARGET is never half written."""
    descriptor, temporary = tempfile.mkstemp(
        dir=target.parent, prefix=f".{target.name}."
    )
    try:
        with os.fdopen(descriptor, "wb") as out:
            out.write(source.read_bytes())
            os.fchmod(out.fileno(), source.stat().st_mode & 0o777)
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def label(argv):
    """ARGV's first words, up to three, stopping at the first that is not a
    plain word: a script, a path with spaces, a value."""
    words = []
    for arg in map(str, argv[:3]):
        if not re.fullmatch(r"[A-Za-z][\w.:-]{0,39}", arg):
            break
        words.append(arg)
    return " ".join(words)


def note(text):
    """SAY for the failure path: a log that cannot be written never stops
    the teardown or replaces the failure being kept."""
    try:
        say(text)
    except Exception:
        pass


def section(heading):
    WHERE["section"] = heading
    say(f"\n== {heading}")


def screened(out, failed, phase):
    """OUT/screened-failure.json, safe to collect where the log is not:
    the phase, the exception's type, walk.py's line numbers and WHERE. Best
    effort: a record that cannot be written never stops the teardown or
    replaces the failure it records."""
    try:
        lines = [f.lineno for f in traceback.extract_tb(failed.__traceback__)
                 if f.filename == __file__]  # fmt: skip
        record = {"phase": phase, "type": type(failed).__name__, "walk_lines": lines}
        (out / "screened-failure.json").write_text(
            json.dumps({**record, **WHERE}) + "\n"
        )
    except Exception as unwritten:
        note(f"screened failure record not written: {type(unwritten).__name__}")


def run(*argv, check=True, quiet=None, step=None, **kw):
    """Run ARGV and return its output. With QUIET, a label, neither the
    command nor its output is printed, even on failure: only the label and
    the exit status, for a call that carries or answers a secret (a code, an
    invitation, a password). STEP labels a call whose arguments are a
    script; any other is labelled by its first plain words, at most three."""
    WHERE["step"] = f"({quiet})" if quiet else step or label(argv)
    say(f"+ ({quiet})" if quiet else "+ " + " ".join(map(str, argv))[:300])
    done = subprocess.run(
        list(map(str, argv)),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        **kw,
    )
    say(f"exit {done.returncode}" if quiet else done.stdout[-4000:])
    if check and done.returncode:
        raise SystemExit(f"exit {done.returncode}: {quiet or argv}")
    return done.stdout


def block(containing, guide="own-servers-install.md", texts=None):
    """The guide's one command block that contains a text, or is exactly it.
    TEXTS are the guides to read, by default this checkout's."""
    blocks = re.findall(r"```sh\n(.*?)```", (texts or GUIDES)[guide], re.S)
    found = [b for b in blocks if b == containing + "\n"] or [
        b for b in blocks if containing in b
    ]
    assert len(found) == 1, (containing, found)
    return found[0]


class Walk:
    def __init__(self, pair, out, start=None):
        self.pair, self.out = pair, out
        # With --from, the walk starts at START, a tree of the version a server
        # already runs; every server directory it used is cleaned at the end.
        self.start, self.servers = start, set()
        self.at(start or ROOT)
        self.passphrase = secrets.token_hex(16)
        # The volumes the walk's containers mounted, gathered before each
        # compose down and at teardown: what the walk removes and reads back.
        self.owned_volumes = set()
        # The environment's COMPOSE_FILE replaces the .env file's, so it repeats it.
        self.env = {
            **os.environ,
            "COMPOSE_PROJECT_NAME": NAME,
            "COMPOSE_FILE": f"docker-compose.yml:docker-compose.own.yml:{HERE}/docker-compose.walk.yml",
            "WALK_DIR": str(out),
            "WALK_DNS": DNS,
        }

    def at(self, root):
        """Run the services, and read the guides, from ROOT's tree."""
        self.root, self.server, self.guides = root, root / "server", guides(root)
        self.servers.add(self.server)

    def block(self, containing, guide="own-servers-install.md", texts=None):
        """A block of the guide of the version the server runs, or of TEXTS."""
        return block(containing, guide, texts or self.guides)

    def guide(self, containing, quiet=None, texts=None, **values):
        """Run one of the guide's blocks on the server, as it is written, with
        its placeholders (YOUR-ID, THE-KEY and the like) given VALUES. TEXTS
        are the guides to read it from, by default the running version's."""
        text = self.block(containing, texts=texts)
        for placeholder, value in values.items():
            assert placeholder in text, (placeholder, containing)
            text = text.replace(placeholder, value)
        return run("bash", "-euc", text, cwd=self.server, env=self.env, quiet=quiet,
                   step=f"guide block: {containing}")  # fmt: skip

    def with_people(self):
        """The guide's settings now name docker-compose.people.yml; the walk's
        environment, which replaces the .env file's COMPOSE_FILE, follows."""
        self.env["COMPOSE_FILE"] = (
            "docker-compose.yml:docker-compose.own.yml:docker-compose.people.yml:"
            f"{HERE}/docker-compose.walk.yml:{HERE}/docker-compose.walk-people.yml"
        )

    def compose(self, *argv, check=True):
        return run(
            "docker", "compose", *argv, cwd=self.server, env=self.env, check=check
        )

    def names(self, *records):
        run("docker", "rm", "-f", RESOLVER, check=False)
        run(
            "docker", "run", "-d", "--name", RESOLVER, "--network", NAME, "--ip", DNS,
            "alpine:3.22", "sh", "-c", 'apk add -q dnsmasq && exec dnsmasq -k -h "$@"', "dns",
            *records,
        )  # fmt: skip
        deadline = time.monotonic() + 60
        while not all(
            r.split(",", 1)[1].split(";")[1].strip()
            in run(
                "docker",
                "exec",
                RESOLVER,
                "nslookup",
                "-type=txt",
                r.split("=", 1)[1].split(",", 1)[0],
                "127.0.0.1",
                check=False,
            )
            for r in records
        ):
            if time.monotonic() > deadline:
                raise SystemExit("the walk's DNS does not answer")
            time.sleep(1)

    def certificates(self):
        o = self.out
        names = ",".join(
            f"DNS:{n}.{DOMAIN}"
            for n in ("aweb", "registry", "holder", "verify", "mail")
        )
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=walk CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", o / "ca.key", "-out", o / "ca.pem")  # fmt: skip
        run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN=aweb.{DOMAIN}",
            "-keyout", o / "tls.key", "-out", o / "tls.csr")  # fmt: skip
        (o / "san").write_text(f"subjectAltName={names}\n")
        run("openssl", "x509", "-req", "-days", "1", "-in", o / "tls.csr", "-CA", o / "ca.pem", "-CAkey", o / "ca.key",
            "-CAcreateserial", "-extfile", o / "san", "-out", o / "tls.pem")  # fmt: skip
        for path in o.iterdir():
            path.chmod(0o644)
        for name in ("Caddyfile.own", "Caddyfile.people"):
            sites = (self.server / name).read_text()
            (o / name.replace(".own", "")).write_text(
                sites.replace("} {\n", "} {\n\ttls /walk/tls.pem /walk/tls.key\n")
            )

    def person(self, *argv, at="/home/person", check=True, who=PERSON, **kw):
        return run("docker", "exec", "-w", at, who, *argv, check=check, **kw)

    def at_terminal(self, command, at, who=PERSON, rules=(), quiet=None, step=None):
        """COMMAND at a real terminal; its output. With QUIET, a label, only
        the label and the exit status are printed, even on failure."""
        own = f"({quiet})" if quiet else step or "terminal: " + label(command.split())
        WHERE["step"] = own
        say(f"$ ({quiet})" if quiet else f"$ {command}")
        try:
            answer = self._terminal(command, at, who, rules)
        finally:
            # A rule's nested call (a Mailpit read) sets the step; whatever
            # follows this call, it is this call's.
            WHERE["step"] = own
        if quiet:
            say(f"exit {answer['exit']}")
            if answer["exit"] != 0 or answer["error"]:
                WHERE["terminal"] = terminal_outcome(answer)
                raise SystemExit(f"{quiet}: exit {answer['exit']}")
            return answer["stdout"]
        say(json.dumps(answer, indent=1).replace("\\n", "\n"))
        if answer["exit"] != 0 or answer["error"]:
            WHERE["terminal"] = terminal_outcome(answer)
            raise SystemExit(f"{command}: exit {answer['exit']}, {answer['error']}")
        return answer["stdout"]

    def _terminal(self, command, at, who, rules):
        return terminal(
            ["docker", "exec", "-it", "-w", at, who, "bash", "-lc", command],
            [
                *rules,
                Rule(
                    "passphrase",
                    r"(?i)passphrase[^\n]*: ",
                    self.passphrase,
                    repeat=True,
                    secret=True,
                ),
                Rule("yes", r"\[y/N\] ", "y", repeat=True),
            ],
            timeout=180,
        )

    def start_person(self, who=PERSON):
        run(
            "docker", "build", "-q", "-t", IMAGE, "-f", HERE / "person.Dockerfile", HERE
        )
        run(
            "docker", "run", "-d", "--init", "--name", who, "--network", NAME, "--dns", DNS,
            "-v", f"{self.pair}:/pair:ro", "-v", f"{self.out}/ca.pem:/walk/ca.pem:ro",
            "-e", "SSL_CERT_FILE=/walk/ca.pem", "-e", "NODE_EXTRA_CA_CERTS=/walk/ca.pem",
            "-e", f"DBUS_SESSION_BUS_ADDRESS={BUS}", "-e", "XDG_RUNTIME_DIR=/tmp/run",
            "-e", "PATH=/home/person/aweb:/usr/local/bin:/usr/bin:/bin",
            IMAGE, "sleep", "infinity",
        )  # fmt: skip
        self.person(
            "sh",
            "-c",
            "mkdir -m 700 /tmp/run && cd && umask 022 && mkdir acme",
            who=who,
        )
        self.person(
            "dbus-daemon",
            "--session",
            "--fork",
            "--nopidfile",
            f"--address={BUS}",
            who=who,
        )
        run("docker", "exec", "-i", who, "gnome-keyring-daemon", "--unlock", "--components=secrets",
            input=secrets.token_hex(16))  # fmt: skip
        receipt = json.loads((self.pair / "build-receipt.json").read_text())
        self.person("/pair/aweb-release-pair", "install", f"/pair/{receipt['archive']}", "/home/person/aweb",
                    receipt["framework"]["bundle_sha256"], who=who)  # fmt: skip
        self.at_terminal(
            "export PATH=$HOME/aweb:$PATH; aweb version", "/home/person", who=who
        )

    def healthy(self, minutes=5):
        """The guide's step 3, until both services answer."""
        deadline = time.monotonic() + minutes * 60
        urls = re.findall(r"https://\S+", self.block("/health"))
        assert len(urls) == 2, urls
        for url in urls:
            while True:
                answer = self.person("curl", "-sS", "-m", "5", url, check=False)
                if '"status":"ok"' in answer:
                    break
                if time.monotonic() > deadline:
                    raise SystemExit(f"{url} is not healthy")
                time.sleep(3)

    def founder(self, command, quiet=None):
        return self.at_terminal(
            f"export PATH=$HOME/aweb:$PATH; {command}", "/home/person/acme", quiet=quiet,
            step="founder: " + label(command.split()),
        )  # fmt: skip

    def machine_add(self, command):
        """The founder's machine add. The person's computer has no service
        manager, so aweb adds it, says it cannot run in the background, and
        exits 1: that refusal, and only it, is the step done."""
        WHERE["step"] = "founder: " + label(command.split())
        say(f"$ {command}")
        answer = self._terminal(
            f"export PATH=$HOME/aweb:$PATH; {command}", "/home/person/acme", PERSON, ()
        )
        say(json.dumps(answer, indent=1).replace("\\n", "\n"))
        if not added_without_service(answer):
            WHERE["terminal"] = terminal_outcome(answer)
            raise SystemExit(f"{command}: exit {answer['exit']}, {answer['error']}")
        return answer["stdout"]

    def bob(self, command, quiet=None, rules=()):
        return self.at_terminal(
            f"export PATH=$HOME/aweb:$PATH; {command}", "/home/person", who=BOB,
            rules=rules, quiet=quiet, step="bob: " + label(command.split()),
        )  # fmt: skip

    def mailed_code(self, _match, seconds):
        """The newest code the mail check sent Bob, read from Mailpit's API
        through Bob's computer, within the terminal's SECONDS."""
        deadline = time.monotonic() + min(seconds, 90)
        while time.monotonic() < deadline:
            listing = json.loads(
                self.person(
                    "curl",
                    "-sS",
                    "-m",
                    "5",
                    MAILPIT["messages"],
                    who=BOB,
                    check=False,
                    quiet="Mailpit's list of mails",
                )  # fmt: skip
                or "{}"
            )
            mine = [
                m
                for m in listing.get("messages", [])
                if BOB_ADDRESS
                in [a.get("Address", "").lower() for a in m.get("To") or []]
            ]
            if mine:
                try:
                    read = json.loads(self.person(
                        "curl", "-sS", "-m", "5", MAILPIT["message"].replace("{message_id}", mine[0]["ID"]),
                        who=BOB, quiet="the mail check's mail to Bob",
                    ))  # fmt: skip
                except (
                    SystemExit
                ):  # an Exception, so the terminal records it as its error
                    raise RuntimeError(
                        "the mail check's mail to Bob could not be read"
                    ) from None
                found = re.findall(
                    r"^Your code for \S+ is (\d{12})\r?$", read["Text"], re.M
                )
                assert len(found) == 1, "the mail check's mail names no single code"
                return found[0]
            time.sleep(2)
        raise RuntimeError("the mail check sent Bob no code")

    def people(self):
        """The guide's "Give your people IDs": the two services, the people
        domain registered, the founder's own ID there, and Bob invited, given
        his ID by the code mailed to him, joined to the team, mailing."""
        run(
            "docker", "run", "-d", "--name", MAIL, "--network", NAME, "--network-alias", f"mail.{DOMAIN}",
            "-v", f"{self.out}:/walk:ro", MAILPIT_IMAGE, "--smtp", "0.0.0.0:587",
            "--smtp-tls-cert", "/walk/tls.pem", "--smtp-tls-key", "/walk/tls.key",
            "--smtp-require-starttls", "--smtp-auth-accept-any",
        )  # fmt: skip
        self.guide("cat >> .env")
        guided = re.findall(
            r"^COMPOSE_FILE=(.*)$", (self.server / ".env").read_text(), re.M
        )
        assert guided == [
            "docker-compose.yml:docker-compose.own.yml:docker-compose.people.yml"
        ], guided
        self.with_people()
        self.guide(
            "printf '%s' 'YOUR-MAIL-USERNAME'",
            quiet="the guide's mail account files, with a password",
            **{
                "YOUR-MAIL-USERNAME": "ids",
                "YOUR-MAIL-PASSWORD": secrets.token_hex(12),
            },
        )
        self.guide("mailbox-verifier init")
        made = self.guide("run --rm -T key-holder init --organisation")
        key = re.search(r'"did_key":"(did:key:z[1-9A-HJ-NP-Za-km-z]+)"', made)
        assert key, made
        [record] = re.findall(
            r"```\n(awid=v1; controller=THE-KEY;[^\n]*)\n```",
            GUIDES["own-servers-install.md"],
        )
        record = record.replace("THE-KEY", key[1])
        assert f"registry=https://registry.{DOMAIN}" in record, record
        self.names(self.org_record, f"--txt-record=_awid.{PEOPLE},{record}")
        self.guide('"operation":"namespace_register"', **{"THE-KEY": key[1]})
        self.guide("docker compose ps key-holder")
        states = self.compose(
            "ps",
            "--format",
            "{{.Service}} {{.State}}",
            "key-holder",
            "mailbox-verifier",
        )
        assert (
            "key-holder running" in states and "mailbox-verifier running" in states
        ), states

        prepared = self.founder(block("aweb id human init --domain").strip())
        me, my_key = (
            re.search(r"Human:\s+(did:aw:\S+)", prepared),
            re.search(r"Key:\s+(did:key:\S+)", prepared),
        )
        assert me and my_key, prepared
        self.guide("issue-person", **{"YOUR-ID": me[1], "YOUR-KEY": my_key[1]})
        run("docker", "exec", "-i", "-w", "/home/person", PERSON, "sh", "-c", "cat > acme/issued.json",
            input=(self.server / "issued.json").read_text())  # fmt: skip
        self.founder(
            block("aweb id human register issued.json")
            .strip()
            .replace("YOUR-ID", me[1])
        )
        invited = self.founder(
            block("aweb id invite").strip().replace("YOUR-ID", me[1]),
            quiet="aweb id invite, which prints the invitation",
        )
        invitation = re.search(r"aw_id_invite_v1_[A-Za-z0-9_-]+", invited)
        assert invitation, "aweb id invite printed no invitation"

        section("Bob, on his own computer")
        self.start_person(BOB)
        enrolled = self.bob(
            block("aweb id enroll").strip(),
            quiet="aweb id enroll, with the invitation and the mailed code",
            rules=[
                Rule("paste", r"Paste the invitation you were sent: ", invitation[0], redact=True),
                # The code is typed by Bob and read with echo on (id_enroll.go ReadCode,
                # awid.TerminalTextPrompt): kept only as its mark, never a secret
                # (mailbox_case.py's code rule; mailbox-verifier/README.md: bound to
                # Bob's key, single use, 15 minutes, 5 tries).
                Rule("code", r"Enter the 12-digit code \S+ mailed to \S+; [^\n]*: ", self.mailed_code,
                     redact=True),
            ],
        )  # fmt: skip
        # Enrolling selects nobody: Bob's ID is the one enroll registered, and
        # he names it in every command after (the guide).
        registered = re.search(
            rf"^Registered your ID (did:aw:\S+) under {re.escape(PEOPLE)} with your own key",
            enrolled, re.M,
        )  # fmt: skip
        assert registered, "aweb id enroll did not register Bob's ID"
        bob = registered[1]
        [form] = re.findall(
            r"```\n(HIS-ID --human-domain [^\n]*)\n```",
            GUIDES["own-servers-install.md"],
        )
        line = [form.replace("HIS-ID", bob)]
        joining = self.founder(
            block("aweb team invite BOBS-LINE", "own-domain-install.md").strip().replace("BOBS-LINE", line[0]),
            quiet="aweb team invite, which prints the invitation",
        )  # fmt: skip
        invited_into = re.search(
            rf"^Invited {re.escape(bob)} \(did:key:\S+, issued by {re.escape(PEOPLE)}\) into (\S+) as bob\.\r?$",
            joining, re.M,
        )  # fmt: skip
        team_invitation = re.search(r"aweb_team_invitation_v1_[A-Za-z0-9_-]+", joining)
        assert invited_into and team_invitation, (
            "aweb team invite named no team for Bob, or no invitation"
        )
        team = invited_into[1]
        certificate = re.search(r"^Certificate: (\S+)\r?$", joining, re.M)
        assert certificate, "aweb team invite printed no certificate for Bob"
        # The guide's join, with the invitation from a file and the answer to one.
        assert block("aweb team join --human").split() == [
            "cd", "~", "aweb", "team", "join", "--human", "HIS-ID", "--human-domain", PEOPLE,
        ]  # fmt: skip
        # The invitation goes in on stdin from a file and the answer out to
        # another, so neither passes through the terminal's output.
        run("docker", "exec", "-i", "-w", "/home/person", BOB, "sh", "-c", "umask 077; cat > team.invitation",
            input=team_invitation[0] + "\n", quiet="the team invitation, to Bob's computer")  # fmt: skip
        self.bob(
            f"aweb team join --human {bob} --human-domain {PEOPLE} --json < team.invitation > join.json",
            quiet="aweb team join",
        )
        joined = json.loads(
            self.person("cat", "join.json", who=BOB, quiet="Bob's join answer")
        )
        expected = {
            "status": "joined",
            "team_id": team,
            "member_did_aw": bob,
            "member_domain": PEOPLE,
            "membership": "active",
            "connected": True,
        }
        got = {name: joined.get(name) for name in expected}
        assert got == expected, f"Bob's join answered {got}"
        self.founder(
            f"aweb mail send --team {team} --to bob --subject Welcome --body 'From the founder'"
        )
        inbox = self.bob(
            f"aweb mail inbox --human {bob} --human-domain {PEOPLE} --team {team} --json"
        )
        sender = re.search(r'"from_alias":\s*"([^"]+)"', inbox)
        assert sender and "From the founder" in inbox, inbox
        self.bob(
            f"aweb mail send --human {bob} --human-domain {PEOPLE} --team {team} "
            f"--to {sender[1]} --subject Thanks --body 'From Bob'"
        )
        assert "From Bob" in self.founder(f"aweb mail inbox --team {team}")
        self.guide("tar key-holder -C /var/lib/aweb-key-holder -cf - state")
        assert (self.server / "key-holder.tar").stat().st_size > 0
        # The guide's restore, then its replacement of a lost key: a new key
        # in the domain's TXT record, made the domain's by recover.
        self.guide("-xf - < key-holder.tar")
        made = self.guide("--entrypoint mv key-holder")
        new = re.search(r'"did_key":"(did:key:z[1-9A-HJ-NP-Za-km-z]+)"', made)
        assert new and new[1] != key[1], made
        self.names(
            self.org_record,
            f"--txt-record=_awid.{PEOPLE},{record.replace(key[1], new[1])}",
        )
        recovered = self.guide("recover --organisation")
        assert '"operation":"namespace_reset"' in recovered and new[1] in recovered, (
            recovered
        )
        # Bob's old ID still holds "bob" in the team; the guide removes it.
        removed = self.founder(
            block("aweb id team remove-member").strip().replace("CERT", certificate[1])
        )
        assert certificate[1] in removed, removed

    def walk(self):
        self.certificates()
        run("docker", "network", "create", "--subnet", SUBNET, NAME)
        self.names()
        section("2. Start the services")
        self.guide("cat > .env")
        self.guide("docker compose up --build -d")
        self.start_person()
        section("3. Check them")
        self.healthy()
        section("4. Make your organization")
        prepared = self.founder(self.block("org prepare").strip())
        value = re.search(r"awid=v1;[^\n\"]*", prepared)
        assert value and f"registry=https://registry.{DOMAIN}" in value[0], prepared
        self.org_record = f"--txt-record=_awid.{DOMAIN},{value[0].strip()}"
        self.names(self.org_record)
        self.founder(self.block("--service").strip())
        self.machine_add(self.block("machine add", "own-domain-install.md").strip())
        self.founder("aweb who")
        self.founder("aweb mail inbox")
        if self.start:
            self.upgrade()
        section("A restart, as when the machine restarts")
        key = self.compose(
            "exec", "-T", "awid", "sha256sum", "/run/registry-key/standing.pem"
        )
        self.own_mounts()  # a down without -v leaves anonymous volumes behind
        self.compose("down")
        self.compose("up", "-d")
        self.healthy()
        assert (
            self.compose(
                "exec", "-T", "awid", "sha256sum", "/run/registry-key/standing.pem"
            )
            == key
        )
        self.founder("aweb mail inbox")
        section("Keep a copy of the server")
        self.guide("pg_dump")
        dump = (self.server / COPY / "aweb.sql").read_text()
        assert DOMAIN in dump and "CREATE SCHEMA awid" in dump, (
            "the dump lacks the organization"
        )
        assert "PRIVATE KEY" in (self.server / COPY / "standing.pem").read_text()
        section("If you lose the server")
        self.own_mounts()
        self.compose("down", "-v")
        self.at_copys_version()
        restoring = self.block("registry-key -c")
        assert restoring.startswith(TO_COPYS_VERSION), restoring
        run("bash", "-euc", restoring.removeprefix(TO_COPYS_VERSION), cwd=self.server,
            env=self.env, step="guide block: put the copy back")  # fmt: skip
        self.healthy()
        restored = self.compose(
            "exec", "-T", "awid", "sha256sum", "/run/registry-key/standing.pem"
        )
        assert restored == key, "the registry's key is not the one restored"
        self.founder("aweb who")
        self.founder("aweb mail inbox")
        section("Give your people IDs")
        self.people()
        say("\nWALKED")

    def registry_key(self):
        return self.compose(
            "exec", "-T", "awid", "sha256sum", "/run/registry-key/standing.pem"
        )

    def database(self):
        """What a version changes in the database: its schema, and the
        migrations every module has applied, read in the running version."""
        schema = self.compose(
            "exec", "-T", "postgres", "pg_dump", "-h", "127.0.0.1", "-U", "aweb",
            "--schema-only", "aweb",
        )  # fmt: skip
        # pg_dump's \restrict lines carry a fresh random key on every dump.
        schema = "\n".join(
            line for line in schema.splitlines()
            if not line.startswith(("\\restrict", "\\unrestrict"))
        )  # fmt: skip
        psql = ("exec", "-T", "postgres", "psql", "-At", "-h", "127.0.0.1", "-U", "aweb", "aweb", "-c")  # fmt: skip
        tables = self.compose(*psql, "select table_schema from information_schema.tables"
                              " where table_name = 'schema_migrations' order by 1").split()  # fmt: skip
        assert tables, "no module has a migrations table"
        applied = [
            self.compose(*psql, f'select module_name, filename from "{t}".schema_migrations order by 1, 2')
            for t in tables
        ]  # fmt: skip
        return schema, tables, applied

    def move(self, root):
        """What `git checkout` does to a server's directory, done by moving to
        ROOT's: the settings and copies come along, the volumes stay. ROOT's
        server directory is the walk's from before the first write, so a move
        that stops part way is cleaned up too."""
        self.servers.add(root / "server")
        for name in KEPT:
            here, there = self.server / name, root / "server" / name
            if here.is_dir():
                shutil.rmtree(there, ignore_errors=True)
                there.mkdir(mode=0o700)
                for file in here.iterdir():
                    copy_private(file, there / file.name)
                there.chmod(here.stat().st_mode & 0o777)
            elif here.exists():
                copy_private(here, there)
        self.at(root)

    def at_copys_version(self):
        """What `git checkout "$(cat copy/version)"` would do, read without doing
        it: the copy's `version` must name the commit this directory is at.
        On a tagged commit it is the own-servers-v tag, whatever other tags
        the commit carries."""
        named = (self.server / COPY / "version").read_text().strip()
        assert named, "the copy names no version"

        def commit(rev):
            return run("git", "-C", self.root, "rev-parse", "--verify", f"{rev}^{{commit}}").strip()  # fmt: skip

        assert commit(named) == commit("HEAD"), f"the copy's version is {named}"

    def identity(self):
        """The IDs `aweb who` names; its other words are the terminal's."""
        ids = sorted(set(re.findall(r"did:aw:[A-Za-z0-9]+", self.founder("aweb who"))))
        assert ids, "aweb who names no ID"
        return ids

    def forward(self, new):
        """This checkout's "Later: a new version", against the version the
        server runs: the copy, the move, the checks."""
        self.guide("pg_dump", texts=new)
        assert DOMAIN in (self.server / COPY / "aweb.sql").read_text(), (
            "the copy lacks the organization"
        )
        self.at_copys_version()
        moving = self.block("git checkout NEW-TAG", texts=new)
        assert moving == FORWARD, moving
        self.move(ROOT)
        run("bash", "-euc", FORWARD.split("\n", 1)[1], cwd=self.server, env=self.env,
            step="guide block: start the new version")  # fmt: skip
        self.healthy()
        assert "Member standing's clock is trusted" in self.compose("logs", "aweb")
        self.founder("aweb mail inbox")

    def upgrade(self):
        """From the start version to this checkout, back, and forward again."""
        new, start = guides(ROOT), self.root
        key, who, before = self.registry_key(), self.identity(), self.database()
        section("Later: a new version")
        self.forward(new)
        assert self.registry_key() == key
        assert self.identity() == who
        upgraded = self.database()
        section("If the new version does not work")
        back = self.block("dropdb", texts=new)
        lead = CHECK_COPY + BACK_STOP + TO_COPYS_VERSION
        assert back.startswith(lead), back
        run("bash", "-euc", (CHECK_COPY + BACK_STOP).removesuffix(" &&\n"), cwd=self.server,
            env=self.env, step="guide block: check the copy, stop the new version")  # fmt: skip
        self.move(start)
        self.at_copys_version()
        run("bash", "-euc", back.removeprefix(lead), cwd=self.server,
            env=self.env, step="guide block: back to the old version")  # fmt: skip
        self.healthy()
        assert self.database() == before, (
            "going back did not bring back the old database"
        )
        assert self.registry_key() == key
        assert self.identity() == who
        self.founder("aweb mail inbox")
        section("Later: a new version, again")
        self.forward(new)
        assert self.database() == upgraded, "the second move did not repeat the first"

    def remove(self):
        """Tear the walk down: every step is tried whatever the one before it
        did, and no step depends on the log or OUT being writable. The first
        step that failed is raised once all have been tried."""
        failures = []

        def attempt(step):
            try:
                step()
            except Exception as failed:
                failures.append(failed)
                note(f"teardown step failed: {type(failed).__name__}")

        def docker(*argv):
            note("+ docker " + " ".join(argv))
            subprocess.run(["docker", *argv], cwd=self.server, env=self.env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # fmt: skip

        def services_log():
            logs = subprocess.run(
                ["docker", "compose", "logs", "--no-color"], cwd=self.server, env=self.env,
                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            )  # fmt: skip
            (self.out / "services.log").write_text(logs.stdout)

        inventoried = []  # set once the teardown's inventory is read
        attempt(lambda: inventoried.append(self.own_mounts()))
        attempt(services_log)
        attempt(lambda: docker("compose", "down", "-v"))
        attempt(lambda: docker("rm", "-f", "-v", PERSON, BOB, MAIL, RESOLVER))
        attempt(lambda: docker("network", "rm", NAME))
        attempt(self.remove_owned_volumes)
        self.remove_generated(attempt)
        attempt(lambda: self.gone(bool(inventoried)))
        if failures:
            raise failures[0]

    def remove_generated(self, attempt):
        """Remove what the walk wrote in each server directory it used: the
        settings, the copies and their generations. main refused to start if
        any of them was already there, so all of them are the walk's."""
        for server in self.servers:
            for name in GENERATED:
                path = server / name
                if path.is_dir() and not path.is_symlink():
                    attempt(lambda path=path: shutil.rmtree(path))
                else:
                    attempt(lambda path=path: path.unlink(missing_ok=True))

    def walk_containers(self):
        """The ids of the walk's containers, its four by exact name and every
        one of its compose project, or None when Docker cannot be read."""
        ids = set()
        for scope in ([f"--filter=name=^{n}$" for n in (PERSON, BOB, MAIL, RESOLVER)],
                      [f"--filter=label=com.docker.compose.project={NAME}"]):  # fmt: skip
            read = docker_read("ps", "-a", "-q", "--no-trunc", *scope)
            if read is None:
                return None
            ids.update(read)
        return ids

    def mounted_volumes(self):
        """Before removal: every volume the walk's containers mount, named or
        anonymous, by its exact name. Absent containers mount nothing; a read
        that fails leaves the inventory, and so the cleanup, unverified."""
        ids = self.walk_containers()
        if ids is None:
            raise RuntimeError("the walk's volumes cannot be inventoried")
        if not ids:
            return set()
        names = docker_read("inspect", "--format",
                            '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}', *sorted(ids))  # fmt: skip
        if names is None:
            raise RuntimeError("the walk's volumes cannot be inventoried")
        return set(names)

    def own_mounts(self):
        """Add the volumes the walk's containers mount now to those it owns."""
        self.owned_volumes |= self.mounted_volumes()
        return True

    def remove_owned_volumes(self):
        """Remove the owned volumes nothing removed: an image's anonymous
        volume left by a compose down without -v, as the walk's restart does.
        Only volumes a walk container mounted are touched."""
        listed = docker_read("volume", "ls", "-q")
        if listed is None:
            raise RuntimeError("Docker's volumes cannot be listed")
        left = sorted(self.owned_volumes & set(listed))
        if left:
            note(f"+ docker volume rm ({len(left)} the walk's containers mounted)")
            subprocess.run(["docker", "volume", "rm", *left], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)  # fmt: skip

    def gone(self, inventoried):
        """Read back that the walk's containers (its four, and its compose
        project's), its network, its project's volumes and every volume its
        containers mounted are absent. Removal exits nonzero for what was
        already gone, so its exit status says nothing; this says what
        remains, by kind only. No teardown inventory leaves it unverified."""
        remaining = [] if inventoried else ["volume inventory"]
        if self.walk_containers() != set():
            remaining.append("containers")
        if docker_read("network", "ls", "-q", f"--filter=name=^{NAME}$") != []:
            remaining.append("network")
        labelled = docker_read(
            "volume", "ls", "-q", f"--filter=label=com.docker.compose.project={NAME}"
        )
        listed = docker_read("volume", "ls", "-q")
        if labelled != [] or listed is None or set(listed) & self.owned_volumes:
            remaining.append("volumes")
        if remaining:
            raise RuntimeError(
                "walk resources remain or cannot be read: " + ", ".join(remaining)
            )


def start_tree(ref, out):
    """A clone of this checkout at REF in OUT/start, as `git clone -b REF`
    gives a server: a git tree, so the guide's git commands run in it. The
    checkout's own git state is not touched."""
    tree = out / "start"
    subprocess.run(
        ["git", "clone", "-q", "--shared", "--no-checkout", ROOT, tree], check=True
    )
    subprocess.run(["git", "-C", tree, "checkout", "-q", "--detach", ref], check=True)
    return tree


def main():
    argv, ref = sys.argv[1:], None
    if len(argv) == 4 and argv[2] == "--from":
        argv, ref = argv[:2], argv[3]
    if len(argv) != 2:
        raise SystemExit(__doc__)
    pair, out = (Path(a).resolve() for a in argv)
    found = leftovers(ROOT / "server")
    if found:
        raise SystemExit(
            f"server/ already holds {', '.join(found)}: the walk writes and removes its own, "
            "so move them out of server/ first"
        )
    out.mkdir()
    walk = Walk(pair, out, start_tree(ref, out) if ref else None)
    try:
        walk.walk()
    except BaseException as failed:
        screened(out, failed, "walk")
        try:
            walk.remove()
        except BaseException as cleanup:  # the walk's failure is the one kept
            note(f"cleanup also failed: {type(cleanup).__name__}")
        raise
    try:
        walk.remove()
    except BaseException as failed:
        screened(out, failed, "cleanup")
        raise


if __name__ == "__main__":
    main()
