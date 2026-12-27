#!/usr/bin/env python3
"""Walk docs/own-servers-install.md: its commands, read from the guide itself.

    walk.py PAIR OUT

PAIR is a directory scripts/build-aweb-dev-pair.sh made for this machine's
architecture; OUT, which must not exist, gets the test CA and the services'
logs. It needs Docker, openssl, ports 80 and 443, and the checkout's server/.env
absent. It removes what it made.

The services are this checkout's, built as the guide says. The person is a
container with aweb installed. What differs from a real server: the domain is
own.test, served by a DNS container; a test CA signs the certificate; and
everything is one Docker network. It stops before `aweb spawn`, which needs a
signed-in Claude Code.
"""

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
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
GUIDES = {
    name: (ROOT / "docs" / name)
    .read_text()
    .replace("acme.com", DOMAIN)
    .replace("smtp.example.net", f"mail.{DOMAIN}")
    for name in ("own-servers-install.md", "own-domain-install.md")
}
# The people's IDs (the guide's "Give your people IDs"): Bob's own computer,
# and the company's mail relay, Mailpit with the walk's certificate.
BOB, MAIL = f"{NAME}-bob", f"{NAME}-mail"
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
# The last line of every answer of an add that added the machine.
MACHINE_ID = re.compile(
    r"\nDetail: this machine's ID is (did:aw:[1-9A-HJ-NP-Za-km-z]+)\n$"
)


def added_without_service(answer):
    """The machine's ID, when a terminal ANSWER is machine add's refusal on a
    machine without a service manager, and nothing else: exit 1, no terminal
    error, and the complete refusal as the output's last block, starting at a
    line (what comes before it is the confirmation dialogue), with the ID as
    its last line. None for any other answer."""
    if answer["exit"] != 1 or answer["error"]:
        return None
    out = (answer.get("stdout") or "").replace("\r\n", "\n").rstrip() + "\n"
    named = MACHINE_ID.search(out)
    if not named:
        return None
    out = out[: named.start()]
    if any(
        out == refusal or out.endswith("\n" + refusal)
        for refusal in ADDED_WITHOUT_SERVICE
    ):
        return named[1]
    return None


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


def block(containing, guide="own-servers-install.md"):
    """The guide's one command block that contains a text, or is exactly it.
    A command the guide gives twice, word for word, is one block."""
    blocks = list(dict.fromkeys(re.findall(r"```sh\n(.*?)```", GUIDES[guide], re.S)))
    found = [b for b in blocks if b == containing + "\n"] or [
        b for b in blocks if containing in b
    ]
    assert len(found) == 1, (containing, found)
    return found[0]


class Walk:
    # What docker exec needs to run as the person, when their computer's own
    # user is another.
    AS_PERSON = ()

    def __init__(self, pair, out):
        self.pair, self.out = pair, out
        self.server = ROOT / "server"
        self.passphrase = secrets.token_hex(16)
        # The volumes the walk's containers mounted, gathered before each
        # compose down and at teardown: what the walk removes and reads back.
        self.owned_volumes = set()
        # The copies of the server that were there before the walk made its own.
        self.earlier_copies = None
        # The environment's COMPOSE_FILE replaces the .env file's, so it repeats it.
        self.env = {
            **os.environ,
            "COMPOSE_PROJECT_NAME": NAME,
            "COMPOSE_FILE": f"docker-compose.yml:docker-compose.own.yml:{HERE}/docker-compose.walk.yml",
            "WALK_DIR": str(out),
            "WALK_DNS": DNS,
        }

    def guide(self, containing, quiet=None, **values):
        """Run one of the guide's blocks on the server, as it is written, with
        its placeholders (YOUR-ID, THE-KEY and the like) given VALUES."""
        text = block(containing)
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
        return run(
            "docker", "exec", *self.AS_PERSON, "-w", at, who, *argv, check=check, **kw
        )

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
            [
                "docker",
                "exec",
                "-it",
                *self.AS_PERSON,
                "-w",
                at,
                who,
                "bash",
                "-lc",
                command,
            ],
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
        self.install_aweb(who)

    def stand_in(self, harness, script, who=PERSON):
        """SCRIPT as HARNESS, where installing one for the whole computer puts
        it: an agent's session has the PATH of a login, not of a terminal."""
        run("docker", "exec", "-i", "-u", "root", who, "sh", "-c",
            f"cat > /usr/local/bin/{harness} && chmod 755 /usr/local/bin/{harness}",
            input=script, step=f"the stand-in for {harness}")  # fmt: skip

    def install_aweb(self, who):
        receipt = json.loads((self.pair / "build-receipt.json").read_text())
        self.person("/pair/aweb-release-pair", "install", f"/pair/{receipt['archive']}", "/home/person/aweb",
                    receipt["framework"]["bundle_sha256"], who=who)  # fmt: skip
        self.at_terminal(
            "export PATH=$HOME/aweb:$PATH; aweb version", "/home/person", who=who
        )

    def healthy(self, minutes=5):
        """The guide's step 3, until both services answer."""
        deadline = time.monotonic() + minutes * 60
        urls = re.findall(r"https://\S+", block("/health"))
        assert len(urls) == 2, urls
        for url in urls:
            while True:
                answer = self.person("curl", "-sS", "-m", "5", url, check=False)
                if '"status":"ok"' in answer:
                    break
                if time.monotonic() > deadline:
                    raise SystemExit(f"{url} is not healthy")
                time.sleep(3)

    def vouches(self):
        """The guide's step 3, for members: the server trusts its clock, or
        it refuses their mail (the machine that runs the walk needs time sync)."""
        said = self.guide("Member standing's clock")
        assert "clock is trusted" in said, said

    def founder(self, command, quiet=None):
        return self.at_terminal(
            f"export PATH=$HOME/aweb:$PATH; {command}", "/home/person/acme", quiet=quiet,
            step="founder: " + label(command.split()),
        )  # fmt: skip

    def own_organization(self, typed):
        """The own-servers guide's step 4, "Make your organization", by the
        person's own commands, which TYPED runs at their terminal."""
        guide = "own-servers-install.md"
        prepared = typed(
            block(f"aweb org prepare {DOMAIN} --registry https://registry.{DOMAIN}", guide).strip()
        )  # fmt: skip
        value = re.search(r"awid=v1;[^\n\"]*", prepared)
        assert value, prepared
        self.names(f"--txt-record=_awid.{DOMAIN},{value[0].strip()}")
        typed(
            block(f"aweb org create --root-domain {DOMAIN} acme --service https://aweb.{DOMAIN}", guide).strip()
        )  # fmt: skip

    def machine_add(self, command, who=PERSON):
        """The founder's machine add; the machine's ID. The person's computer
        has no service manager, so aweb adds it, says it cannot run in the
        background, and exits 1: that refusal, and only it, is the step done."""
        WHERE["step"] = "founder: " + label(command.split())
        say(f"$ {command}")
        answer = self._terminal(
            f"export PATH=$HOME/aweb:$PATH; {command}", "/home/person/acme", who, ()
        )
        say(json.dumps(answer, indent=1).replace("\\n", "\n"))
        machine = added_without_service(answer)
        if not machine:
            WHERE["terminal"] = terminal_outcome(answer)
            raise SystemExit(f"{command}: exit {answer['exit']}, {answer['error']}")
        return machine

    def wake_running(self, who=PERSON):
        """The founder's background service, which lets an invited person into
        the team. Her computer has no service manager, so it is the command
        that machine add told her to leave running."""
        command = 'aweb wake run --framework-node "$(command -v node)"'
        WHERE["step"] = "founder: aweb wake run"
        say(f"$ {command}")
        run(
            "docker", "exec", "-d", "-w", "/home/person", who, "sh", "-c",
            f"export PATH=$HOME/aweb:$PATH; exec {command} > wake.log 2>&1",
        )  # fmt: skip
        deadline = time.monotonic() + 60
        while True:
            log = self.person("cat", "wake.log", check=False, who=who)
            if f"key holder: holds main:{DOMAIN}" in log:
                return
            if time.monotonic() > deadline:
                raise SystemExit(
                    f"the founder's wake service holds no team's key: {log}"
                )
            time.sleep(1)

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

    def people_services(self):
        """The guide's "Give your people IDs", to its services started: the
        mail relay, the settings, the mail check's key and the organization's
        key in the key holder. Returns that key."""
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
        self.guide('echo "VERIFIER_KEY=')
        made = self.guide("run --rm -T key-holder init --organisation")
        key = re.search(r'"did_key":"(did:key:z[1-9A-HJ-NP-Za-km-z]+)"', made)
        assert key, made
        self.guide("docker compose ps key-holder")
        self.people_running()
        return key[1]

    def people_running(self, minutes=2):
        """Both services show running, as the guide says they must."""
        deadline = time.monotonic() + minutes * 60
        while True:
            states = self.compose(
                "ps",
                "--format",
                "{{.Service}} {{.State}}",
                "key-holder",
                "mailbox-verifier",
            )
            if "key-holder running" in states and "mailbox-verifier running" in states:
                return
            if time.monotonic() > deadline:
                raise SystemExit(f"the people's services are not running: {states}")
            time.sleep(3)

    def found(self, key):
        """The guide's "Make your organization" through the key holder: the
        founder prepares, the DNS record names the holder's KEY, the operator
        names the founder, and the founder's create asks the holder for the
        rest. Returns the founder's ID."""
        prepared = self.founder(block("--holder").strip().splitlines()[-1])
        value = re.search(r"awid=v1;[^\n\"]*", prepared)
        assert (
            value
            and f"controller={key};" in value[0]
            and f"registry=https://registry.{DOMAIN}" in value[0]
        ), prepared
        named = re.search(
            r"found --person (did:aw:\S+) --identity-key (did:key:\S+)", prepared
        )
        assert named, prepared
        self.names(f"--txt-record=_awid.{DOMAIN},{value[0].strip()}")
        self.guide("found --person", **{"YOUR-ID": named[1], "YOUR-KEY": named[2]})
        self.founder(block("--service").strip())
        return named[1]

    def invite_bob(self, me):
        """The guide's "Invite someone" and "Remove someone": Bob invited by
        the founder ME into main, given his ID by the code mailed to him and
        let into the team by the founder's computer, mailing; then removed
        from the team and his ID ended."""
        invited = self.founder(
            block("aweb id invite").strip().replace("YOUR-ID", me),
            quiet="aweb id invite, which prints the invitation",
        )
        invitation = re.search(r"aw_id_invite_v1_[A-Za-z0-9_-]+", invited)
        assert invitation, "aweb id invite printed no invitation"
        shows = re.search(
            r"^  (aweb id invite show \S+ --issuer [^\r\n]+)\r?$", invited, re.M
        )
        assert shows, "aweb id invite printed no command that shows the invitation"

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
            rf"^Registered your ID (did:aw:\S+) under {re.escape(DOMAIN)} with your own key",
            enrolled, re.M,
        )  # fmt: skip
        assert registered, "aweb id enroll did not register Bob's ID"
        assert f"Your address is {DOMAIN}/bob." in enrolled, (
            "aweb id enroll did not give Bob his address"
        )
        bob = registered[1]
        team = f"main:{DOMAIN}"
        assert f"You are in {team}, and connected." in enrolled, (
            "aweb id enroll did not end with Bob in the team"
        )
        shown = self.founder(shows[1])
        certificate = re.search(r"^Certificate: (\S+)\r?$", shown, re.M)
        assert certificate and f"admitted them to {team} as {DOMAIN}/bob." in shown, (
            shown
        )
        self.founder(
            f"aweb mail send --team {team} --to bob --subject Welcome --body 'From the founder'"
        )
        inbox = self.bob(
            f"aweb mail inbox --human {bob} --human-domain {DOMAIN} --team {team} --json"
        )
        sender = re.search(r'"from_alias":\s*"([^"]+)"', inbox)
        assert sender and "From the founder" in inbox, inbox
        self.bob(
            f"aweb mail send --human {bob} --human-domain {DOMAIN} --team {team} "
            f"--to {sender[1]} --subject Thanks --body 'From Bob'"
        )
        assert "From Bob" in self.founder(f"aweb mail inbox --team {team}")
        section("Remove someone")
        removed = self.founder(
            block("aweb id team remove-member").strip().replace("CERT", certificate[1])
        )
        assert certificate[1] in removed, removed
        ended = self.guide("revoke-person", **{"THEIR-ID": bob})
        assert '"operation":"id_revoke"' in ended and bob in ended, ended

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
        section("Give your people IDs, in place of step 4")
        me = self.found(self.people_services())
        self.machine_add(block("machine add", "own-domain-install.md").strip())
        self.founder("aweb who")
        self.founder("aweb mail inbox")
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
        self.earlier_copies = set(self.server.glob("copy[-.]*"))
        self.guide("pg_dump")
        [copy] = self.copies()
        dump = (copy / "aweb.sql").read_text()
        assert DOMAIN in dump and "CREATE SCHEMA awid" in dump, (
            "the dump lacks the organization"
        )
        assert "PRIVATE KEY" in (copy / "standing.pem").read_text()
        self.guide("tar key-holder -C /var/lib/aweb-key-holder -cf - state")
        assert (self.server / "key-holder.tar").stat().st_size > 0
        section("If you lose the server")
        self.own_mounts()
        self.compose("down", "-v")
        put_back = {"copy-20261227-101500": copy.name}
        self.guide("registry-key -c", **put_back)
        # The key holder's copy back, and a new key for the mail check.
        self.guide("-xf - < key-holder.tar")
        self.guide('sed -i "s|^VERIFIER_KEY=')
        self.people_running()
        self.healthy()
        restored = self.compose(
            "exec", "-T", "awid", "sha256sum", "/run/registry-key/standing.pem"
        )
        assert restored == key, "the registry's key is not the one restored"
        self.founder("aweb who")
        self.founder("aweb mail inbox")
        section("Later: a new version, and the way back")
        self.guide("RENAME TO aweb_new", **put_back)
        self.healthy()
        self.founder("aweb who")
        self.founder("aweb mail inbox")
        section("Invite someone")
        self.wake_running()
        self.invite_bob(me)
        say("\nWALKED")

    def copies(self):
        """The copies that this walk made, a half one too."""
        if self.earlier_copies is None:
            return []
        return sorted(set(self.server.glob("copy[-.]*")) - self.earlier_copies)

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
        for name in (
            ".env",
            "smtp-username",
            "smtp-password",
            "issued.json",
            "key-holder.tar",
        ):
            attempt(lambda name=name: (self.server / name).unlink(missing_ok=True))
        for copy in self.copies():
            attempt(lambda copy=copy: shutil.rmtree(copy))
        attempt(lambda: self.gone(bool(inventoried)))
        if failures:
            raise failures[0]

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


def main(kind=Walk):
    pair, out = (Path(a).resolve() for a in sys.argv[1:])
    if (ROOT / "server" / ".env").exists():
        raise SystemExit("server/.env exists: the walk writes its own")
    out.mkdir()
    walk = kind(pair, out)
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
