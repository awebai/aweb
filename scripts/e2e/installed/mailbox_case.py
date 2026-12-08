"""Case m (aweb-adzj.15): Bob's self-hosted verified-email enrolment, installed, in a founder world with case m's
services (founder_world.py FOUNDER_SERVICES): the key holder and the mailbox verifier, run from the candidate's
source as the operator's own processes, and Mailpit, which receives the verifier's actual SMTP mail.

Every argv, prompt and answer shape here is Registry Proof's (ce0f38cc, read from source at aweb 90dab1b3), and
the judges are written from those shapes, never from our own output. DNS is the only mock.

D is the services' namespace, H the holder's origin, B the verifier's base URL (with a path prefix, which the front
passes unchanged), R the world's registry. Each person is in the person role (the reviewed E5 person image, Secret
Service keychain), at a real terminal driven by mailbox/dialogue.py. Each refusal has its own recipient, invitation
and HOME, so nothing carries between them.

Left out, as Registry Proof and the coordinator settled: a statement for another request (only a client other than
ours could make one; covered at component level by id_enroll_test.go:301-336 and key-holder's own tests).
"""

import hashlib
import json
import os
import re
import secrets
import stat
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dialogue  # noqa: E402

D = "alice-org.test"
NAMESPACES = ["awebai.org", D]
H = f"https://holder.{D}"
B = f"https://verify.{D}/mailbox"
MAIL_FROM = f"verify@{D}"
SUBJECT = "Your verification code"
DID_KEY = re.compile(r"^did:key:z[1-9A-HJ-NP-Za-km-z]+$")
DID_AW = re.compile(r"^did:aw:[1-9A-HJ-NP-Za-km-z]+$")
# Operator processes, in the operator image (mailbox/build-operator.sh): each project's own environment, synced
# from the candidate's lock when the image was built, run by its entry point. They run as the host user that owns
# their private 0700 state directories, so no uv cache (the image user's) is written.
HOLDER = ["/src/key-holder/.venv/bin/aweb-key-holder"]
VERIFIER = ["/src/mailbox-verifier/.venv/bin/aweb-mailbox-verifier"]
HOLDER_PORT, VERIFIER_PORT = 8081, 8090

INVITATION_KEYS = {
    "status",
    "invitation",
    "issuer",
    "invitation_id",
    "domain",
    "recipient",
    "policy",
    "verifier",
    "expires_at",
}
# id_enroll.go:66-78: the pending answer (:190-191, :216-217) has every field but the registration's two, and
# waiting_for; the registered answer has no waiting_for.
PENDING_KEYS = {
    "status",
    "waiting_for",
    "id",
    "did_key",
    "fingerprint",
    "domain",
    "issuer",
    "invitation_id",
    "request_id",
}
ENROLLED_KEYS = {
    "status",
    "id",
    "did_key",
    "fingerprint",
    "domain",
    "issuer",
    "invitation_id",
    "request_id",
    "registration",
    "registered_at",
}
PASTE = r"Paste the invitation you were sent: "
CHOOSE = r"Choose a passphrase for your human key (did:aw:[1-9A-HJ-NP-Za-km-z]+) \(at least \d+ characters\): "
REPEAT = r"Type the passphrase again: "
UNLOCK = r"Passphrase for that human key: "
CODE = r"Enter the 12-digit code (\S+) mailed to (\S+); the mail names your key fingerprint (\S+): "
WRONG_CODE = "That code is not the one the verifier mailed you."


class Refused(Exception):
    """A judge's refusal: the journey stops here."""


def need(ok: bool, message: str) -> None:
    if not ok:
        raise Refused(message)


def owned_private(path: Path, owner: int | None = None) -> None:
    """Operator state is the run's own: a directory owned by OWNER (this user, the containers' --user), mode 0700,
    never wider."""
    owner = os.getuid() if owner is None else owner
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise Refused(f"{path} does not exist") from None
    need(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == owner
        and stat.S_IMODE(info.st_mode) == 0o700,
        f"{path} is not this user's own 0700 directory",
    )


# --- judges, pure ---------------------------------------------------------------------------------------------


def check_verifier_key(answer) -> str:
    need(
        isinstance(answer, dict)
        and set(answer) == {"did_key"}
        and DID_KEY.fullmatch(str(answer["did_key"])),
        f"the verifier's key answer is {answer!r}, not exactly {{did_key}}",
    )
    return answer["did_key"]


def check_holder_init(answer) -> str:
    need(
        isinstance(answer, dict) and DID_KEY.fullmatch(str(answer.get("did_key", ""))),
        f"the holder's init answered {answer!r}, with no did_key",
    )
    return answer["did_key"]


def awid_txt(controller: str, registry: str) -> str:
    return f"awid=v1; controller={controller}; registry={registry};"


def check_registered_person(answer, exit_code: int, person: str, key: str) -> None:
    need(
        exit_code == 0
        and isinstance(answer, dict)
        and answer.get("status") == "registered"
        and answer.get("id") == person
        and answer.get("did_key") == key
        and answer.get("domain") == D,
        f"Alice's register exited {exit_code} with {answer!r}",
    )


def check_invitation(
    answer, exit_code: int, recipient: str, verifier: str = B
) -> tuple[str, str]:
    need(
        exit_code == 0 and isinstance(answer, dict) and set(answer) == INVITATION_KEYS,
        f"the invite exited {exit_code} with {answer!r}, not the invitation's fields",
    )
    need(
        answer["issuer"] == H
        and answer["domain"] == D
        and answer["recipient"] == recipient
        and answer["policy"] == "verified_email"
        and answer["verifier"] == verifier,
        f"the invitation names {answer!r}",
    )
    need(
        answer["status"] == "invited",
        f"the invitation's status is {answer['status']!r}, not invited",
    )
    need(
        all(
            isinstance(answer[k], str) and answer[k]
            for k in ("invitation", "invitation_id", "expires_at")
        ),
        f"the invitation's invitation, id or expiry is empty: {answer!r}",
    )
    return answer["invitation"], answer["invitation_id"]


# id_certificate_request.py:218-225 at 90dab1b3: four groups of eight lower-case hex digits joined by "-".
FINGERPRINT = r"[0-9a-f]{8}(?:-[0-9a-f]{8}){3}"


def mail_code(text: str) -> tuple[str, str]:
    """The verifier's mail (mail.py:41-46), as Mailpit's decoded Text: its code for H and the key fingerprint it
    names. The body travels quoted-printable, so only the decoded text has the fingerprint line whole; a stored
    mail's lines end in CRLF, which is read as LF."""
    text = text.replace("\r\n", "\n")
    codes = re.findall(rf"^Your code for {re.escape(H)} is (\d{{12}})$", text, re.M)
    prints = re.findall(
        rf"^It confirms this address for the key with fingerprint ({FINGERPRINT})\.$",
        text,
        re.M,
    )
    need(
        len(codes) == 1 and len(prints) == 1,
        "the mail does not name exactly one code for H and one fingerprint",
    )
    return codes[0], prints[0]


def mails_to(listing: dict, address: str) -> list[dict]:
    """Mailpit's message list (GET /api/v1/messages), newest first: those to ADDRESS, from the verifier."""
    found = []
    for message in listing.get("messages", []):
        to = [a.get("Address", "").lower() for a in message.get("To") or []]
        if address in to:
            need(
                message.get("From", {}).get("Address") == MAIL_FROM
                and message.get("Subject") == SUBJECT,
                f"a mail to {address} is not the verifier's: {message.get('From')} {message.get('Subject')!r}",
            )
            found.append(message)
    return found


def check_enrolled(
    answer, exit_code: int, person: str, invitation_id: str, fingerprint: str
) -> str:
    need(
        exit_code == 0 and isinstance(answer, dict) and set(answer) == ENROLLED_KEYS,
        f"enroll exited {exit_code} with {answer!r}, not the registered answer's fields",
    )
    need(
        answer["status"] == "registered"
        and answer["registration"] == "registered"
        and answer["id"] == person
        and answer["domain"] == D
        and answer["issuer"] == H
        and answer["invitation_id"] == invitation_id
        and answer["fingerprint"] == fingerprint
        and DID_KEY.fullmatch(answer["did_key"])
        and answer["request_id"]
        and answer["registered_at"],
        f"enroll answered {answer!r}",
    )
    return answer["request_id"]


def check_pending(
    answer, exit_code: int, person: str, invitation_id: str, fingerprint: str
) -> str:
    need(
        exit_code == 0 and isinstance(answer, dict) and set(answer) == PENDING_KEYS,
        f"enroll with the holder stopped exited {exit_code} with {answer!r}, not the pending answer's fields",
    )
    need(
        answer["status"] == "pending"
        and answer["waiting_for"] == "issuer"
        and answer["id"] == person
        and answer["fingerprint"] == fingerprint
        and answer["domain"] == D
        and answer["issuer"] == H
        and answer["invitation_id"] == invitation_id
        and DID_KEY.fullmatch(answer["did_key"])
        and answer["request_id"],
        f"enroll with the holder stopped answered {answer!r}",
    )
    return answer["request_id"]


def check_refusal(answer, exit_code: int, code: str) -> None:
    need(
        exit_code == 2
        and isinstance(answer, dict)
        and set(answer) == {"error"}
        and isinstance(answer["error"], dict)
        and set(answer["error"]) == {"code", "message"}
        and answer["error"]["code"] == code
        and isinstance(answer["error"]["message"], str),
        f"expected exit 2 with one {code} error, got exit {exit_code} with {answer!r}",
    )


def check_current_key(read: dict, did_key: str) -> None:
    need(
        read.get("status") == 200
        and isinstance(read.get("body"), dict)
        and read["body"].get("current_did_key") == did_key,
        f"the registry's key read is {read!r}, not {did_key}",
    )


def check_not_registered(read: dict) -> None:
    """Nothing registered: the registry's 404 for the person's key (awid did.py:363,390). A 5xx or a front misroute
    is not read as nothing registered."""
    need(read.get("status") == 404, f"the registry's key read is {read!r}, not 404")


def check_prompts(prompts: list[str], first: bool, codes: int, wrong: int = 0) -> None:
    """The enroll prompts in Registry Proof's order: the paste first; on a first run the key's choose and repeat
    next; the code CODES times; the passphrase line any number of times, never counted."""
    need(prompts[:1] == ["paste"], f"the first prompt is not the paste: {prompts}")
    rest = [p for p in prompts[1:] if p != "unlock"]
    head = ["choose", "repeat"] if first else []
    need(
        rest[: len(head)] == head,
        f"the key's prompts are not {head} after the paste: {prompts}",
    )
    need(
        rest[len(head) :] == ["code"] * codes,
        f"expected {codes} code prompt(s) after the key's: {prompts}",
    )
    need(
        set(prompts) <= {"paste", "choose", "repeat", "unlock", "code"},
        f"an unknown prompt: {prompts}",
    )


# --- the journey ----------------------------------------------------------------------------------------------


class Case:
    def __init__(self, journey, operator_image: str, check_prepared):
        self.j, self.image, self.check_prepared = (
            journey,
            operator_image,
            check_prepared,
        )
        self.state = journey.state
        self.services = self.state["services"]
        need(
            self.services["hosts"]
            == {
                "holder": f"holder.{D}",
                "verifier": f"verify.{D}",
                "mail": f"mail.{D}",
            },
            f"the world's services are {self.services['hosts']}, not D's",
        )
        self.registry = journey.origin
        self.project = self.state["project"]
        self.serial = 0
        self.passphrases: dict[str, str] = {}
        self.homes: dict[str, str] = {}
        for directory in ("holder", "verifier", "verifier-2"):
            (journey.fs / directory).mkdir(mode=0o700)

    # operator side

    def operator(
        self, name: str, mount: str, argv: list[str], stdin: str | None = None
    ):
        """One operator command in its own disposable container: the operator image as the host user that owns
        the state, on the world's network with the run CA, only its own private state directory mounted."""
        owned_private(self.j.fs / mount)
        return self.j.call(
            name,
            [
                "docker",
                "run",
                "--rm",
                *(["-i"] if stdin is not None else []),
                "--pull",
                "never",
                "--label",
                f"aweb.installed.project={self.project}",
                *self.j.network(),
                "-v",
                f"{self.j.fs / mount}:/{mount}",
                self.image,
                *argv,
            ],
            stdin,
        )

    def preflight(self) -> None:
        """Both entry points answer as the state's owner, offline and with no network, before any state exists."""
        for name, entry in (("holder", HOLDER), ("verifier", VERIFIER)):
            network = self.j.network()
            user = network[network.index("--user") + 1]
            result = self.j.call(
                f"{name}-preflight",
                [
                    "docker",
                    "run",
                    "--rm",
                    "--pull",
                    "never",
                    "--label",
                    f"aweb.installed.project={self.project}",
                    "--network",
                    "none",
                    "--user",
                    user,
                    self.image,
                    *entry,
                    "--help",
                ],
            )
            need(
                result.returncode == 0,
                f"{name}-preflight: the {name} does not run as {user}: exit "
                f"{result.returncode}",
            )

    def answer(self, name: str, result) -> dict:
        if result.returncode:
            raise Refused(
                f"{name}: exited {result.returncode}: {result.stderr.strip()[:400]}"
            )
        return self.j.answer_of(name, result)

    def serve(self, name: str, alias: str, mount: str, argv: list[str]) -> str:
        """A service in its own labelled container under ALIAS on the world's network, then reachable through the
        front: its origin answers with the service's own response, not the front's 502."""
        self.serial += 1
        container = f"{self.project}-{alias}-{self.serial}"
        owned_private(self.j.fs / mount)
        result = self.j.call(
            name,
            [
                "docker",
                "run",
                "-d",
                "--pull",
                "never",
                "--name",
                container,
                "--label",
                f"aweb.installed.project={self.project}",
                *self.j.network(),
                "--network-alias",
                alias,
                "-v",
                f"{self.j.fs / mount}:/{mount}",
                self.image,
                *argv,
            ],
        )
        if result.returncode:
            raise Refused(f"{name}: did not start: {result.stderr.strip()[:400]}")
        origin = H if alias == "holder" else B
        read = self.probe(f"{name}-ready", ["ready", origin])
        need(
            read.get("ready") is True,
            f"{name}: {origin} never answered through the front: {read!r}",
        )
        return container

    def stop(self, name: str, container: str, timeout: float | None = None) -> None:
        result = self.j.call(
            name, ["docker", "rm", "-f", container], **self.budget(timeout)
        )
        if result.returncode:
            raise Refused(
                f"{name}: {container} was not removed: {result.stderr.strip()}"
            )

    def holder_runtime(self, pin: str) -> list[str]:
        return [
            *HOLDER,
            "--state",
            "/holder/state",
            "--registry-origin",
            self.registry,
            "--origin",
            H,
            "--mailbox-verifier",
            pin,
        ]

    def serve_holder(self, name: str, pin: str) -> str:
        return self.serve(
            name,
            "holder",
            "holder",
            [
                *self.holder_runtime(pin),
                "serve",
                "--bind",
                "0.0.0.0",
                "--port",
                str(HOLDER_PORT),
            ],
        )

    def serve_verifier(self, name: str, mount: str) -> str:
        return self.serve(
            name,
            "verifier",
            mount,
            [
                *VERIFIER,
                "--state",
                f"/{mount}/state",
                "serve",
                "--base-url",
                B,
                "--bind",
                "0.0.0.0",
                "--port",
                str(VERIFIER_PORT),
                "--smtp-host",
                self.services["hosts"]["mail"],
                "--smtp-port",
                "1025",
                "--smtp-ca-file",
                "/b7/ca.pem",
                "--mail-from",
                MAIL_FROM,
            ],
        )

    def verifier_key(self, mount: str) -> str:
        key = check_verifier_key(
            self.answer(
                f"{mount}-init",
                self.operator(
                    f"{mount}-init",
                    mount,
                    [*VERIFIER, "--state", f"/{mount}/state", "init"],
                ),
            )
        )
        again = check_verifier_key(
            self.answer(
                f"{mount}-public-key",
                self.operator(
                    f"{mount}-public-key",
                    mount,
                    [*VERIFIER, "--state", f"/{mount}/state", "public-key"],
                ),
            )
        )
        need(again == key, f"{mount}'s public-key {again} is not its init's {key}")
        return key

    # reads on the world's network

    PROBE = (
        "import json, socket, ssl, sys, time, urllib.request, urllib.error\n"
        "kind, url = sys.argv[1], sys.argv[2]\n"
        "def get(u):\n"
        "    try:\n"
        "        with urllib.request.urlopen(u, timeout=10) as r:\n"
        "            return r.status, r.read()\n"
        "    except urllib.error.HTTPError as e:\n"
        "        return e.code, e.read()\n"
        "if kind == 'ready':\n"
        "    for _ in range(60):\n"
        "        try:\n"
        "            status, _ = get(url)\n"
        "            if status not in (502, 503, 504):\n"
        "                print(json.dumps({'ready': True, 'status': status})); sys.exit(0)\n"
        "        except (OSError, ssl.SSLError):\n"
        "            pass\n"
        "        time.sleep(1)\n"
        "    print(json.dumps({'ready': False})); sys.exit(0)\n"
        "status, body = get(url)\n"
        "try:\n"
        "    body = json.loads(body)\n"
        "except ValueError:\n"
        "    body = body.decode('utf-8', 'replace')\n"
        "print(json.dumps({'status': status, 'body': body}))\n"
    )

    @staticmethod
    def budget(timeout: float | None) -> dict:
        """A call inside a terminal answer gets only what is left of the terminal's own budget."""
        if timeout is None:
            return {}
        need(timeout > 0, "the terminal's budget is spent")
        return {"timeout": timeout}

    def probe(
        self,
        name: str,
        args: list[str],
        binary: bool = False,
        timeout: float | None = None,
    ):
        argv = [
            "docker",
            "run",
            "--rm",
            "--pull",
            "never",
            "--label",
            f"aweb.installed.project={self.project}",
            *self.j.network(),
            "--entrypoint",
            "python",
            self.state["image"],
            "-I",
            "-c",
            self.PROBE,
            *args,
        ]
        result = self.j.call(name, argv, binary=binary, **self.budget(timeout))
        if result.returncode:
            raise Refused(f"{name}: the read exited {result.returncode}")
        return json.loads(result.stdout)

    def key_read(self, name: str, person: str) -> dict:
        return self.probe(name, ["get", f"{self.registry}/v1/did/{person}/key"])

    def mail(
        self, name: str, address: str, deadline: float | None = None
    ) -> list[dict]:
        """The verifier's mails to ADDRESS in Mailpit, newest first, each with its code's sha256 and fingerprint.
        The mail-store reads are kept only as their sha256 and length: a code is never written anywhere."""
        api = self.services["mail"]["api"]
        left = (
            (lambda: None)
            if deadline is None
            else (lambda: deadline - time.monotonic())
        )
        listing = self.probe(
            f"{name}-list",
            ["get", f"{api}/api/v1/messages"],
            binary=True,
            timeout=left(),
        )
        found = []
        for message in mails_to(listing["body"], address):
            read = self.probe(
                f"{name}-read",
                ["get", f"{api}/api/v1/message/{message['ID']}"],
                binary=True,
                timeout=left(),
            )
            code, fingerprint = mail_code(read["body"]["Text"])
            found.append(
                {"id": message["ID"], "code": code, "fingerprint": fingerprint}
            )
        self.j.calls.joinpath(f"{self.j.step:02d}-{name}.mail.json").write_text(
            json.dumps(
                [
                    {
                        "id": m["id"],
                        "code_sha256": hashlib.sha256(m["code"].encode()).hexdigest(),
                        "fingerprint": m["fingerprint"],
                    }
                    for m in found
                ],
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        return found

    # people at their terminals

    def home(self, name: str) -> str:
        home = f"/home/person/{name}"
        result = self.j.call(
            f"{name}-home",
            [
                "docker",
                "exec",
                self.j.person,
                "sh",
                "-eu",
                "-c",
                f"test ! -e {home}; mkdir -m 700 {home}",
            ],
        )
        if result.returncode:
            raise Refused(f"{name}'s fresh HOME {home} could not be made")
        return home

    def at_terminal(
        self, name: str, person_home: str, argv: list[str], rules, succeed: bool = True
    ) -> dict:
        """One numbered call at a real terminal (dialogue.terminal), kept as the E5 terminal's calls are."""
        self.j.step += 1
        stem = self.j.calls / f"{self.j.step:02d}-{name}"
        command = self.j.person_exec(*argv, home=person_home)
        stem.with_suffix(".argv.json").write_text(
            json.dumps(command) + "\n", encoding="utf-8"
        )
        try:
            result = dialogue.terminal(command, rules, timeout=600)
        except OSError as error:
            stem.with_suffix(".exit").write_text(
                f"terminal error, completion unknown: {error}\n", encoding="utf-8"
            )
            raise Refused(
                f"{name}: the terminal failed, its completion unknown: {error}"
            ) from error
        stem.with_suffix(".terminal.json").write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf-8"
        )
        stem.with_suffix(".exit").write_text(f"{result['exit']}\n", encoding="utf-8")
        if result["error"] is not None:
            raise Refused(f"{name}: {result['error']}; see {stem.name}")
        if succeed and result["exit"] != 0:
            raise Refused(f"{name}: exited {result['exit']}; see {stem.name}")
        return result

    def terminal_json(self, name: str, result: dict) -> dict:
        return self.j.terminal_answer(name, result)

    def alice(self) -> str:
        """Alice: her key prepared at her terminal, her certificate issued by the holder's operator command, and
        registered by her with her own key."""
        passphrase = secrets.token_urlsafe(32)
        home = self.home("alice")
        init = self.at_terminal(
            "alice-init",
            home,
            ["aweb", "id", "human", "init", "--domain", D, "--json"],
            [
                dialogue.Rule("choose", CHOOSE, passphrase, secret=True),
                dialogue.Rule("repeat", REPEAT, passphrase, secret=True),
            ],
        )
        person, key = self.check_prepared(
            self.terminal_json("alice-init", init), init["exit"], D
        )
        issued = self.operator(
            "alice-issue",
            "holder",
            [
                *self.holder_runtime(f"{B}={self.kv}"),
                "issue-person",
                "--person",
                person,
                "--identity-key",
                key,
            ],
        )
        if issued.returncode:
            raise Refused(
                f"alice-issue: exited {issued.returncode}: {issued.stderr.strip()[:400]}"
            )
        (self.j.exchange / "alice-issued.json").write_text(
            issued.stdout, encoding="utf-8"
        )
        registered = self.at_terminal(
            "alice-register",
            home,
            [
                "aweb",
                "id",
                "human",
                "register",
                "alice-issued.json",
                "--human",
                person,
                "--human-domain",
                D,
                "--json",
            ],
            [dialogue.Rule("unlock", UNLOCK, passphrase, repeat=True, secret=True)],
        )
        check_registered_person(
            self.terminal_json("alice-register", registered),
            registered["exit"],
            person,
            key,
        )
        self.passphrases[person], self.homes[person], self.alice_id = (
            passphrase,
            home,
            person,
        )
        return person

    def invite(
        self,
        name: str,
        recipient: str,
        verifier: str | None = None,
        refusal: str | None = None,
    ):
        argv = [
            "aweb",
            "--json",
            "id",
            "invite",
            recipient,
            "--domain",
            D,
            "--issuer",
            H,
            "--policy",
            "verified-email",
            "--human",
            self.alice_id,
            *(["--verifier", verifier] if verifier else []),
        ]
        result = self.at_terminal(
            name,
            self.homes[self.alice_id],
            argv,
            [
                dialogue.Rule(
                    "unlock",
                    UNLOCK,
                    self.passphrases[self.alice_id],
                    repeat=True,
                    secret=True,
                )
            ],
            succeed=refusal is None,
        )
        answer = self.terminal_json(name, result)
        if refusal:
            check_refusal(answer, result["exit"], refusal)
            return None
        return check_invitation(answer, result["exit"], recipient.lower())

    def enroll(
        self,
        name: str,
        home: str,
        invitation: str,
        person: str | None,
        code_answer=None,
        succeed: bool = True,
    ) -> tuple[dict, dict, dict]:
        """Bob's `aweb --json id enroll` at his terminal. The passphrase is chosen on a first run (no PERSON) and
        answered at every unlock line; the code is answered by CODE_ANSWER(match) when its prompt appears."""
        seen: dict = {}
        if person is None:
            passphrase = secrets.token_urlsafe(32)

            def choose(match, remaining):
                seen["person"] = match.group(1)
                return passphrase
        else:
            passphrase = self.passphrases[person]
            choose = passphrase

        def code(match, remaining):
            seen.setdefault("codes", []).append(
                {
                    "verifier": match.group(1),
                    "to": match.group(2),
                    "fingerprint": match.group(3),
                }
            )
            return code_answer(match, remaining)

        # Passphrases are secret (an echo discards the output); the code is kept only as <code>; the invitation is
        # public, as Alice's invite answer already is, and a terminal echoes it as a person sees it.
        rules = [
            dialogue.Rule("paste", PASTE, invitation),
            dialogue.Rule("choose", CHOOSE, choose, secret=True),
            dialogue.Rule("repeat", REPEAT, passphrase, secret=True),
            dialogue.Rule("unlock", UNLOCK, passphrase, repeat=True, secret=True),
            dialogue.Rule("code", CODE, code, repeat=True, redact=True),
        ]
        argv = [
            "aweb",
            "--json",
            "id",
            "enroll",
            *(["--human", person] if person else []),
        ]
        result = self.at_terminal(name, home, argv, rules, succeed=succeed)
        if person is None:
            need("person" in seen, f"{name}: no key was prepared")
            self.passphrases[seen["person"]], self.homes[seen["person"]] = (
                passphrase,
                home,
            )
        return self.terminal_json(name, result), result, seen

    def mailed_code(self, name: str, address: str, count: int):
        """A code answer: Mailpit must hold exactly COUNT mails to ADDRESS; the newest one's code, its fingerprint
        equal to the prompt's (the mail and the terminal name the same key)."""

        def answer(match, remaining):
            # The reads share what is left of the terminal's budget, less a margin for the answer to be sent.
            mails = self.mail(name, address, deadline=time.monotonic() + remaining - 1)
            need(
                len(mails) == count,
                f"{name}: {len(mails)} mail(s) to {address}, not {count}",
            )
            need(
                match.group(2) == address and match.group(1) == B,
                f"{name}: the prompt names {match.group(1)} and {match.group(2)}, not {B} and {address}",
            )
            need(
                mails[0]["fingerprint"] == match.group(3),
                f"{name}: the mail's fingerprint {mails[0]['fingerprint']} is not the prompt's {match.group(3)}",
            )
            return mails[0]["code"]

        return answer

    def operator_up(self):
        """The operator side of D, as case m starts it: the key holder initialised, its controller TXT published
        and D registered, the verifier and the holder served, the person role started and Alice issued. Returns
        the verifier and holder containers."""
        j = self.j
        # The operator: both entry points run as the state's owner; the verifier's key, the holder's namespace key
        # published as D's controller, registered.
        self.preflight()
        self.kv = self.verifier_key("verifier")
        kh = check_holder_init(
            self.answer(
                "holder-init",
                self.operator(
                    "holder-init",
                    "holder",
                    [*HOLDER, "--state", "/holder/state", "init", "--organisation", D],
                ),
            )
        )
        j.world(
            "holder-publish",
            "publish",
            str(j.work),
            f"_awid.{D}",
            awid_txt(kh, self.registry),
        )
        registered = self.operator(
            "holder-register",
            "holder",
            [
                *HOLDER,
                "--state",
                "/holder/state",
                "--registry-origin",
                self.registry,
                "--origin",
                H,
                "registry",
            ],
            stdin=json.dumps(
                {"operation": "namespace_register", "domain": D, "controller_did": kh}
            ),
        )
        if registered.returncode:
            raise Refused(
                f"holder-register: exited {registered.returncode}: {registered.stderr.strip()[:400]}"
            )
        verifier = self.serve_verifier("verifier-serve", "verifier")
        holder = self.serve_holder("holder-serve", f"{B}={self.kv}")
        j.start_person()
        self.alice()
        return verifier, holder

    def bob_registered(self):
        """Bob registered from the code mailed to his address, his key read back current, as case m does it:
        his ID, the enroll answer, its request, the invitation and its ID, his home and the address."""
        address = "bob@bob-mail.test"
        invitation, invitation_id = self.invite("invite-bob", "Bob@Bob-Mail.test")
        home = self.home("bob")
        answer, terminal, seen = self.enroll(
            "bob-enroll",
            home,
            invitation,
            None,
            self.mailed_code("bob-mail", address, 1),
        )
        bob = seen["person"]
        check_prompts(terminal["prompts"], first=True, codes=1)
        request = check_enrolled(
            answer,
            terminal["exit"],
            bob,
            invitation_id,
            seen["codes"][0]["fingerprint"],
        )
        check_current_key(self.key_read("bob-key", bob), answer["did_key"])
        return bob, answer, request, invitation, invitation_id, home, address

    def run(self) -> None:
        verifier, holder = self.operator_up()

        # Bob: the delivered code registers him; the registry names his key; the same request again registers.
        bob, answer, request, invitation, invitation_id, home, address = (
            self.bob_registered()
        )
        again, terminal, _ = self.enroll(
            "bob-enroll-again", home, invitation, bob, self.refuse_code("bob-again")
        )
        check_prompts(terminal["prompts"], first=False, codes=0)
        need(
            check_enrolled(
                again, terminal["exit"], bob, invitation_id, answer["fingerprint"]
            )
            == request
            and again["did_key"] == answer["did_key"],
            f"the retry answered {again!r}, not request {request}",
        )
        need(
            len(self.mail("bob-mail-after", address)) == 1, "the retry mailed Bob again"
        )
        check_current_key(self.key_read("bob-key-again", bob), answer["did_key"])

        # A wrong code: the client says so and asks again; the mailed code then registers.
        address = "wrong@bob-mail.test"
        invitation, invitation_id = self.invite("invite-wrong", address)
        right = self.mailed_code("wrong-mail", address, 1)
        tries = []

        def wrong_then_right(match, remaining):
            code = right(match, remaining)
            tries.append(code)
            return code if len(tries) > 1 else f"{(int(code) + 1) % 10**12:012d}"

        answer, terminal, seen = self.enroll(
            "wrong-enroll", self.home("wrong"), invitation, None, wrong_then_right
        )
        check_prompts(terminal["prompts"], first=True, codes=2)
        need(
            WRONG_CODE in terminal["stdout"],
            f"wrong-enroll: the terminal never said {WRONG_CODE!r}",
        )
        check_enrolled(
            answer,
            terminal["exit"],
            seen["person"],
            invitation_id,
            seen["codes"][0]["fingerprint"],
        )

        # The verifier stopped after mailing, before the code is typed: refused, the request and challenge kept;
        # started again, the same code completes, with no new mail.
        address = "down@bob-mail.test"
        invitation, invitation_id = self.invite("invite-down", address)
        mailed = self.mailed_code("down-mail", address, 1)
        box = {}

        def code_then_stop(match, remaining):
            started = time.monotonic()
            box["code"] = mailed(match, remaining)
            self.stop(
                "verifier-stop",
                box.pop("verifier"),
                timeout=remaining - (time.monotonic() - started) - 1,
            )
            return box["code"]

        box["verifier"] = verifier
        answer, terminal, seen = self.enroll(
            "down-enroll",
            self.home("down"),
            invitation,
            None,
            code_then_stop,
            succeed=False,
        )
        check_prompts(terminal["prompts"], first=True, codes=1)
        check_refusal(answer, terminal["exit"], "mailbox_verifier_unavailable")
        down = seen["person"]
        verifier = self.serve_verifier("verifier-serve-again", "verifier")
        answer, terminal, _ = self.enroll(
            "down-enroll-again",
            self.homes[down],
            invitation,
            down,
            self.mailed_code("down-mail-again", address, 1),
        )
        check_prompts(terminal["prompts"], first=False, codes=1)
        # The same request: no new mail (the one challenge's code completes it) and the first run's key, now the
        # registry's current key for that person.
        check_enrolled(
            answer,
            terminal["exit"],
            down,
            invitation_id,
            seen["codes"][0]["fingerprint"],
        )
        check_current_key(self.key_read("down-key", down), answer["did_key"])

        # The holder stopped after the invite: the mailbox check completes and the request waits for the issuer,
        # unregistered; started again, the kept statement registers the same request, with no mail or code.
        address = "pending@bob-mail.test"
        invitation, invitation_id = self.invite("invite-pending", address)
        self.stop("holder-stop", holder)
        answer, terminal, seen = self.enroll(
            "pending-enroll",
            self.home("pending"),
            invitation,
            None,
            self.mailed_code("pending-mail", address, 1),
        )
        pending = seen["person"]
        check_prompts(terminal["prompts"], first=True, codes=1)
        waiting = answer
        request = check_pending(
            answer,
            terminal["exit"],
            pending,
            invitation_id,
            seen["codes"][0]["fingerprint"],
        )
        check_not_registered(self.key_read("pending-key", pending))
        holder = self.serve_holder("holder-serve-again", f"{B}={self.kv}")
        answer, terminal, _ = self.enroll(
            "pending-enroll-again",
            self.homes[pending],
            invitation,
            pending,
            self.refuse_code("pending-again"),
        )
        check_prompts(terminal["prompts"], first=False, codes=0)
        need(
            check_enrolled(
                answer,
                terminal["exit"],
                pending,
                invitation_id,
                seen["codes"][0]["fingerprint"],
            )
            == request
            and answer["did_key"] == waiting["did_key"],
            "the resumed request is another one, or another key",
        )
        need(
            len(self.mail("pending-mail-after", address)) == 1,
            "the resume mailed again",
        )
        check_current_key(
            self.key_read("pending-key-again", pending), answer["did_key"]
        )

        # A verifier the holder does not pin is refused at the invite.
        self.invite(
            "invite-unpinned",
            "unpinned@bob-mail.test",
            verifier=f"https://verify-other.{D}/mailbox",
            refusal="mailbox_verifier_untrusted",
        )

        # Another real verifier key at B: its real statement is refused by the holder and nothing is registered;
        # the original verifier back at B, the same request registers.
        address = "other@bob-mail.test"
        invitation, invitation_id = self.invite("invite-other", address)
        self.stop("verifier-stop-for-other", verifier)
        self.kv2 = self.verifier_key("verifier-2")
        need(self.kv2 != self.kv, "the second verifier has the first one's key")
        other = self.serve_verifier("verifier-2-serve", "verifier-2")
        answer, terminal, seen = self.enroll(
            "other-enroll",
            self.home("other"),
            invitation,
            None,
            self.mailed_code("other-mail", address, 1),
            succeed=False,
        )
        check_refusal(answer, terminal["exit"], "mailbox_invalid_signature")
        person = seen["person"]
        check_not_registered(self.key_read("other-key", person))
        self.stop("verifier-2-stop", other)
        verifier = self.serve_verifier("verifier-serve-third", "verifier")
        check_prompts(terminal["prompts"], first=True, codes=1)
        answer, terminal, _ = self.enroll(
            "other-enroll-again",
            self.homes[person],
            invitation,
            person,
            self.mailed_code("other-mail-again", address, 2),
        )
        # A new challenge at the original verifier: its own mail (2 in all) and one code prompt.
        check_prompts(terminal["prompts"], first=False, codes=1)
        check_enrolled(
            answer,
            terminal["exit"],
            person,
            invitation_id,
            seen["codes"][0]["fingerprint"],
        )

        # Re-pinned after the invite: the holder, restarted pinning B to the second verifier's key, refuses.
        address = "repinned@bob-mail.test"
        invitation, _ = self.invite("invite-repinned", address)
        self.stop("holder-stop-for-repin", holder)
        self.serve_holder("holder-serve-repinned", f"{B}={self.kv2}")
        answer, terminal, seen = self.enroll(
            "repinned-enroll",
            self.home("repinned"),
            invitation,
            None,
            self.mailed_code("repinned-mail", address, 1),
            succeed=False,
        )
        # The statement first (mail and code), then the holder's pin check at submit.
        check_prompts(terminal["prompts"], first=True, codes=1)
        check_refusal(answer, terminal["exit"], "mailbox_verifier_untrusted")

    def refuse_code(self, name: str):
        def answer(match, remaining):
            raise Refused(
                f"{name}: asked for a code ({match.group(0).strip()}) where no code may be asked"
            )

        return answer
