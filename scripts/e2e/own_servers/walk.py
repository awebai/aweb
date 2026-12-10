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
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "installed"))
from dialogue import Rule, terminal  # noqa: E402

NAME, DOMAIN = "own-servers-walk", "own.test"
SUBNET, DNS = "10.87.53.0/24", "10.87.53.53"
PERSON, RESOLVER, IMAGE = f"{NAME}-person", f"{NAME}-dns", f"{NAME}-person"
BUS = "unix:path=/tmp/bus"
GUIDES = {
    name: (ROOT / "docs" / name).read_text().replace("acme.com", DOMAIN)
    for name in ("own-servers-install.md", "own-domain-install.md")
}


def say(text):
    print(text, flush=True)


def run(*argv, check=True, **kw):
    say("+ " + " ".join(map(str, argv))[:300])
    done = subprocess.run(
        list(map(str, argv)),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        **kw,
    )
    say(done.stdout[-4000:])
    if check and done.returncode:
        raise SystemExit(f"exit {done.returncode}: {argv}")
    return done.stdout


def block(containing, guide="own-servers-install.md"):
    """The guide's one command block that contains a text, or is exactly it."""
    blocks = re.findall(r"```sh\n(.*?)```", GUIDES[guide], re.S)
    found = [b for b in blocks if b == containing + "\n"] or [
        b for b in blocks if containing in b
    ]
    assert len(found) == 1, (containing, found)
    return found[0]


class Walk:
    def __init__(self, pair, out):
        self.pair, self.out = pair, out
        self.server = ROOT / "server"
        self.passphrase = secrets.token_hex(16)
        # The environment's COMPOSE_FILE replaces the .env file's, so it repeats it.
        self.env = {
            **os.environ,
            "COMPOSE_PROJECT_NAME": NAME,
            "COMPOSE_FILE": f"docker-compose.yml:docker-compose.own.yml:{HERE}/docker-compose.walk.yml",
            "WALK_DIR": str(out),
            "WALK_DNS": DNS,
        }

    def guide(self, containing):
        """Run one of the guide's blocks on the server, as it is written."""
        return run("bash", "-euc", block(containing), cwd=self.server, env=self.env)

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
                f"_awid.{DOMAIN}",
                "127.0.0.1",
                check=False,
            )
            for r in records
        ):
            if time.monotonic() > deadline:
                raise SystemExit("the walk's DNS does not answer")
            time.sleep(1)

    def certificates(self):
        o, names = self.out, f"DNS:aweb.{DOMAIN},DNS:registry.{DOMAIN}"
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=walk CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", o / "ca.key", "-out", o / "ca.pem")  # fmt: skip
        run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN=aweb.{DOMAIN}",
            "-keyout", o / "tls.key", "-out", o / "tls.csr")  # fmt: skip
        (o / "san").write_text(f"subjectAltName={names}\n")
        run("openssl", "x509", "-req", "-days", "1", "-in", o / "tls.csr", "-CA", o / "ca.pem", "-CAkey", o / "ca.key",
            "-CAcreateserial", "-extfile", o / "san", "-out", o / "tls.pem")  # fmt: skip
        for path in o.iterdir():
            path.chmod(0o644)
        sites = (self.server / "Caddyfile.own").read_text()
        (o / "Caddyfile").write_text(
            sites.replace("} {\n", "} {\n\ttls /walk/tls.pem /walk/tls.key\n")
        )

    def person(self, *argv, at="/home/person", check=True):
        return run("docker", "exec", "-w", at, PERSON, *argv, check=check)

    def at_terminal(self, command, at):
        say(f"$ {command}")
        answer = terminal(
            ["docker", "exec", "-it", "-w", at, PERSON, "bash", "-lc", command],
            [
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
        say(json.dumps(answer, indent=1).replace("\\n", "\n"))
        if answer["exit"] != 0 or answer["error"]:
            raise SystemExit(f"{command}: exit {answer['exit']}, {answer['error']}")
        return answer["stdout"]

    def start_person(self):
        run(
            "docker", "build", "-q", "-t", IMAGE, "-f", HERE / "person.Dockerfile", HERE
        )
        run(
            "docker", "run", "-d", "--init", "--name", PERSON, "--network", NAME, "--dns", DNS,
            "-v", f"{self.pair}:/pair:ro", "-v", f"{self.out}/ca.pem:/walk/ca.pem:ro",
            "-e", "SSL_CERT_FILE=/walk/ca.pem", "-e", "NODE_EXTRA_CA_CERTS=/walk/ca.pem",
            "-e", f"DBUS_SESSION_BUS_ADDRESS={BUS}", "-e", "XDG_RUNTIME_DIR=/tmp/run",
            "-e", "PATH=/home/person/aweb:/usr/local/bin:/usr/bin:/bin",
            IMAGE, "sleep", "infinity",
        )  # fmt: skip
        self.person(
            "sh", "-c", "mkdir -m 700 /tmp/run && cd && umask 022 && mkdir acme"
        )
        self.person(
            "dbus-daemon", "--session", "--fork", "--nopidfile", f"--address={BUS}"
        )
        run("docker", "exec", "-i", PERSON, "gnome-keyring-daemon", "--unlock", "--components=secrets",
            input=secrets.token_hex(16))  # fmt: skip
        receipt = json.loads((self.pair / "build-receipt.json").read_text())
        self.person("/pair/aweb-release-pair", "install", f"/pair/{receipt['archive']}", "/home/person/aweb",
                    receipt["framework"]["bundle_sha256"])  # fmt: skip
        self.at_terminal("export PATH=$HOME/aweb:$PATH; aweb version", "/home/person")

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

    def founder(self, command):
        return self.at_terminal(
            f"export PATH=$HOME/aweb:$PATH; {command}", "/home/person/acme"
        )

    def walk(self):
        self.certificates()
        run("docker", "network", "create", "--subnet", SUBNET, NAME)
        self.names()
        say("\n== 2. Start the services")
        self.guide("cat > .env")
        self.guide("docker compose up --build -d")
        self.start_person()
        say("\n== 3. Check them")
        self.healthy()
        say("\n== 4. Make your organization")
        prepared = self.founder(block("org prepare").strip())
        value = re.search(r"awid=v1;[^\n\"]*", prepared)
        assert value and f"registry=https://registry.{DOMAIN}" in value[0], prepared
        self.names(f"--txt-record=_awid.{DOMAIN},{value[0].strip()}")
        self.founder(block("--service").strip())
        self.founder(block("machine add", "own-domain-install.md").strip())
        self.founder("aweb who")
        self.founder("aweb mail inbox")
        say("\n== A restart, as when the machine restarts")
        key = self.compose(
            "exec", "-T", "awid", "sha256sum", "/run/registry-key/standing.pem"
        )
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
        say("\n== Keep a copy of the server")
        self.guide("pg_dump")
        dump = (self.server / "aweb.sql").read_text()
        assert DOMAIN in dump and "CREATE SCHEMA awid" in dump, (
            "the dump lacks the organization"
        )
        assert "PRIVATE KEY" in (self.server / "standing.pem").read_text()
        say("\n== If you lose the server")
        self.compose("down", "-v")
        self.guide("psql")
        self.healthy()
        restored = self.compose(
            "exec", "-T", "awid", "sha256sum", "/run/registry-key/standing.pem"
        )
        assert restored == key, "the registry's key is not the one restored"
        self.founder("aweb who")
        self.founder("aweb mail inbox")
        say("\nWALKED")

    def remove(self):
        (self.out / "services.log").write_text(
            self.compose("logs", "--no-color", check=False)
        )
        self.compose("down", "-v", check=False)
        run("docker", "rm", "-f", PERSON, RESOLVER, check=False)
        run("docker", "network", "rm", NAME, check=False)
        for name in (".env", "aweb.sql", "standing.pem"):
            (self.server / name).unlink(missing_ok=True)


def main():
    pair, out = (Path(a).resolve() for a in sys.argv[1:])
    if (ROOT / "server" / ".env").exists():
        raise SystemExit("server/.env exists: the walk writes its own")
    out.mkdir()
    walk = Walk(pair, out)
    try:
        walk.walk()
    finally:
        walk.remove()


if __name__ == "__main__":
    main()
