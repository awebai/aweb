"""Prepare public test material in the wakes stack's disposable named volume."""

import base64
import os
import secrets
from pathlib import Path

from container_fixture_modes import prepare_fixture_permissions

from aweb_naapp_testing.network import make_certificates

certificates = Path("/fixture/tls")
certificates.mkdir(parents=True, exist_ok=True)
# The team server and its apps, and the native selection's registry front.
make_certificates(certificates, ["folio-wakes.test", "registry.folio-wakes.test"], [])
for name, byte in (("emit-other", "02"), ("grant-read", "03"), ("tasks-emit", "04")):
    path = certificates / (name + ".key")
    path.write_text(byte * 32 + "\n")
    path.chmod(0o644)

# The native runner's barrier: the server (uid 1001) and the runner (root)
# both create and remove its markers.
barrier = Path("/barrier")
barrier.mkdir(exist_ok=True)
barrier.chmod(0o777)

# The native client's zone: CoreDNS serves test. from it and forwards the rest
# to Docker's resolver; the seat fixture adds each namespace's _awid record.
# The lane's own hosts (the team server and the registry front) are the
# network's names, which Docker's resolver answers.
zones = Path("/zones")
zones.mkdir(exist_ok=True)
(zones / "Corefile").write_text(
    "folio-wakes.test:53 {\n forward . 127.0.0.11\n}\n"
    "test:53 {\n file /zones/test.zone { reload 1s }\n}\n.:53 {\n forward . 127.0.0.11\n}\n"
)
(zones / "test.zone").write_text(
    "$ORIGIN test.\n$TTL 1\n@ IN SOA ns.test. hostmaster.test. (1 1 1 1 1)\n@ IN NS ns.test.\nns IN A 127.0.0.1\n"
)
for path in (zones, zones / "Corefile", zones / "test.zone"):
    # The native client writes as root; CoreDNS reads as its own user.
    path.chmod(0o755 if path == zones else 0o644)

prepare_fixture_permissions(root=Path("/fixture"))

# The native selection's registry standing key: a fresh Ed25519 seed in the aw
# seed format AWID loads (awid/README.md, Deploy the standing feed), readable
# by the registry's user (uid 1001) alone.
registry_secrets = os.environ.get("FOLIO_WAKES_REGISTRY_SECRETS")
if registry_secrets:
    directory = Path(registry_secrets)
    key = directory / "standing-signing.pem"
    key.write_text(
        "-----BEGIN ED25519 PRIVATE KEY-----\n"
        + base64.b64encode(secrets.token_bytes(32)).decode()
        + "\n-----END ED25519 PRIVATE KEY-----\n"
    )
    for path, mode in ((key, 0o400), (directory, 0o500)):
        os.chown(path, 1001, 1001)
        path.chmod(mode)
