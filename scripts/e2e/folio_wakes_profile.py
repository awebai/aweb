#!/usr/bin/env python3
"""The native folio-wakes selection's registry profile, checked on its
effective Compose configuration (`docker compose config --format json` on
stdin) before anything starts. Writes that configuration with the registry
operator token (argv[1]'s environment variable) redacted, or refuses naming
every departure from the normal profile:

- the registry is https://registry.folio-wakes.test, behind the lane's TLS
  front, for every service that names one;
- no service runs a development or test environment, skips DNS verification,
  allows an insecure delivery origin or disables the registry's rate limits;
- only the registry and its paired team server hold the operator token;
- the registry signs standing with its own key, which only it mounts;
- the team server lists its apps' internal origins as an operator does, so
  it fetches their manifests with its own fetcher;
- the frozen client and its Folio fixture are not selected.
"""

import json
import os
import sys

REGISTRY = "https://registry.folio-wakes.test"
EXCEPTIONS = (
    "APP_ENV",
    "ENVIRONMENT",
    "AWID_SKIP_DNS_VERIFY",
    "AWID_ALLOW_INSECURE_DELIVERY_ORIGIN",
    "AWEB_FEDERATION_TEST",
    "AWID_RATE_LIMIT_DISABLED",
)
TOKEN_HOLDERS = ("awid", "aweb")
STANDING_KEY = "/run/secrets/awid/standing-signing.pem"
FROZEN = ("client", "folio")


class ProfileRefused(Exception):
    pass


def checked_profile(config, token):
    refusals = []
    services = config.get("services", {})
    for name in FROZEN:
        if name in services:
            refusals.append(f"frozen service {name} is selected")
    for name, service in sorted(services.items()):
        environment = service.get("environment") or {}
        if name != "awid" and any(
            volume.get("source") == "registry-secrets"
            for volume in service.get("volumes", [])
        ):
            refusals.append(f"{name} mounts the registry's secrets")
        for key in EXCEPTIONS:
            if key in environment:
                refusals.append(f"{name} sets {key}")
        for key, value in environment.items():
            if key.endswith("REGISTRY_URL") and value != REGISTRY:
                refusals.append(f"{name} names registry {key}={value}")
            if name not in TOKEN_HOLDERS and (
                key.endswith("SERVICE_TOKEN") or (token and token in str(value))
            ):
                refusals.append(f"{name} holds the registry operator token ({key})")
    awid = (services.get("awid") or {}).get("environment") or {}
    if awid.get("AWID_PUBLIC_ORIGINS") != REGISTRY:
        refusals.append(
            f"awid serves public origins {awid.get('AWID_PUBLIC_ORIGINS')}, not {REGISTRY}"
        )
    if awid.get("AWID_STANDING_SIGNING_KEY_FILE") != STANDING_KEY:
        refusals.append(
            "awid has no standing signing key (AWID_STANDING_SIGNING_KEY_FILE)"
        )
    server = (services.get("aweb") or {}).get("environment") or {}
    if not server.get("AWEB_APP_INTERNAL_ORIGINS"):
        refusals.append(
            "aweb lists no operator app origins (AWEB_APP_INTERNAL_ORIGINS)"
        )
    if refusals:
        raise ProfileRefused("; ".join(refusals))
    text = json.dumps(config)
    if token:
        text = text.replace(token, "[redacted]")
    return json.loads(text)


if __name__ == "__main__":
    try:
        redacted = checked_profile(
            json.load(sys.stdin), os.environ.get(sys.argv[1], "")
        )
    except ProfileRefused as refused:
        sys.exit(f"not the normal registry profile: {refused}")
    json.dump(redacted, sys.stdout, indent=2, sort_keys=True)
    print()
