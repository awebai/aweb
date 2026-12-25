"""Local operator commands. The application never receives this private mount."""

import argparse
import asyncio
import json
import os
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from approval_service.canonical import InvalidJSON
from approval_service.verify import Refused as ApprovalRefused
from awid.registry import RegistryError
from jsonschema import ValidationError

from .keys import HOLDER_REFUSAL_MESSAGES, KeyStore, Refused


async def operate(args, parser):
    from approval_service.canonical import parse
    from approval_service.grading import EnrollmentGrading
    from awid.controller_signing import parse_controller_request
    from awid.registry import RegistryClient

    from .enrollment import Holder

    if not all((args.registry_origin, args.origin)):
        parser.error("runtime commands require --registry-origin and --origin")
    store = KeyStore.open(args.state)
    if args.human_approval_config is not None:
        from approval_service.gate import load_policy

        policy = load_policy(
            args.human_approval_config, organisation=store.descriptor().domain
        )
        if policy.service is not None:
            args.approval_origin = args.approval_origin or policy.service
            args.rp_id = args.rp_id or urlsplit(policy.service).hostname
            args.grading = args.grading or "passkey_only"
    configured = any((args.approval_origin, args.rp_id, args.grading))
    if configured and not all((args.approval_origin, args.rp_id, args.grading)):
        parser.error(
            "approval configuration requires --approval-origin, --rp-id and --grading"
        )
    if args.grading == "hardware" and args.mds_cache is None:
        parser.error("hardware grading requires --mds-cache")

    async def pinned(domain):
        if domain != store.descriptor().domain:
            raise Refused("organisation_mismatch")
        return args.registry_origin

    registry = RegistryClient(args.registry_origin, domain_registry_resolver=pinned)
    grading = (
        EnrollmentGrading.load(
            mode=args.grading, cache_dir=args.mds_cache, manifest_path=args.mds_manifest
        )
        if configured
        else None
    )
    verifiers = {}
    for pin in args.mailbox_verifier:
        verifier, separator, key = pin.partition("=")
        if not separator or verifier in verifiers:
            raise Refused("mailbox_verifier_invalid")
        verifiers[verifier] = key
    holder = Holder(
        store,
        registry=registry,
        mailbox_verifiers=verifiers,
        origin=args.origin,
        approval_origin=args.approval_origin,
        rp_id=args.rp_id,
        grading=grading,
        human_approval_config=args.human_approval_config,
    )

    def body():
        return parse(sys.stdin.buffer.read(4 * 1024 * 1024 + 1))

    try:
        if args.command == "admission":
            from .admission import Admission

            worker = Admission(
                store,
                registry,
                team=args.team,
                service=args.service,
                holder=args.holder,
            )
            journal = store.directory / ("admission-" + worker.controller.team)
            await worker.run(args.aweb, journal, holder.gate)
            return None
        if args.command == "serve":
            import uvicorn

            from .http import create_app

            config = uvicorn.Config(
                create_app(holder),
                host=args.bind,
                port=args.port,
                access_log=False,
                proxy_headers=False,
                limit_concurrency=64,
                ssl_certfile=args.tls_cert,
                ssl_keyfile=args.tls_key,
            )
            await uvicorn.Server(config).serve()
            return None
        if args.command == "bootstrap":
            holder.require_approval()
            return await holder.bootstrap(args.person, args.identity_key)
        if args.command == "recover":
            return await recover(store, registry, args.organisation)
        if args.command == "revoke-person":
            return await revoke_person(
                store,
                registry,
                args.person,
                args.effective_from,
                registry_origin=args.registry_origin,
            )
        request = parse_controller_request(body())
        if request.domain != store.descriptor().domain:
            raise Refused("organisation_mismatch")
        return await registry.controller_request(
            request,
            controllers={"controller": store.descriptor(team=args.team)},
            signer=lambda context: store.sign_controller(context, actor="operator"),
        )
    finally:
        await registry.aclose()


def wire_time(value):
    """An ISO 8601 time with its zone, as the registry's wire form (UTC, to
    the microsecond); None stays None, meaning the registry's own time."""
    if value is None:
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        raise Refused("cutoff_invalid") from None
    if moment.tzinfo is None:
        raise Refused("cutoff_invalid")
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def shown(act):
    """What the operator is about to sign, on the terminal before it is."""
    print(json.dumps({"signing": act}, separators=(",", ":")), file=sys.stderr)


async def recover(store, registry, organisation):
    """New-key recovery of the holder's own organisation: its current key
    becomes the domain's controller, which the registry accepts only with exact
    DNS naming that key (docs/id-certificates.md:402-414)."""
    from awid.controller_signing import parse_controller_request

    root = store.descriptor()
    if organisation != root.domain:
        raise Refused("organisation_mismatch")
    act = {
        "operation": "namespace_reset",
        "domain": root.domain,
        "new_controller_did": root.did_key,
    }
    shown(act)
    answer = await registry.controller_request(
        parse_controller_request(act),
        controllers={"controller": root},
        signer=store.sign_operator,
    )
    return {"signed": act, "registry": answer}


async def revoke_person(store, registry, person, effective_from, *, registry_origin):
    """Revoke one ID under the holder's own organisation as its root, at its
    current head read from the registry; an earlier cutoff only when given
    (docs/id-certificates.md:639-648). An ID the registry does not hold under
    this organisation is refused before anything is signed."""
    from awid.controller_signing import parse_controller_request

    root = store.descriptor()
    effective_from = wire_time(effective_from)
    status = await registry.fetch_id_certificate_status(
        root.domain,
        {"v": 1, "domain": root.domain, "ids": [person]},
        registry_origin=registry_origin,
    )
    rows = [row for row in status.get("identities", []) if row.get("id") == person]
    if person in status.get("missing", []) or len(rows) != 1:
        raise Refused("person_not_in_organisation")
    head = rows[0].get("current_certificate_id")
    if not isinstance(head, str) or not head:
        raise Refused("status_unavailable")
    act = {
        "operation": "id_revoke",
        "domain": root.domain,
        "id": person,
        "expected_head": head,
        "effective_from": effective_from,
    }
    shown(act)
    answer = await registry.controller_request(
        parse_controller_request(act),
        controllers={"controller": root},
        signer=store.sign_operator,
    )
    return {"signed": act, "registry": answer}


def main():
    parser = argparse.ArgumentParser(prog="aweb-key-holder")
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--registry-origin")
    parser.add_argument("--origin")
    parser.add_argument(
        "--human-approval-config",
        type=Path,
        default=os.environ.get("HUMAN_APPROVAL_CONFIG_FILE"),
        help="Read-only organisation policy rendered from deployment.yaml; omission means approval off",
    )
    parser.add_argument("--approval-origin")
    parser.add_argument("--rp-id")
    parser.add_argument("--grading", choices=("passkey_only", "hardware"))
    parser.add_argument("--mds-cache", type=Path)
    parser.add_argument("--mds-manifest", type=Path)
    parser.add_argument(
        "--mailbox-verifier",
        action="append",
        default=[],
        metavar="BASE_URL=DID_KEY",
        help="An email verifier this issuer trusts for verified-email invitations, and its statement key; repeatable",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    initialize = commands.add_parser("init")
    initialize.add_argument("--organisation", required=True)
    descriptor = commands.add_parser("descriptor")
    descriptor.add_argument("--team")
    team = commands.add_parser("create-team-key")
    team.add_argument("name")
    backup = commands.add_parser("backup")
    backup.add_argument("--offline-public-key", required=True)
    commands.add_parser("migrate")
    commands.add_parser(
        "metadata-check", help="Check verified FIDO metadata against issuer inventory"
    )
    audit = commands.add_parser("audit")
    audit.add_argument("--after", type=int, default=0)
    audit.add_argument("--limit", type=int, default=100)
    retire = commands.add_parser("retire-person")
    retire.add_argument("--person", required=True)
    found = commands.add_parser(
        "found",
        help="Name the person who founds this organisation; their own client then founds it",
    )
    found.add_argument("--person", required=True)
    found.add_argument("--identity-key", required=True)
    admission = commands.add_parser("admission")
    admission.add_argument("--team", required=True)
    admission.add_argument("--service", required=True)
    admission.add_argument("--holder", required=True)
    admission.add_argument("--aweb", type=Path, required=True)
    service = commands.add_parser("serve")
    service.add_argument("--bind", default="127.0.0.1")
    service.add_argument("--port", default=8081, type=int)
    service.add_argument("--tls-cert")
    service.add_argument("--tls-key")
    bootstrap = commands.add_parser("bootstrap")
    bootstrap.add_argument("--person", required=True)
    bootstrap.add_argument("--identity-key", required=True)
    recovery = commands.add_parser(
        "recover",
        help="Make this holder's key the organisation's again, once DNS names it",
    )
    recovery.add_argument("--organisation", required=True)
    revocation = commands.add_parser(
        "revoke-person", help="Revoke one person's ID under this organisation"
    )
    revocation.add_argument("--person", required=True)
    revocation.add_argument(
        "--effective-from",
        help="An earlier cutoff, for a stolen key: IDs registered at or after it fail",
    )
    registry = commands.add_parser("registry")
    registry.add_argument("--team")
    args = parser.parse_args()
    try:
        if args.command == "init":
            result = asdict(
                KeyStore.create(args.state, organisation=args.organisation).descriptor()
            )
        elif args.command == "audit":
            result = KeyStore.open(args.state).audit(after=args.after, limit=args.limit)
        elif args.command == "retire-person":
            result = KeyStore.open(args.state).retire_person(args.person)
        elif args.command == "metadata-check":
            from .metadata_monitor import check_metadata

            if args.mds_cache is None:
                parser.error("metadata-check requires --mds-cache")
            report, status = check_metadata(
                args.state,
                cache_dir=args.mds_cache,
                manifest_path=args.mds_manifest,
            )
            print(json.dumps(report, separators=(",", ":")))
            raise SystemExit(status)
        elif args.command == "migrate":
            from approval_service.gate import load_policy

            store = KeyStore(args.state)
            policy = (
                load_policy(
                    args.human_approval_config, organisation=store.descriptor().domain
                )
                if args.human_approval_config is not None
                else None
            )
            store.migrate(policy=policy)
            result = {"state": "migrated"}
        elif args.command == "found":
            from .founding import name_founder

            store = KeyStore.open(args.state)
            result = name_founder(store, args.person, args.identity_key)
        elif args.command in {"descriptor", "create-team-key", "backup"}:
            store = KeyStore.open(args.state)
            if args.command == "descriptor":
                result = asdict(store.descriptor(team=args.team))
            elif args.command == "create-team-key":
                result = asdict(store.create_team_key(args.name))
            else:
                sys.stdout.buffer.write(
                    store.encrypted_backup(bytes.fromhex(args.offline_public_key))
                )
                return
        else:
            result = asyncio.run(operate(args, parser))
        if result is not None:
            print(json.dumps(result, separators=(",", ":")))
    except (Refused, ApprovalRefused) as error:
        result = {"error": error.code}
        if error.code in HOLDER_REFUSAL_MESSAGES:
            result["message"] = HOLDER_REFUSAL_MESSAGES[error.code]
        if error.code == "legacy_human_issuance_write_human_approval":
            result["message"] = (
                "human_issuance is retired. For an old approved store, write the "
                "human_approval section in deployment.yaml, render it, then run "
                "aweb-key-holder --state DIR --human-approval-config FILE migrate. "
                "The old approved setting cannot be silently disabled. "
                "An old operator store can run migrate without a requirement."
            )
        if error.code == "enrollment_replacement_unavailable":
            result["message"] = (
                "Ask the operator to revoke the old ID, issue a new ID and enrol again. Enrol two keys."
            )
        print(json.dumps(result), file=sys.stderr)
        raise SystemExit(1) from None
    except (InvalidJSON, ValidationError):
        print(json.dumps({"error": "request_invalid"}), file=sys.stderr)
        raise SystemExit(1) from None
    except RegistryError as error:
        print(
            json.dumps(
                {"error": error.code or "registry_error", "status": error.status_code}
            ),
            file=sys.stderr,
        )
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
