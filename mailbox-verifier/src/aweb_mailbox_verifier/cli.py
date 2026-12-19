"""Operator commands: create the store and its statement key, print the
public key issuers pin, and serve the two operations at the base URL."""

import argparse
import json
from pathlib import Path


def _secret(path):
    if path is None:
        return None
    text = Path(path).read_text(encoding="utf-8")
    if len(text.encode()) > 1024:
        raise SystemExit(f"{path} is longer than 1 KiB")
    return text.removesuffix("\n")


def serve(args, store):
    import uvicorn

    from .challenges import Verifier
    from .http import create_app
    from .mail import SMTPRelay

    relay = SMTPRelay(
        host=args.smtp_host,
        port=args.smtp_port,
        sender=args.mail_from,
        username=_secret(args.smtp_username_file),
        password=_secret(args.smtp_password_file),
        ca_file=args.smtp_ca_file,
    )
    if (relay.username is None) != (relay.password is None):
        raise SystemExit("--smtp-username-file and --smtp-password-file go together")
    verifier = Verifier(store, base_url=args.base_url, relay=relay)
    config = uvicorn.Config(
        create_app(verifier, forget_every=600),
        host=args.bind,
        port=args.port,
        access_log=False,
        proxy_headers=False,
        limit_concurrency=64,
        ssl_certfile=args.tls_cert,
        ssl_keyfile=args.tls_key,
    )
    uvicorn.Server(config).run()


def main():
    from .store import Store

    parser = argparse.ArgumentParser(prog="aweb-mailbox-verifier")
    parser.add_argument("--state", type=Path, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="Create the store and its statement key")
    commands.add_parser("public-key", help="Print the statement key issuers pin")
    service = commands.add_parser("serve")
    service.add_argument(
        "--base-url",
        required=True,
        help="The canonical base URL B issuers pin; the operations are served under its path",
    )
    service.add_argument("--bind", default="127.0.0.1")
    service.add_argument("--port", default=8082, type=int)
    service.add_argument("--tls-cert")
    service.add_argument("--tls-key")
    service.add_argument("--smtp-host", required=True)
    service.add_argument("--smtp-port", default=587, type=int)
    service.add_argument("--smtp-username-file", type=Path)
    service.add_argument("--smtp-password-file", type=Path)
    service.add_argument(
        "--smtp-ca-file", help="CA bundle for the relay's STARTTLS certificate"
    )
    service.add_argument("--mail-from", required=True)
    args = parser.parse_args()
    if args.command == "init":
        store = Store.create(args.state)
    else:
        store = Store.open(args.state)
    if args.command == "serve":
        serve(args, store)
        return
    print(json.dumps({"did_key": store.public_key()}, separators=(",", ":")))


if __name__ == "__main__":
    main()
