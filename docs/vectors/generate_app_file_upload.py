"""Regenerate app-file-upload-v1.json with the AWID SDK.

Run from the repository root:
    uv run --project awid python docs/vectors/generate_app_file_upload.py [--check]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path

from awid.signing import canonical_json_bytes, sign_message
from awid.team_certificate import issue_team_certificate

HERE = Path(__file__).resolve().parent
OUTPUT = HERE / "app-file-upload-v1.json"
SOURCE_CASE = "oss_task_create_without_operation"
BODY = b"synthetic upload"
MEDIA_TYPE = "application/zip"


def build_vector() -> dict:
    envelope = json.loads((HERE / "team-auth-envelope-v2.json").read_bytes())
    source = next(case for case in envelope["cases"] if case["name"] == SOURCE_CASE)
    key = bytes.fromhex(source["seed_hex"])
    claims = {**source["payload"], "path": "/v1/uploads/articles?caption=exact%20bytes"}
    certificate_vectors = json.loads(
        (HERE / "team-certificate-verification-v1.json").read_bytes()
    )
    team_key = bytes.fromhex(certificate_vectors["keys"]["team"]["seed_hex"])
    certificate, certificate_header = issue_team_certificate(
        team_id=claims["team_id"],
        team_signing_key=team_key,
        member_did_key=source["did_key"],
        alias="upload-vector",
        certificate_id="a7ce0000-0000-4000-8000-000000000001",
        issued_at=claims["timestamp"],
    )

    def refusal(status: int, code: str, stage: str = "before_body") -> dict:
        return {"outcome": "refused", "status": status, "code": code, "stage": stage}

    def case(
        name: str,
        expected: dict,
        *,
        signed_bytes: bytes = BODY,
        body: bytes | None = None,
        content_type: str = MEDIA_TYPE,
        omit_claims: bool = False,
        change_headers: dict[str, str | None] | None = None,
    ) -> dict:
        payload = {**claims, "body_sha256": hashlib.sha256(signed_bytes).hexdigest()}
        if not omit_claims:
            payload.update(
                body_length=len(signed_bytes), body_content_type=content_type
            )
        canonical = canonical_json_bytes(payload)
        signed_payload = (
            base64.urlsafe_b64encode(canonical).rstrip(b"=").decode("ascii")
        )
        signature = sign_message(key, canonical)
        headers = {
            "Authorization": f"DIDKey {source['did_key']} {signature}",
            "X-AWEB-Timestamp": claims["timestamp"],
            "X-AWEB-Signed-Payload": signed_payload,
            "X-AWID-Team-Certificate": certificate_header,
            "Content-Length": str(len(signed_bytes)),
            "Content-Type": content_type,
            "Expect": "100-continue",
            **(change_headers or {}),
        }
        return {
            "name": name,
            "headers": [
                [name, value] for name, value in headers.items() if value is not None
            ],
            "payload": payload,
            "canonical_payload": canonical.decode("utf-8"),
            "signed_payload_b64url": signed_payload,
            "signature_b64": signature,
            "body_b64": base64.b64encode(signed_bytes if body is None else body).decode(
                "ascii"
            ),
            "expected": expected,
        }

    length = refusal(400, "body_length_mismatch", "after_body")
    return {
        "version": 1,
        "member_key_source": {
            "vector": "team-auth-envelope-v2.json",
            "case": SOURCE_CASE,
        },
        "now": "2026-06-12T10:00:30Z",
        "team": {
            "id": certificate["team_id"],
            "did_key": certificate["team_did_key"],
            "active_certificate_id": certificate["certificate_id"],
        },
        "route": {
            "origin": claims["aud"],
            "method": claims["method"],
            "target": claims["path"],
            "body": {
                "mode": "file",
                "raw_param": "file",
                "content_types": [MEDIA_TYPE, "application/octet-stream"],
                "max_bytes": 16,
            },
        },
        "cases": [
            case(
                "file_at_limit",
                {
                    "outcome": "accepted",
                    "sha256": hashlib.sha256(BODY).hexdigest(),
                    "length": len(BODY),
                    "content_type": MEDIA_TYPE,
                },
            ),
            case(
                "no_content_length",
                refusal(411, "length_required"),
                change_headers={"Content-Length": None},
            ),
            case(
                "chunked",
                refusal(411, "length_required"),
                change_headers={"Content-Length": None, "Transfer-Encoding": "chunked"},
            ),
            case(
                "content_encoding",
                refusal(415, "content_encoding_unsupported"),
                change_headers={"Content-Encoding": "gzip"},
            ),
            case(
                "file_claims_missing",
                refusal(400, "file_claims_missing"),
                omit_claims=True,
            ),
            case(
                "signed_length_differs",
                refusal(400, "body_length_mismatch"),
                change_headers={"Content-Length": "15"},
            ),
            case(
                "over_tool_limit",
                refusal(413, "body_too_large"),
                signed_bytes=BODY + b"!",
            ),
            case(
                "unsupported_media_type",
                refusal(415, "unsupported_content_type"),
                content_type="image/png",
            ),
            case(
                "header_media_type_differs",
                refusal(415, "unsupported_content_type"),
                change_headers={"Content-Type": "application/octet-stream"},
            ),
            case("body_short", length, body=BODY[:-1]),
            case("body_long", length, body=BODY + b"!"),
            case(
                "body_digest_differs",
                refusal(400, "body_digest_mismatch", "after_body"),
                body=BODY[:-1] + b"!",
            ),
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    expected = (json.dumps(build_vector(), indent=2) + "\n").encode("utf-8")
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_bytes() != expected:
            raise SystemExit(f"{OUTPUT.name} differs from its generated bytes")
    else:
        OUTPUT.write_bytes(expected)


if __name__ == "__main__":
    main()
