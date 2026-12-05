"""Enforce one public conformance-vector authority and explicit local fixtures,
and keep each runtime catalogue's package resources equal to its authority."""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import tokenize
import json
import re
import subprocess
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

PUBLIC_ROOT = PurePosixPath("docs/vectors")
# The federation pre-activation harness's public inputs, held to their exact
# bytes. The harness manifest records the same digests, but a change can
# rewrite the manifest together with the file; this table is the one absolute
# record of the ACKed bytes.
PREACTIVATION_INPUT_PINS = {
    PUBLIC_ROOT / "federation-origin-ip-v1.json": (
        15231,
        "503136cce893f63f0b7fe21525e0de03b873dae2d043debe1b80756c0fe66e43",
    ),
    PUBLIC_ROOT / "federation-discovery-v1.json": (
        18774,
        "42fc649d28f097d22073d10e01c800ca653e177ec055a9cd2f40b047eb6a22da",
    ),
    PUBLIC_ROOT / "federation-authority-state-v1.json": (
        25085,
        "f47996006465b825a876621468dd651c1d15e8d0177c2e021e63a103c97f4e28",
    ),
    PUBLIC_ROOT / "identity-log-v1.json": (
        4169,
        "bf49643f2986753ec91297b928f23ddeaa84a9138b65fa21fd9708b9d7df552e",
    ),
    PUBLIC_ROOT / "message-signing-v1.json": (
        2558,
        "c19418cf505c22c4782b9840f89a2dabea02751515c4a59a014f520ba152bc92",
    ),
    PUBLIC_ROOT / "e2ee-v2-cross-language.json": (
        11591,
        "6aacf482e22889f633d6bbf91b327d61837fe48ec54769924defbb4ccb2b6339",
    ),
}
EXPECTED_VECTOR_ROOTS = {
    PurePosixPath("cli/go/internal/conformance/vectors"),
    PUBLIC_ROOT,
    PurePosixPath("test-vectors"),
}
MANAGED_PUBLIC_COPIES = {
    PurePosixPath("cli/go/internal/conformance/vectors/team-auth-envelope-v2.json"): (
        PUBLIC_ROOT / "team-auth-envelope-v2.json"
    ),
}


@dataclass(frozen=True)
class RuntimeCatalogue:
    """Production catalogue data, not a test vector: its authority in
    docs/vectors is held to exact bytes, and each package that reads it at run
    time ships a tracked, byte-identical resource (written by
    --sync-runtime-catalogues). Each reader states the edition and digest it
    accepts with these exact markers. Each type stub is generated from the
    authority's bytes, and nothing else is accepted in its place."""

    size: int
    sha256: str
    resources: tuple[PurePosixPath, ...]
    readers: Mapping[PurePosixPath, tuple[str, ...]]
    stubs: Mapping[PurePosixPath, Callable[[bytes], bytes]]


def _organisation_operations_stub(body: bytes) -> bytes:
    """The type stub of awid.organisation_operations for the catalogue ``body``:
    the edition, digest and resource as literals, and one Operation member per
    name, spelt as the runtime spells it (upper case, dots as underscores)."""
    catalogue = json.loads(body)
    members = "".join(
        f'    {name.upper().replace(".", "_")} = "{name}"\n'
        for name in catalogue["operations"]
    )
    return (
        "# Generated from docs/vectors/organisation-operations-v1.json by\n"
        "# scripts/check_vector_provenance.py --sync-runtime-catalogues; the check\n"
        "# refuses any other text.\n"
        "from enum import StrEnum\n"
        "from typing import Final, Literal\n"
        "\n"
        f"EDITION: Final[Literal[{catalogue['v']}]]\n"
        f'SHA256: Final[Literal["{hashlib.sha256(body).hexdigest()}"]]\n'
        'RESOURCE: Final[Literal["organisation-operations-v1.json"]]\n'
        "\n"
        "class OperationCatalogueUnavailable(Exception):\n"
        "    code: str\n"
        "\n"
        "def read_operations(data: bytes) -> tuple[str, ...]: ...\n"
        "\n"
        "class Operation(StrEnum):\n"
        f"{members}"
    ).encode()


ORGANISATION_OPERATIONS_SHA256 = (
    "64c7780e98f8f41ad62e1fa937c57bd709583cd354377dfabc9a78010f51af82"
)
RUNTIME_CATALOGUES = {
    PUBLIC_ROOT / "organisation-operations-v1.json": RuntimeCatalogue(
        size=180,
        sha256=ORGANISATION_OPERATIONS_SHA256,
        resources=(
            PurePosixPath("awid/src/awid/data/organisation-operations-v1.json"),
            PurePosixPath("cli/go/aweb/awid/data/organisation-operations-v1.json"),
        ),
        readers={
            PurePosixPath("awid/src/awid/organisation_operations.py"): (
                "EDITION = 1\n",
                f'SHA256 = "{ORGANISATION_OPERATIONS_SHA256}"\n',
                'files(__package__) / "data" / RESOURCE',
            ),
            PurePosixPath("cli/go/aweb/awid/organisation_operations.go"): (
                "const OrganisationOperationsEdition = 1\n",
                f'const OrganisationOperationsSHA256 = "{ORGANISATION_OPERATIONS_SHA256}"\n',
                "//go:embed data/organisation-operations-v1.json\n",
            ),
        },
        stubs={
            PurePosixPath(
                "awid/src/awid/organisation_operations.pyi"
            ): _organisation_operations_stub,
        },
    ),
}
RUNTIME_RESOURCES = {
    resource: authority
    for authority, catalogue in RUNTIME_CATALOGUES.items()
    for resource in catalogue.resources
}

# Copies of a public vector as main's frozen aw reads it, held to the exact
# bytes of origin/main. The authority in docs/vectors moves with the new
# registry; aw is frozen with the released one, so its test keeps these.
FROZEN_RELEASED_COPIES = {
    PurePosixPath("cli/go/awid/testdata/awid-controller-writes-v1.json"): (
        PUBLIC_ROOT / "awid-controller-writes-v1.json",
        17957,
        "71f287a1e8393c6fbde5f37bd598ac2137afa00406c773f177ddeed6a8e881ea",
    ),
}


@dataclass(frozen=True)
class ConsumerSpec:
    vector_names: frozenset[str]
    root_markers: tuple[str, ...]


def _consumer(names: str | Iterable[str], *root_markers: str) -> ConsumerSpec:
    if isinstance(names, str):
        names = (names,)
    return ConsumerSpec(frozenset(names), root_markers)


SERVER_CONSUMER = PurePosixPath("server/tests/test_identity_conformance_vectors.py")
GO_CONSUMER = PurePosixPath("cli/go/internal/conformance/conformance_test.go")
ROOT_CONSUMERS = {
    PurePosixPath("awid/tests/test_organisation_operations.py"): _consumer(
        "organisation-operations-v1.json",
        'Path(__file__).resolve().parents[2] / "docs" / "vectors" / "organisation-operations-v1.json"',
    ),
    PurePosixPath("awid/tests/test_organisation_operations_package.py"): _consumer(
        "organisation-operations-v1.json",
        'Path(__file__).resolve().parents[2] / "docs" / "vectors" / "organisation-operations-v1.json"',
    ),
    PurePosixPath("cli/go/aweb/awid/organisation_operations_test.go"): _consumer(
        "organisation-operations-v1.json",
        'filepath.Join("..", "..", "..", "..", "docs", "vectors", "organisation-operations-v1.json")',
    ),
    PurePosixPath("awid/tests/test_unowned_team_claim.py"): _consumer(
        "team-control-requests-v1.json",
        'Path(__file__).resolve().parents[2] / "docs" / "vectors"',
    ),
    PurePosixPath("server/tests/test_unowned_team_claim_registry.py"): _consumer(
        "team-control-requests-v1.json",
        'Path(__file__).resolve().parents[2] / "docs" / "vectors"',
    ),
    PurePosixPath("cli/go/awid/team_claim_artifact_test.go"): _consumer(
        "team-control-requests-v1.json",
        'filepath.Join("..", "..", "..", "docs", "vectors", "team-control-requests-v1.json")',
    ),
    PurePosixPath("cli/go/cmd/aw/claim_human_controller_test.go"): _consumer(
        "team-control-requests-v1.json",
        'filepath.Join("..", "..", "..", "..", "docs", "vectors", "team-control-requests-v1.json")',
    ),
    PurePosixPath("cli/go/cmd/aw/id_team_test.go"): _consumer(
        "team-control-requests-v1.json",
        'filepath.Join("..", "..", "..", "..", "docs", "vectors", "team-control-requests-v1.json")',
    ),
    PurePosixPath("cli/go/cmd/aw/team_invite_issuance_test.go"): _consumer(
        "cli-integration-codes-v1.json",
        'filepath.Join("..", "..", "..", "..", "docs", "vectors", "cli-integration-codes-v1.json")',
    ),
    PurePosixPath("awid/tests/test_point_encoding_components.py"): _consumer(
        "signature-point-encoding-v2.json",
        'Path(__file__).resolve().parents[2] / "docs" / "vectors"',
    ),
    PurePosixPath("cli/go/internal/signaturewire/point_encoding_test.go"): _consumer(
        "signature-point-encoding-v2.json",
        '"docs", "vectors", "signature-point-encoding-v2.json"',
    ),
    PurePosixPath(
        "packages/channel-core/test/point_encoding_components.test.ts"
    ): _consumer(
        "signature-point-encoding-v2.json",
        '"../../../docs/vectors/signature-point-encoding-v2.json"',
    ),
    PurePosixPath("awid/tests/test_signature_primitive_vectors.py"): _consumer(
        {
            "signature-primitives-v1.json",
            "message-signing-v1.json",
            "canonical-json-v1.json",
        },
        'Path(__file__).resolve().parents[2] / "docs" / "vectors"',
    ),
    PurePosixPath("cli/go/awid/signature_primitive_vectors_test.go"): _consumer(
        "signature-primitives-v1.json",
        '"docs", "vectors", "signature-primitives-v1.json"',
    ),
    PurePosixPath(
        "packages/channel-core/test/signature_primitive_vectors.test.ts"
    ): _consumer(
        {"signature-primitives-v1.json", "message-signing-v1.json"},
        '"../../../docs/vectors/signature-primitives-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/id_human_add_test.go"): _consumer(
        "id-certificates-v1.json",
        '"../../../../docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("cli/go/aweb/cmd/aweb/id_parent_person_import_test.go"): _consumer(
        "id-certificates-v1.json",
        '"../../../../../docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("server/tests/trust_web_cases.py"): _consumer(
        "trust-web-cases-v1.json",
        'Path(__file__).resolve().parents[2] / "docs/vectors/trust-web-cases-v1.json"',
    ),
    PurePosixPath("server/tests/test_human_chat_policy.py"): _consumer(
        "id-certificates-v1.json",
        'Path(__file__).resolve().parents[2] / "docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("server/tests/test_id_chain_request_auth.py"): _consumer(
        "id-certificates-v1.json",
        "Path(__file__).resolve().parents[2] / 'docs/vectors/id-certificates-v1.json'",
    ),
    PurePosixPath("awid/tests/test_cross_registry_python_verifier.py"): _consumer(
        "id-certificates-v1.json",
        "Path(__file__).resolve().parents[2]",
    ),
    PurePosixPath("awid/tests/id_tree_support.py"): _consumer(
        "id-certificates-v1.json",
        'Path(__file__).resolve().parents[2] / "docs" / "vectors"',
    ),
    PurePosixPath("awid/tests/test_id_key_response_vectors.py"): _consumer(
        "id-certificates-v1.json",
        "Path(__file__).resolve().parents[2] / 'docs/vectors/id-certificates-v1.json'",
    ),
    PurePosixPath("cli/go/internal/conformance/id_key_response_test.go"): _consumer(
        "id-certificates-v1.json",
        'readRootVector(t, "id-certificates-v1.json")',
    ),
    PurePosixPath("server/tests/test_id_tree_contact_replacement.py"): _consumer(
        "id-certificates-v1.json",
        "Path(__file__).resolve().parents[2] / 'docs/vectors/id-certificates-v1.json'",
    ),
    PurePosixPath("awid/tests/test_id_chain_vectors.py"): _consumer(
        "id-certificates-v1.json",
        'Path(__file__).resolve().parents[2] / "docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("cli/go/internal/conformance/id_chain_test.go"): _consumer(
        "id-certificates-v1.json",
        'readRootVector(t, "id-certificates-v1.json")',
    ),
    PurePosixPath("awid/tests/test_id_certificate_vectors.py"): _consumer(
        "id-certificates-v1.json",
        'Path(__file__).resolve().parents[2] / "docs" / "vectors"',
    ),
    PurePosixPath("awid/tests/test_id_certificate_request.py"): _consumer(
        "id-certificates-v1.json",
        'Path(__file__).resolve().parents[2] / "docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("cli/go/internal/conformance/id_certificates_test.go"): _consumer(
        "id-certificates-v1.json",
        'readRootVector(t, "id-certificates-v1.json")',
    ),
    PurePosixPath("cli/go/internal/conformance/human_key_backup_test.go"): _consumer(
        "id-certificates-v1.json",
        'readRootVector(t, "id-certificates-v1.json")',
    ),
    PurePosixPath("cli/go/internal/conformance/id_resign_test.go"): _consumer(
        "id-certificates-v1.json",
        'readRootVector(t, "id-certificates-v1.json")',
    ),
    PurePosixPath(
        "cli/go/internal/conformance/id_certificate_request_test.go"
    ): _consumer(
        "id-certificates-v1.json",
        'readRootVector(t, "id-certificates-v1.json")',
    ),
    PurePosixPath("cli/go/internal/conformance/id_child_resign_test.go"): _consumer(
        "id-certificates-v1.json",
        'readRootVector(t, "id-certificates-v1.json")',
    ),
    PurePosixPath("cli/go/internal/conformance/id_child_issue_test.go"): _consumer(
        "id-certificates-v1.json",
        'readRootVector(t, "id-certificates-v1.json")',
    ),
    PurePosixPath("cli/go/awid/id_status_client_test.go"): _consumer(
        "id-certificates-v1.json",
        'filepath.Join("..", "..", "..", "docs", "vectors", "id-certificates-v1.json")',
    ),
    PurePosixPath("cli/go/awconfig/id_chain_install_test.go"): _consumer(
        "id-certificates-v1.json",
        'filepath.Join("..", "..", "..", "docs", "vectors", "id-certificates-v1.json")',
    ),
    PurePosixPath("cli/go/awid/team_certificate_check_test.go"): _consumer(
        "team-certificate-verification-v1.json",
        'filepath.Join("..", "..", "..", "docs", "vectors", "team-certificate-verification-v1.json")',
    ),
    PurePosixPath("cli/go/awid/didkey_strict_test.go"): _consumer(
        "id-certificates-v1.json",
        'filepath.Join("..", "..", "..", "docs", "vectors", "id-certificates-v1.json")',
    ),
    PurePosixPath("cli/go/awid/controller_request_test.go"): _consumer(
        ("awid-controller-request-v2.json", "id-certificates-v1.json"),
        'filepath.Join("..", "..", "..", "docs", "vectors", "awid-controller-request-v2.json")',
    ),
    PurePosixPath("server/tests/test_human_channels_participants.py"): _consumer(
        "human-channels-participants-v1.json",
        "ROOT / 'docs/vectors/human-channels-participants-v1.json'",
    ),
    PurePosixPath("cli/go/awid/human_channels_participants_test.go"): _consumer(
        "human-channels-participants-v1.json",
        '"../../../docs/vectors/human-channels-participants-v1.json"',
    ),
    PurePosixPath("server/tests/test_human_channels_presence.py"): _consumer(
        "human-channels-presence-v1.json",
        "ROOT / 'docs/vectors/human-channels-presence-v1.json'",
    ),
    PurePosixPath("cli/go/awid/human_channels_presence_test.go"): _consumer(
        "human-channels-presence-v1.json",
        '"../../../docs/vectors/human-channels-presence-v1.json"',
    ),
    PurePosixPath("server/tests/test_human_channels_contract.py"): _consumer(
        {"human-channels-v1.json", "human-channels-profile-v1.json"},
        "ROOT / 'docs/vectors/human-channels-v1.json'",
        "ROOT / 'docs/vectors/human-channels-profile-v1.json'",
    ),
    PurePosixPath("cli/go/awid/human_channels_contract_test.go"): _consumer(
        {"human-channels-v1.json", "human-channels-profile-v1.json"},
        '"../../../docs/vectors/human-channels-v1.json"',
        '"../../../docs/vectors/human-channels-profile-v1.json"',
    ),
    PurePosixPath("cli/go/awid/app_task_authorization_test.go"): _consumer(
        "app-task-authorization-v1.json",
        '"../../../docs/vectors/app-task-authorization-v1.json"',
    ),
    PurePosixPath("cli/go/awid/page_proposal_test.go"): _consumer(
        "page-proposal-v1.json",
        '"../../../docs/vectors/page-proposal-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/hosted_creation_install_test.go"): _consumer(
        "id-certificates-v1.json",
        '"../../../../docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/id_create_parent_test.go"): _consumer(
        "id-certificates-v1.json",
        '"../../../../docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/id_adoption_test.go"): _consumer(
        "id-certificates-v1.json",
        '"../../../../docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/id_parent_test.go"): _consumer(
        "id-certificates-v1.json",
        '"../../../../docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/human_participation_integration_test.go"): _consumer(
        "id-certificates-v1.json",
        '"../../../../docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/id_human_test.go"): _consumer(
        "id-certificates-v1.json",
        '"../../../../docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/id_human_register_test.go"): _consumer(
        "id-certificates-v1.json",
        '"../../../../docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/id_child_test.go"): _consumer(
        "id-certificates-v1.json",
        '"../../../../docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/id_resign_test.go"): _consumer(
        "id-certificates-v1.json",
        '"../../../../docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/agent_status_test.go"): _consumer(
        "agent-status-v1.json",
        '"../../../../docs/vectors/agent-status-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/activity_hook_test.go"): _consumer(
        "agent-activity-v1.json",
        '"../../../../docs/vectors/agent-activity-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/who_test.go"): _consumer(
        "id-certificates-v1.json",
        '"../../../../docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("awid/tests/test_controller_write_vectors.py"): _consumer(
        "awid-controller-writes-v1.json",
        'Path(__file__).resolve().parents[2] / "docs" / "vectors" / "awid-controller-writes-v1.json"',
    ),
    PurePosixPath("cli/go/awid/controller_write_vectors_test.go"): _consumer(
        "awid-controller-writes-v1.json",
        'filepath.Join("testdata", "awid-controller-writes-v1.json")',
    ),
    PurePosixPath("awid/tests/test_controller_request_v2_http.py"): _consumer(
        "awid-controller-request-v2.json",
        "Path(__file__).resolve().parents[2] / 'docs' / 'vectors' / 'awid-controller-request-v2.json'",
    ),
    PurePosixPath("awid/tests/test_certificate_status.py"): _consumer(
        "team-certificate-status-v1.json",
        'Path(__file__).parents[2] / "docs" / "vectors" / "team-certificate-status-v1.json"',
    ),
    PurePosixPath("awid/tests/test_team_certificate_vectors.py"): _consumer(
        "team-certificate-verification-v1.json",
        '(Path(__file__).resolve().parents[2] / "docs/vectors/team-certificate-verification-v1.json")',
    ),
    PurePosixPath("server/tests/test_team_certificate_vectors.py"): _consumer(
        "team-certificate-verification-v1.json",
        '(Path(__file__).resolve().parents[2] / "docs/vectors/team-certificate-verification-v1.json")',
    ),
    PurePosixPath("awid/tests/test_principal_attestation_vectors.py"): _consumer(
        "principal-attestation-v1.json",
        'Path(__file__).parents[2] / "docs" / "vectors" / "principal-attestation-v1.json"',
    ),
    PurePosixPath("awid/tests/test_team_server_record.py"): _consumer(
        "team-server-record-v1.json",
        'Path(__file__).parents[2] / "docs" / "vectors" / "team-server-record-v1.json"',
    ),
    PurePosixPath("awid/tests/test_registry_team_server.py"): _consumer(
        "team-server-record-v1.json",
        'Path(__file__).parents[2] / "docs/vectors/team-server-record-v1.json"',
    ),
    PurePosixPath("cli/go/internal/conformance/attestation_records_test.go"): _consumer(
        "principal-attestation-v1.json",
        'readRootVector(t, "principal-attestation-v1.json")',
    ),
    PurePosixPath("cli/go/internal/conformance/team_server_record_test.go"): _consumer(
        "team-server-record-v1.json",
        'readRootVector(t, "team-server-record-v1.json")',
    ),
    PurePosixPath("awid/tests/test_a2a_publication_route.py"): _consumer(
        "a2a-awid-publication-v1.json",
        '_ROOT / "docs" / "vectors" / "a2a-awid-publication-v1.json"',
    ),
    PurePosixPath("awid/tests/test_atomic_claim.py"): _consumer(
        "atomic-address-claim-v1.json",
        'Path(__file__).parents[2] / "docs" / "vectors" / "atomic-address-claim-v1.json"',
    ),
    PurePosixPath("awid/tests/test_atomic_claim_route.py"): _consumer(
        "atomic-address-claim-conflict-codes-v1.json",
        '_ROOT / "docs" / "vectors" / "atomic-address-claim-conflict-codes-v1.json"',
    ),
    PurePosixPath("awid/tests/test_conformance_vectors.py"): _consumer(
        {
            "dns-txt-v1.json",
            "identity-log-v1.json",
            "message-signing-v1.json",
            "rotation-announcements-v1.json",
            "stable-id-v1.json",
        },
        '_VECTORS_DIR = _ROOT / "docs" / "vectors"',
    ),
    PurePosixPath("awid/tests/test_did.py"): _consumer(
        "identity-log-v1.json",
        '_IDENTITY_VECTOR = _ROOT / "docs" / "vectors" / "identity-log-v1.json"',
    ),
    PurePosixPath("awid/tests/test_did_key_from_signing_key.py"): _consumer(
        "identity-log-v1.json",
        'Path(__file__).resolve().parents[2] / "docs" / "vectors" / "identity-log-v1.json"',
    ),
    PurePosixPath("awid/tests/test_federation_authority_vectors.py"): _consumer(
        {
            "federation-authority-state-v1.json",
            "identity-log-negative-v1.json",
            "identity-log-raw-wire-v1.json",
            "identity-log-v1.json",
        },
        '_VECTORS = _ROOT / "docs" / "vectors"',
    ),
    PurePosixPath("awid/tests/test_external_authority.py"): _consumer(
        {
            "federation-discovery-v1.json",
            "federation-origin-ip-v1.json",
        },
        '_VECTORS = _ROOT / "docs" / "vectors"',
    ),
    PurePosixPath("awid/tests/test_external_registry.py"): _consumer(
        {"identity-log-raw-wire-v1.json", "identity-log-v1.json"},
        '_VECTORS = _ROOT / "docs" / "vectors"',
    ),
    PurePosixPath("awid/tests/test_identity_log_verify.py"): _consumer(
        {
            "identity-log-negative-v1.json",
            "identity-log-raw-wire-v1.json",
            "identity-log-v1.json",
        },
        '_VECTORS = _ROOT / "docs" / "vectors"',
    ),
    PurePosixPath("server/tests/test_e2ee_crypto_helpers.py"): _consumer(
        "e2ee-v2-cross-language.json",
        '_CROSS_LANGUAGE_VECTOR = _ROOT / "docs" / "vectors" / "e2ee-v2-cross-language.json"',
    ),
    PurePosixPath("server/tests/test_e2ee_strict_envelope.py"): _consumer(
        "e2ee-v2-cross-language.json",
        'Path(__file__).resolve().parents[2] / "docs/vectors/e2ee-v2-cross-language.json"',
    ),
    SERVER_CONSUMER: _consumer(
        {
            "dns-txt-v1.json",
            "identity-log-v1.json",
            "message-signing-v1.json",
            "rotation-announcements-v1.json",
            "stable-id-v1.json",
        },
        "_ROOT = Path(__file__).resolve().parents[2]",
        '_VECTORS_DIR = _ROOT / "docs" / "vectors"',
    ),
    PurePosixPath("server/tests/test_federation_authority_core.py"): _consumer(
        "federation-authority-state-v1.json",
        '_ROOT / "docs" / "vectors" / "federation-authority-state-v1.json"',
    ),
    PurePosixPath("server/tests/test_federation_authority_schema.py"): _consumer(
        "federation-authority-state-v1.json",
        '_ROOT / "docs" / "vectors" / "federation-authority-state-v1.json"',
    ),
    PurePosixPath("server/tests/test_federation_preactivation_harness.py"): _consumer(
        {
            "e2ee-v2-cross-language.json",
            "id-certificates-v1.json",
            "identity-log-v1.json",
            "message-signing-v1.json",
        },
        '_ROOT / "docs/vectors/id-certificates-v1.json"',
        '_ROOT / plaintext_meta["canonical_vector"]',
    ),
    PurePosixPath("scripts/check_federation_harness.py"): _consumer(
        {
            "e2ee-v2-cross-language.json",
            "federation-authority-state-v1.json",
            "federation-discovery-v1.json",
            "federation-origin-ip-v1.json",
            "identity-log-v1.json",
            "message-signing-v1.json",
        },
        "body = _read(root, path, overrides)",
    ),
    PurePosixPath("server/tests/test_team_auth_envelope.py"): _consumer(
        "team-auth-envelope-v2.json",
        'root / "docs" / "vectors" / "team-auth-envelope-v2.json"',
    ),
    PurePosixPath("scripts/vm-gate/tests/test_merak.py"): _consumer(
        "egress-address-v1.json",
        '/ "docs/vectors/egress-address-v1.json"',
    ),
    PurePosixPath("cli/go/internal/logschain/vectors_test.go"): _consumer(
        "logs-chain-v1.json",
        '"../../../../docs/vectors/logs-chain-v1.json"',
    ),
    PurePosixPath("cli/go/internal/logschain/bundle_vectors_test.go"): _consumer(
        "logs-export-v1.json",
        '"../../../../docs/vectors/logs-export-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/audit_verify_binary_test.go"): _consumer(
        "logs-export-v1.json",
        '"../../../../docs/vectors/logs-export-v1.json"',
    ),
    PurePosixPath(
        "cli/go/internal/appmanifest/owner_act_manifest_vectors_test.go"
    ): _consumer(
        "owner-act-delivery-v1.json",
        '"docs", "vectors", "owner-act-delivery-v1.json"',
    ),
    PurePosixPath("cli/go/awid/owneract_test.go"): _consumer(
        "owner-act-v1.json",
        '"../../../docs/vectors/owner-act-v1.json"',
    ),
    PurePosixPath("cli/go/awid/human_credential_test.go"): _consumer(
        "owner-act-delivery-v1.json",
        '"../../../docs/vectors/owner-act-delivery-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/app_holder_test.go"): _consumer(
        "owner-act-delivery-v1.json",
        '"../../../../docs/vectors/owner-act-delivery-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/app_human_test.go"): _consumer(
        "owner-act-delivery-v1.json",
        '"../../../../docs/vectors/owner-act-delivery-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/app_requester_test.go"): _consumer(
        "id-certificates-v1.json",
        '"../../../../docs/vectors/id-certificates-v1.json"',
    ),
    PurePosixPath("cli/go/cmd/aw/app_role_test.go"): _consumer(
        "owner-act-delivery-v1.json",
        '"../../../../docs/vectors/owner-act-delivery-v1.json"',
    ),
    PurePosixPath("cli/go/internal/hookevent/vectors_test.go"): _consumer(
        {
            "hook-catalog-v1.json",
            "hook-delivery-credential-v2.json",
            "hook-event-envelope-v1.json",
        },
        '"../../../../docs/vectors/hook-event-envelope-v1.json"',
        '"../../../../docs/vectors/hook-delivery-credential-v2.json"',
        '"../../../../docs/vectors/hook-catalog-v1.json"',
    ),
    PurePosixPath("cli/go/internal/a2a/card_test.go"): _consumer(
        {"a2a-v1.json", "canonical-json-v1.json"},
        'filepath.Join(root, "docs", "vectors", "a2a-v1.json")',
        'filepath.Join(root, "docs", "vectors", "canonical-json-v1.json")',
    ),
    PurePosixPath("cli/go/internal/a2agw/envelope_vector_test.go"): _consumer(
        "a2a-bridge-envelope-v0.json",
        'filepath.Join(root, "docs", "vectors", "a2a-bridge-envelope-v0.json")',
    ),
    PurePosixPath("cli/go/internal/a2agw/gateway_rpc_test.go"): _consumer(
        "a2a-v1.json",
        'os.ReadFile("../../../../docs/vectors/a2a-v1.json")',
    ),
    PurePosixPath("cli/go/awid/a2a_publication_test.go"): _consumer(
        "a2a-awid-publication-v1.json",
        'readDocsVector(t, "a2a-awid-publication-v1.json")',
    ),
    PurePosixPath("cli/go/awid/atomic_address_claim_test.go"): _consumer(
        {
            "atomic-address-claim-conflict-codes-v1.json",
            "atomic-address-claim-v1.json",
        },
        'filepath.Join("..", "..", "..", "docs", "vectors", name)',
    ),
    PurePosixPath("cli/go/awid/e2ee_cross_language_test.go"): _consumer(
        "e2ee-v2-cross-language.json",
        'filepath.Join("..", "..", "..", "docs", "vectors", "e2ee-v2-cross-language.json")',
    ),
    PurePosixPath("cli/go/awid/registry_register_test.go"): _consumer(
        "identity-log-v1.json",
        'filepath.Join(root, "docs", "vectors", "identity-log-v1.json")',
    ),
    PurePosixPath("cli/go/awid/federation_authority_test.go"): _consumer(
        {
            "federation-authority-state-v1.json",
            "federation-discovery-v1.json",
            "federation-origin-ip-v1.json",
            "identity-log-v1.json",
        },
        'filepath.Join("..", "..", "..", "docs", "vectors", name)',
    ),
    PurePosixPath("cli/go/awid/federation_external_registry_test.go"): _consumer(
        "identity-log-v1.json",
        'loadFederationVector(t, "identity-log-v1.json"',
    ),
    GO_CONSUMER: _consumer(
        {
            "a2a-awid-publication-v1.json",
            "a2a-v1.json",
            "identity-log-v1.json",
            "message-signing-v1.json",
            "rotation-announcements-v1.json",
            "stable-id-v1.json",
            "team-auth-envelope-v2.json",
        },
        'filepath.Join(root, "docs", "vectors", name)',
    ),
    PurePosixPath(
        "cli/go/internal/conformance/federation_authority_vectors_test.go"
    ): _consumer(
        {
            "federation-authority-state-v1.json",
            "federation-discovery-v1.json",
            "federation-origin-ip-v1.json",
            "identity-log-negative-v1.json",
            "identity-log-raw-wire-v1.json",
            "identity-log-v1.json",
        },
        "data := readRootVector(t, name)",
    ),
    PurePosixPath(
        "cli/go/internal/conformance/identity_log_negative_test.go"
    ): _consumer(
        "identity-log-negative-v1.json",
        'readRootVector(t, "identity-log-negative-v1.json")',
    ),
    PurePosixPath(
        "cli/go/internal/conformance/identity_log_raw_wire_test.go"
    ): _consumer(
        "identity-log-raw-wire-v1.json",
        'readRootVector(t, "identity-log-raw-wire-v1.json")',
    ),
    PurePosixPath("cli/go/internal/conformance/pin_store_raw_wire_test.go"): _consumer(
        "pin-store-raw-wire-v1.json",
        'readRootVector(t, "pin-store-raw-wire-v1.json")',
    ),
    PurePosixPath(
        "packages/channel-core/test/received_sender_trust.test.ts"
    ): _consumer(
        "identity-log-v1.json",
        'new URL("../../../docs/vectors/identity-log-v1.json", import.meta.url)',
    ),
    PurePosixPath("packages/channel-core/test/log_rollback.test.ts"): _consumer(
        "identity-log-v1.json",
        'join(testDir, "..", "..", "..", "docs", "vectors", "identity-log-v1.json")',
    ),
    PurePosixPath("packages/channel-core/test/encrypted_dispatch.test.ts"): _consumer(
        "e2ee-v2-cross-language.json",
        'new URL("../../../docs/vectors/e2ee-v2-cross-language.json", import.meta.url)',
    ),
    PurePosixPath(
        "packages/channel-core/test/id_certificates_codec.test.ts"
    ): _consumer(
        "id-certificates-v1.json",
        'new URL("../../../docs/vectors/id-certificates-v1.json", import.meta.url)',
    ),
    PurePosixPath(
        "packages/channel-core/test/id_certificates_disposition.test.ts"
    ): _consumer(
        "id-certificates-v1.json",
        'new URL("../../../docs/vectors/id-certificates-v1.json", import.meta.url)',
    ),
    PurePosixPath(
        "packages/channel-core/test/id_certificates_verify.test.ts"
    ): _consumer(
        "id-certificates-v1.json",
        'new URL("../../../docs/vectors/id-certificates-v1.json", import.meta.url)',
    ),
    PurePosixPath(
        "packages/channel-core/test/id_certificates_verify_probes.test.ts"
    ): _consumer(
        "id-certificates-v1.json",
        'new URL("../../../docs/vectors/id-certificates-v1.json", import.meta.url)',
    ),
    PurePosixPath(
        "packages/channel-core/test/id_signature_non_narrowing.test.ts"
    ): _consumer(
        "id-certificates-v1.json",
        'new URL("../../../docs/vectors/id-certificates-v1.json", import.meta.url)',
    ),
    PurePosixPath("packages/channel-core/test/received_id_chain.test.ts"): _consumer(
        "id-certificates-v1.json",
        'new URL("../../../docs/vectors/id-certificates-v1.json", import.meta.url)',
    ),
    PurePosixPath(
        "packages/channel-core/test/received_id_chain_dispatch.test.ts"
    ): _consumer(
        "id-certificates-v1.json",
        'new URL("../../../docs/vectors/id-certificates-v1.json", import.meta.url)',
    ),
    PurePosixPath("packages/channel-core/test/id_status_delegation.test.ts"): _consumer(
        "id-certificates-v1.json",
        'new URL("../../../docs/vectors/id-certificates-v1.json", import.meta.url)',
    ),
    PurePosixPath(
        "packages/channel-core/test/id_key_response_id_tree.test.ts"
    ): _consumer(
        "id-certificates-v1.json",
        'new URL("../../../docs/vectors/id-certificates-v1.json", import.meta.url)',
    ),
    PurePosixPath("packages/channel-core/test/pin_store_raw_wire.test.ts"): _consumer(
        "pin-store-raw-wire-v1.json",
        'join(testDir, "..", "..", "..", "docs", "vectors", "pin-store-raw-wire-v1.json")',
    ),
    PurePosixPath("packages/channel-core/test/request_auth_v2.test.ts"): _consumer(
        "team-auth-envelope-v2.json",
        'join(import.meta.dirname, "..", "..", "..", "docs", "vectors", "team-auth-envelope-v2.json")',
    ),
    PurePosixPath("packages/channel-core/test/registry.test.ts"): _consumer(
        {
            "dns-txt-v1.json",
            "identity-log-negative-v1.json",
            "identity-log-raw-wire-v1.json",
            "identity-log-v1.json",
        },
        'join(testDir, "..", "..", "..", "docs", "vectors", "dns-txt-v1.json")',
        'join(testDir, "..", "..", "..", "docs", "vectors", "identity-log-v1.json")',
        'join(testDir, "..", "..", "..", "docs", "vectors", "identity-log-raw-wire-v1.json")',
        'join(testDir, "..", "..", "..", "docs", "vectors", "identity-log-negative-v1.json")',
    ),
    PurePosixPath("awid/tests/test_canonical_json_vectors.py"): _consumer(
        "canonical-json-v1.json",
        'Path(__file__).parents[2] / "docs" / "vectors" / "canonical-json-v1.json"',
    ),
    PurePosixPath("cli/go/awid/canonical_json_vector_test.go"): _consumer(
        "canonical-json-v1.json",
        'filepath.Join("..", "..", "..", "docs", "vectors", "canonical-json-v1.json")',
    ),
    PurePosixPath(
        "packages/channel-core/test/canonical_json_vector.test.ts"
    ): _consumer(
        "canonical-json-v1.json",
        'new URL("../../../docs/vectors/canonical-json-v1.json", import.meta.url)',
    ),
    PurePosixPath("cli/go/awid/request_envelope_as_message_test.go"): _consumer(
        {
            "message-display-binding-v1.json",
            "team-auth-envelope-v2.json",
        },
        'filepath.Join("..", "..", "..", "docs", "vectors", "team-auth-envelope-v2.json")',
        'filepath.Join("..", "..", "..", "docs", "vectors", "message-display-binding-v1.json")',
    ),
    PurePosixPath("cli/go/chat/stream_display_binding_test.go"): _consumer(
        "team-auth-envelope-v2.json",
        'filepath.Join("..", "..", "..", "docs", "vectors", "team-auth-envelope-v2.json")',
    ),
    PurePosixPath(
        "packages/channel-core/test/request_envelope_as_message.test.ts"
    ): _consumer(
        {
            "message-display-binding-v1.json",
            "team-auth-envelope-v2.json",
        },
        'new URL("../../../docs/vectors/team-auth-envelope-v2.json", import.meta.url)',
        'new URL("../../../docs/vectors/message-display-binding-v1.json", import.meta.url)',
    ),
    PurePosixPath("scripts/generate_federation_error_reference.py"): _consumer(
        "federation-authority-state-v1.json",
        'DEFAULT_VECTOR = ROOT / "docs/vectors/federation-authority-state-v1.json"',
    ),
    PurePosixPath("scripts/test_generate_federation_error_reference.py"): _consumer(
        "federation-authority-state-v1.json",
        'VECTOR = ROOT / "docs/vectors/federation-authority-state-v1.json"',
    ),
    PurePosixPath("cli/go/aweb/cmd/aweb/id_grant_test.go"): _consumer(
        "standing-integration-codes-v1.json",
        'filepath.Join("..", "..", "..", "..", "..", "docs", "vectors", "standing-integration-codes-v1.json")',
    ),
}
PACKAGE_GUARDS = {
    PurePosixPath("Makefile"): (
        "test-sot-source-inventories test-vector-provenance test-federation-error-reference test-federation-authority-mutations",
        "test-vector-provenance:",
        "python3 scripts/check_vector_provenance.py --self-test",
        "test-federation-error-reference:",
        "python3 scripts/generate_federation_error_reference.py --check",
    ),
    PurePosixPath("server/tests/test_package_data.py"): (
        '[uv, "build", "--out-dir", str(tmp_path)]',
        'tmp_path.glob("aweb-*.whl")',
        'tmp_path.glob("aweb-*.tar.gz")',
        'assert not any("/docs/vectors/" in name',
    ),
}
NON_CONSUMING_CODE_REFERENCES = {
    PurePosixPath("cli/go/aweb/cmd/aweb/wake.go"): (
        "docs/vectors/standing-wake-delta-v1.json",
    ),
    PurePosixPath("cli/go/aweb/cmd/aweb/wake_test.go"): (
        "docs/vectors/standing-wake-delta-v1.json",
    ),
    PurePosixPath("cli/go/aweb/internal/standingwake/store.go"): (
        "docs/vectors/standing-wake-delta-v1.json",
    ),
    PurePosixPath("cli/go/awid/registry_origin.go"): (
        "vectors/atomic-address-claim-v1.json",
    ),
    PurePosixPath("awid/src/awid/external_authority.py"): (
        "federation-origin-ip-v1.json",
    ),
    PurePosixPath("scripts/freeze_human_channels_presence.py"): (
        "docs/vectors/human-channels-presence-v1.json",
    ),
    PurePosixPath("scripts/freeze_human_channels_profile.py"): (
        "docs/vectors/human-channels-profile-v1.json",
        "docs/vectors/human-channels-v1.json",
    ),
    PurePosixPath("scripts/generate_team_certificate_vectors.py"): (
        "docs/vectors/team-certificate-verification-v1.json",
    ),
    PurePosixPath("scripts/generate_controller_write_vectors.py"): (
        "docs/vectors/awid-controller-writes-v1.json",
    ),
    PurePosixPath("cli/go/awid/human_channels_contract.go"): (
        "docs/vectors/human-channels-profile-v1.json",
    ),
}
# aweb's own copy of the Go packages it shares with the frozen aw (made by
# scripts/copy-aweb-go-packages.py, retained in commit c4d727c2f3) sits under
# cli/go/aweb/, one directory deeper than its source. A tracked copy is
# classified as its source is, with each repository-root path one directory
# deeper.
AWEB_COPY_ROOT = PurePosixPath("cli/go/aweb")
GO_ROOT = PurePosixPath("cli/go")


def _one_directory_deeper(marker: str) -> str:
    """Add one ".." argument to a filepath.Join run, or one "../" to a
    relative string; a marker with neither is unchanged."""
    deeper = re.sub(r'"\.\.",(\s*)', r'"..",\1"..",\1', marker, count=1)
    if deeper != marker:
        return deeper
    return re.sub(r'"((?:\.\./)+)', r'"../\1', marker, count=1)


def _with_aweb_copies(
    table: Mapping[PurePosixPath, object],
    tracked: set[PurePosixPath],
    classify: Callable[[object], object] = lambda value: value,
) -> dict[PurePosixPath, object]:
    copies = {
        AWEB_COPY_ROOT / path.relative_to(GO_ROOT): classify(value)
        for path, value in table.items()
        if path.is_relative_to(GO_ROOT)
        and not path.is_relative_to(AWEB_COPY_ROOT)
        and AWEB_COPY_ROOT / path.relative_to(GO_ROOT) in tracked
    }
    return {**table, **copies}


def _deeper_consumer(spec: ConsumerSpec) -> ConsumerSpec:
    return ConsumerSpec(
        spec.vector_names,
        tuple(_one_directory_deeper(marker) for marker in spec.root_markers),
    )


CODE_SUFFIXES = {".go", ".js", ".mjs", ".py", ".ts", ".tsx"}
TEXT_SUFFIXES = {
    ".go",
    ".html",
    ".js",
    ".json",
    ".md",
    ".mjs",
    ".py",
    ".sh",
    ".ts",
    ".tsx",
    ".txt",
    ".yaml",
    ".yml",
}


def _tracked_files(root: Path) -> tuple[PurePosixPath, ...]:
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        check=True,
        stdout=subprocess.PIPE,
    )
    tracked: list[PurePosixPath] = []
    for raw in result.stdout.split(b"\0"):
        if not raw:
            continue
        path = PurePosixPath(raw.decode("utf-8"))
        worktree_path = root / Path(*path.parts)
        if worktree_path.exists() or worktree_path.is_symlink():
            tracked.append(path)
    return tuple(tracked)


def _vector_root(path: PurePosixPath) -> PurePosixPath | None:
    parts = path.parts
    for index, part in enumerate(parts[:-1]):
        if part == "vectors" or part == "test-vectors" or part.endswith("-vectors"):
            return PurePosixPath(*parts[: index + 1])
    return None


def _reader(
    root: Path,
    overrides: Mapping[PurePosixPath, bytes] | None = None,
) -> Callable[[PurePosixPath], bytes]:
    override_bytes = overrides or {}

    def read(path: PurePosixPath) -> bytes:
        if path in override_bytes:
            return override_bytes[path]
        return (root / Path(*path.parts)).read_bytes()

    return read


def _python_tokens(source: str) -> tuple[tuple[int, str], ...] | None:
    """Keep Python syntax and literal values, ignoring formatting and comments."""
    ignored = {
        tokenize.ENCODING,
        tokenize.ENDMARKER,
        tokenize.NEWLINE,
        tokenize.NL,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.COMMENT,
    }
    result = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            if token.type in ignored:
                continue
            value = token.string
            if token.type == tokenize.STRING:
                try:
                    value = repr(ast.literal_eval(value))
                except (ValueError, SyntaxError):
                    # Older Python tokenizers retain an entire f-string token.
                    # It is not a literal path expression and cannot supply one.
                    value = token.string
            result.append((token.type, value))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return None
    return tuple(result)


def _root_marker_present(consumer: PurePosixPath, *, source: str, marker: str) -> bool:
    """Require the inventoried root expression without depending on quote style."""
    if consumer.suffix != ".py":
        return marker in source
    actual, expected = _python_tokens(source), _python_tokens(marker)
    if actual is None or not expected:
        return False
    return any(
        actual[index : index + len(expected)] == expected
        for index in range(len(actual) - len(expected) + 1)
    )


def check(
    root: Path,
    tracked: Iterable[PurePosixPath] | None = None,
    overrides: Mapping[PurePosixPath, bytes] | None = None,
) -> list[str]:
    tracked_files = tuple(tracked if tracked is not None else _tracked_files(root))
    tracked_set = set(tracked_files)
    read = _reader(root, overrides)
    failures: list[str] = []
    root_consumers = _with_aweb_copies(ROOT_CONSUMERS, tracked_set, _deeper_consumer)
    non_consuming_code_references = _with_aweb_copies(
        NON_CONSUMING_CODE_REFERENCES, tracked_set
    )
    frozen_released_copies = _with_aweb_copies(FROZEN_RELEASED_COPIES, tracked_set)

    vector_roots = {
        candidate for path in tracked_files if (candidate := _vector_root(path))
    }
    if vector_roots != EXPECTED_VECTOR_ROOTS:
        missing = sorted(str(path) for path in EXPECTED_VECTOR_ROOTS - vector_roots)
        extra = sorted(str(path) for path in vector_roots - EXPECTED_VECTOR_ROOTS)
        if missing:
            failures.append(f"missing classified vector roots: {', '.join(missing)}")
        if extra:
            failures.append(f"unclassified vector roots: {', '.join(extra)}")

    public_vectors = {
        path.name: path
        for path in tracked_files
        if path.parent == PUBLIC_ROOT and path.suffix == ".json"
    }
    if not public_vectors:
        failures.append("docs/vectors has no tracked JSON authority")

    public_payloads: dict[str, object] = {}
    for name, path in sorted(public_vectors.items()):
        try:
            public_payloads[name] = json.loads(read(path))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            failures.append(f"invalid public vector {path}: {exc}")

    for path in tracked_files:
        if (
            path.parent == PUBLIC_ROOT
            or path.suffix != ".json"
            or path in MANAGED_PUBLIC_COPIES
            or path in RUNTIME_RESOURCES
            or path in frozen_released_copies
        ):
            continue
        if path.name in public_vectors:
            failures.append(
                f"public vector mirror is forbidden: {path} duplicates {public_vectors[path.name]}"
            )
            continue
        try:
            payload = json.loads(read(path))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        for name, public_payload in public_payloads.items():
            if payload == public_payload:
                failures.append(
                    f"public vector content mirror is forbidden: {path} duplicates "
                    f"{public_vectors[name]}"
                )
                break

    readme_path = PUBLIC_ROOT / "README.md"
    if readme_path not in tracked_set:
        failures.append(f"missing public vector index: {readme_path}")
    else:
        readme = read(readme_path).decode("utf-8")
        for name in sorted(public_vectors):
            if f"`{name}`" not in readme:
                failures.append(f"public vector index omits {name}")

    for copy, authority in MANAGED_PUBLIC_COPIES.items():
        if copy not in tracked_set:
            failures.append(f"missing managed public-vector package copy: {copy}")
        elif authority not in tracked_set:
            failures.append(f"missing authority for managed package copy: {authority}")
        elif read(copy) != read(authority):
            failures.append(
                f"managed public-vector package copy differs from authority: {copy}"
            )

    required_files = (
        *root_consumers,
        *PACKAGE_GUARDS,
        *non_consuming_code_references,
    )
    for path in required_files:
        if path not in tracked_set:
            failures.append(f"missing declared vector consumer: {path}")

    for consumer, spec in root_consumers.items():
        if consumer not in tracked_set:
            continue
        source = read(consumer).decode("utf-8")
        referenced_names = frozenset(name for name in public_vectors if name in source)
        missing_names = sorted(spec.vector_names - referenced_names)
        unexpected_names = sorted(referenced_names - spec.vector_names)
        if missing_names:
            failures.append(
                f"{consumer} omits inventoried public vector references: {', '.join(missing_names)}"
            )
        if unexpected_names:
            failures.append(
                f"{consumer} has unclassified public vector references: {', '.join(unexpected_names)}"
            )
        for marker in spec.root_markers:
            if not _root_marker_present(consumer, source=source, marker=marker):
                failures.append(
                    f"{consumer} does not resolve the repository-root authority: {marker}"
                )

    classified_code_references = (
        set(root_consumers)
        | set(non_consuming_code_references)
        | {
            reader
            for catalogue in RUNTIME_CATALOGUES.values()
            for reader in catalogue.readers
        }
        | {PurePosixPath("scripts/check_vector_provenance.py")}
    )
    for path in tracked_files:
        if path.suffix not in CODE_SUFFIXES or path in classified_code_references:
            continue
        try:
            source = read(path).decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        unclassified_vector_names = sorted(
            name for name in public_vectors if name in source
        )
        if unclassified_vector_names:
            failures.append(
                f"unclassified public-vector code reference in {path}: "
                f"{', '.join(unclassified_vector_names)}"
            )

    for reference_guard, markers in non_consuming_code_references.items():
        if reference_guard not in tracked_set:
            continue
        source = read(reference_guard).decode("utf-8")
        for marker in markers:
            if marker not in source:
                failures.append(
                    f"{reference_guard} omits classified vector reference guard: {marker}"
                )

    for package_guard, markers in PACKAGE_GUARDS.items():
        if package_guard not in tracked_set:
            continue
        source = read(package_guard).decode("utf-8")
        for marker in markers:
            if marker not in source:
                failures.append(
                    f"{package_guard} omits vector package/build guard: {marker}"
                )

    if GO_CONSUMER in tracked_set:
        source = read(GO_CONSUMER).decode("utf-8")
        for name in sorted(public_vectors):
            marker = f'vectorsFS.ReadFile("vectors/{name}")'
            managed = PurePosixPath("cli/go/internal/conformance/vectors") / name
            if marker in source and managed not in MANAGED_PUBLIC_COPIES:
                failures.append(
                    f"{GO_CONSUMER} embeds public mirror {name} instead of reading root"
                )
        managed_marker = 'vectorsFS.ReadFile("vectors/team-auth-envelope-v2.json")'
        if managed_marker not in source:
            failures.append(
                f"{GO_CONSUMER} does not exercise the managed team-auth package copy"
            )

    stale_server_reference = "server/docs/" + "vectors/"
    root_mirror_reference = "cli/go/internal/conformance/" + "vectors/"
    for path in tracked_files:
        if path.suffix not in TEXT_SUFFIXES or path == PurePosixPath(
            "scripts/check_vector_provenance.py"
        ):
            continue
        try:
            text = read(path).decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if stale_server_reference in text:
            failures.append(f"stale server vector reference: {path}")
        for name in public_vectors:
            if root_mirror_reference + name not in text:
                continue
            failures.append(f"reference bypasses root authority for {name}: {path}")

    for path, (size, digest) in PREACTIVATION_INPUT_PINS.items():
        body = read(path)
        if len(body) != size or hashlib.sha256(body).hexdigest() != digest:
            failures.append(f"pre-activation input changed: {path}")

    failures.extend(_runtime_catalogue_failures(tracked_set, read))

    for copy, (authority, size, digest) in frozen_released_copies.items():
        if copy not in tracked_set:
            failures.append(f"missing frozen released copy: {copy}")
            continue
        if authority not in tracked_set:
            failures.append(f"missing authority for frozen released copy: {copy}")
        body = read(copy)
        if len(body) != size or hashlib.sha256(body).hexdigest() != digest:
            failures.append(f"frozen released copy changed: {copy}")

    return sorted(set(failures))


def _runtime_catalogue_failures(
    tracked: set[PurePosixPath], read: Callable[[PurePosixPath], bytes]
) -> list[str]:
    failures: list[str] = []
    for authority, catalogue in RUNTIME_CATALOGUES.items():
        if authority not in tracked:
            failures.append(f"missing runtime catalogue authority: {authority}")
            continue
        body = read(authority)
        if (
            len(body) != catalogue.size
            or hashlib.sha256(body).hexdigest() != catalogue.sha256
        ):
            failures.append(f"runtime catalogue authority changed: {authority}")
        for resource in catalogue.resources:
            if resource not in tracked:
                failures.append(f"missing runtime catalogue resource: {resource}")
            elif read(resource) != body:
                failures.append(
                    f"runtime catalogue resource differs from its authority: {resource}"
                )
        for reader, markers in catalogue.readers.items():
            if reader not in tracked:
                failures.append(f"missing runtime catalogue reader: {reader}")
                continue
            source = read(reader).decode("utf-8")
            for marker in markers:
                if marker not in source:
                    failures.append(
                        f"runtime catalogue reader does not state {marker.strip()!r}: {reader}"
                    )
        for stub, generate in catalogue.stubs.items():
            if stub not in tracked:
                failures.append(f"missing runtime catalogue stub: {stub}")
            elif read(stub) != generate(body):
                failures.append(
                    f"runtime catalogue stub differs from its generated text: {stub}"
                )
    return failures


def sync_runtime_catalogues(root: Path) -> list[PurePosixPath]:
    """Write each runtime resource and type stub from its authority; return the
    ones changed."""
    written = []
    for authority, catalogue in RUNTIME_CATALOGUES.items():
        body = read_bytes(root, authority)
        generated = {resource: body for resource in catalogue.resources} | {
            stub: generate(body) for stub, generate in catalogue.stubs.items()
        }
        for path, content in generated.items():
            target = root / Path(*path.parts)
            if target.is_file() and target.read_bytes() == content:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            written.append(path)
    return written


def _expect_mutation(
    label: str,
    root: Path,
    tracked: tuple[PurePosixPath, ...],
    *,
    add: tuple[PurePosixPath, ...] = (),
    overrides: Mapping[PurePosixPath, bytes] | None = None,
    expected: str,
) -> None:
    mutated = tracked + add
    failures = check(root, mutated, overrides)
    if not any(expected in failure for failure in failures):
        raise AssertionError(f"{label} mutation did not fail as expected: {failures}")
    print(f"ok: {label}")


def self_test(root: Path) -> None:
    tracked = _tracked_files(root)
    baseline = check(root, tracked)
    if baseline:
        raise AssertionError(f"baseline provenance check is not green: {baseline}")

    # aweb's copy of a consumer is classified as its source, one directory
    # deeper: the deeper root passes and the source's own depth is refused.
    source_consumer = PurePosixPath("cli/go/awid/team_claim_artifact_test.go")
    copy_consumer = AWEB_COPY_ROOT / source_consumer.relative_to(GO_ROOT)
    with_copy = tuple(dict.fromkeys((*tracked, copy_consumer)))
    source_bytes = read_bytes(root, source_consumer)
    deeper_copy = source_bytes.replace(
        b'filepath.Join("..", "..", "..", "docs"',
        b'filepath.Join("..", "..", "..", "..", "docs"',
    )
    if deeper_copy == source_bytes:
        raise AssertionError("copy control must deepen the consumer's root")
    if failures := check(root, with_copy, {copy_consumer: deeper_copy}):
        raise AssertionError(f"aweb copy one directory deeper refused: {failures}")
    _expect_mutation(
        "aweb copy reading at its source's depth",
        root,
        with_copy,
        overrides={copy_consumer: source_bytes},
        expected="does not resolve the repository-root authority",
    )

    formatted_consumer = PurePosixPath("server/tests/test_id_chain_request_auth.py")
    original = read_bytes(root, formatted_consumer)
    spellings = (
        b'"docs/vectors/id-certificates-v1.json"',
        b"'docs/vectors/id-certificates-v1.json'",
    )
    for quoted, opposite in (spellings, tuple(reversed(spellings))):
        # Start each variant from the other spelling, whichever source this
        # shared guard is composed with. Neither positive can be a no-op.
        base = original.replace(spellings[0], opposite).replace(spellings[1], opposite)
        alternate = base.replace(opposite, quoted)
        if alternate == base or ast.dump(ast.parse(alternate)) != ast.dump(
            ast.parse(base)
        ):
            raise AssertionError(
                "quote control must change bytes while preserving Python syntax"
            )
        failures = check(root, tracked, {formatted_consumer: alternate})
        if failures:
            raise AssertionError(
                f"equivalent formatted vector root refused: {failures}"
            )
    spaced = original.replace(
        b"Path(__file__).resolve().parents[2]",
        b"Path(\n    __file__\n).resolve().parents[2]",
    )
    if spaced == original or ast.dump(ast.parse(spaced)) != ast.dump(
        ast.parse(original)
    ):
        raise AssertionError(
            "whitespace control must change bytes while preserving Python syntax"
        )
    if failures := check(root, tracked, {formatted_consumer: spaced}):
        raise AssertionError(
            f"equivalent whitespace in vector root refused: {failures}"
        )
    with_fstring = original + b'\ndiagnostic = f"vector {len(ALICE)}"\n'
    if failures := check(root, tracked, {formatted_consumer: with_fstring}):
        raise AssertionError(f"ordinary f-string refused: {failures}")
    for label, alternate in (
        (
            "f-string-only Python root",
            b"marker = f\"Path(__file__).resolve().parents[2] / 'docs/vectors/id-certificates-v1.json'\"\n",
        ),
        ("wrong Python root", original.replace(b"parents[2]", b"parents[1]")),
        ("wrong Python path", original.replace(b"docs/vectors/", b"local-fixtures/")),
        ("comment-only Python root", b"# " + original.replace(b"\n", b"\n# ")),
    ):
        _expect_mutation(
            label,
            root,
            tracked,
            overrides={formatted_consumer: alternate},
            expected="does not resolve the repository-root authority",
        )

    _expect_mutation(
        "server hand copy",
        root,
        tracked,
        add=(PurePosixPath("server/docs/vectors/identity-log-v1.json"),),
        expected="public vector mirror is forbidden",
    )
    _expect_mutation(
        "Go embedded root mirror",
        root,
        tracked,
        add=(PurePosixPath("cli/go/internal/conformance/vectors/stable-id-v1.json"),),
        expected="public vector mirror is forbidden",
    )
    for managed_copy in MANAGED_PUBLIC_COPIES:
        _expect_mutation(
            f"divergent managed package copy {managed_copy}",
            root,
            tracked,
            overrides={managed_copy: read_bytes(root, managed_copy) + b"\n"},
            expected="managed public-vector package copy differs",
        )
    _expect_mutation(
        "unclassified vector root",
        root,
        tracked,
        add=(PurePosixPath("other/tests/vectors/private.json"),),
        expected="unclassified vector roots",
    )
    arbitrary_mirror = PurePosixPath("server/tests/fixtures/identity-log-v1.json")
    _expect_mutation(
        "arbitrary-directory public mirror",
        root,
        tracked,
        add=(arbitrary_mirror,),
        overrides={
            arbitrary_mirror: read_bytes(root, PUBLIC_ROOT / arbitrary_mirror.name)
        },
        expected="public vector mirror is forbidden",
    )
    renamed_mirror = PurePosixPath("server/tests/fixtures/copied-protocol.json")
    _expect_mutation(
        "renamed public content mirror",
        root,
        tracked,
        add=(renamed_mirror,),
        overrides={
            renamed_mirror: read_bytes(root, PUBLIC_ROOT / "identity-log-v1.json")
        },
        expected="public vector content mirror is forbidden",
    )
    unclassified_consumer = PurePosixPath("other/tests/test_public_vector.py")
    _expect_mutation(
        "unclassified public-vector consumer",
        root,
        tracked,
        add=(unclassified_consumer,),
        overrides={
            unclassified_consumer: b'Path("docs/vectors/identity-log-v1.json").read_text()\n'
        },
        expected="unclassified public-vector code reference",
    )
    a2a_consumer = PurePosixPath("cli/go/internal/a2agw/gateway_rpc_test.go")
    a2a_mirror = PurePosixPath("cli/go/internal/a2agw/testdata/a2a-v1.json")
    redirected = read_bytes(root, a2a_consumer).replace(
        b"../../../docs/vectors/a2a-v1.json",
        b"testdata/a2a-v1.json",
    )
    _expect_mutation(
        "omitted A2A consumer reroute",
        root,
        tracked,
        add=(a2a_mirror,),
        overrides={
            a2a_consumer: redirected,
            a2a_mirror: read_bytes(root, PUBLIC_ROOT / a2a_mirror.name),
        },
        expected="does not resolve the repository-root authority",
    )
    _expect_runtime_catalogue_mutations_refused(root, tracked)
    frozen_copy = next(iter(FROZEN_RELEASED_COPIES))
    _expect_mutation(
        "rewritten frozen released copy",
        root,
        tracked,
        overrides={frozen_copy: read_bytes(root, frozen_copy) + b"\n"},
        expected="frozen released copy changed",
    )
    _expect_rewritten_input_refused(root, tracked)


def _expect_runtime_catalogue_mutations_refused(
    root: Path, tracked: tuple[PurePosixPath, ...]
) -> None:
    for authority, catalogue in RUNTIME_CATALOGUES.items():
        body = read_bytes(root, authority)
        _expect_mutation(
            f"runtime catalogue authority edited {authority}",
            root,
            tracked,
            overrides={authority: body.replace(b'"v":1', b'"v":2')},
            expected=f"runtime catalogue authority changed: {authority}",
        )
        for resource in catalogue.resources:
            _expect_mutation(
                f"runtime resource of another edition {resource}",
                root,
                tracked,
                overrides={resource: body.replace(b'"v":1', b'"v":2')},
                expected=f"runtime catalogue resource differs from its authority: {resource}",
            )
            _expect_mutation(
                f"runtime resource missing {resource}",
                root,
                tuple(path for path in tracked if path != resource),
                expected=f"missing runtime catalogue resource: {resource}",
            )
        extra = PurePosixPath("cli/go/aweb/internal/catalogue") / authority.name
        _expect_mutation(
            f"extra runtime resource {extra}",
            root,
            tracked,
            add=(extra,),
            overrides={extra: body},
            expected="public vector mirror is forbidden",
        )
        renamed = PurePosixPath("awid/src/awid/data/operations.json")
        _expect_mutation(
            f"renamed runtime resource {renamed}",
            root,
            tracked,
            add=(renamed,),
            overrides={renamed: body},
            expected="public vector content mirror is forbidden",
        )
        for reader, markers in catalogue.readers.items():
            source = read_bytes(root, reader)
            for marker in markers:
                stale = source.replace(marker.encode(), b"")
                if stale == source:
                    raise AssertionError(f"{reader} does not hold {marker!r}")
                _expect_mutation(
                    f"runtime reader without {marker.strip()!r}",
                    root,
                    tracked,
                    overrides={reader: stale},
                    expected=f"runtime catalogue reader does not state {marker.strip()!r}",
                )
        for stub in catalogue.stubs:
            text = read_bytes(root, stub)
            for label, stale in (
                (
                    "a dropped member",
                    text.replace(b'    IDS_REVOKE = "ids.revoke"\n', b""),
                ),
                (
                    "a changed value",
                    text.replace(b'"teams.rotate"', b'"teams.rotated"'),
                ),
            ):
                if stale == text:
                    raise AssertionError(f"{stub} cannot be mutated with {label}")
                _expect_mutation(
                    f"runtime stub with {label} {stub}",
                    root,
                    tracked,
                    overrides={stub: stale},
                    expected=f"runtime catalogue stub differs from its generated text: {stub}",
                )
            _expect_mutation(
                f"runtime stub missing {stub}",
                root,
                tuple(path for path in tracked if path != stub),
                expected=f"missing runtime catalogue stub: {stub}",
            )
        unclassified = PurePosixPath("awid/src/awid/other_reader.py")
        _expect_mutation(
            "unclassified runtime catalogue reader",
            root,
            tracked,
            add=(unclassified,),
            overrides={
                unclassified: f'(files("awid") / "data" / "{authority.name}")\n'.encode()
            },
            expected="unclassified public-vector code reference",
        )


def _expect_rewritten_input_refused(
    root: Path, tracked: tuple[PurePosixPath, ...]
) -> None:
    # Rewrite a pinned input and refresh its digest in the harness manifest:
    # the harness's own manifest check then passes, and only the pin refuses.
    import check_federation_harness as harness

    pinned = next(iter(PREACTIVATION_INPUT_PINS))
    changed = read_bytes(root, pinned) + b"\n"

    def refresh(manifest: dict) -> None:
        for item in manifest["canonical_inputs"]:
            if item["path"] == str(pinned):
                item["bytes"] = len(changed)
                item["sha256"] = hashlib.sha256(changed).hexdigest()

    ((manifest_path, manifest),) = harness._manifest_mutation(root, refresh).items()
    accepted = harness.check(
        root, {Path(str(pinned)): changed, manifest_path: manifest}
    )
    if accepted:
        raise AssertionError(
            f"refreshed manifest was not accepted by the harness: {accepted}"
        )
    _expect_mutation(
        "pre-activation input rewritten with its manifest digest",
        root,
        tracked,
        overrides={pinned: changed},
        expected=f"pre-activation input changed: {pinned}",
    )


def read_bytes(root: Path, path: PurePosixPath) -> bytes:
    return (root / Path(*path.parts)).read_bytes()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument(
        "--sync-runtime-catalogues",
        action="store_true",
        help="write each runtime catalogue's package resources from its authority",
    )
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]

    if args.sync_runtime_catalogues:
        for resource in sync_runtime_catalogues(root):
            print(f"wrote {resource}")
        return 0

    if args.self_test:
        self_test(root)
        print("vector provenance mutation self-test passed")
        return 0

    failures = check(root)
    if failures:
        print("vector provenance check failed:", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print("vector provenance check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
