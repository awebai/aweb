# Generated from docs/vectors/organisation-operations-v1.json by
# scripts/check_vector_provenance.py --sync-runtime-catalogues; the check
# refuses any other text.
from enum import StrEnum
from typing import Final, Literal

EDITION: Final[Literal[1]]
SHA256: Final[Literal["64c7780e98f8f41ad62e1fa937c57bd709583cd354377dfabc9a78010f51af82"]]
RESOURCE: Final[Literal["organisation-operations-v1.json"]]

class OperationCatalogueUnavailable(Exception):
    code: str

def read_operations(data: bytes) -> tuple[str, ...]: ...

class Operation(StrEnum):
    ADMINS_ADMIT = "admins.admit"
    ADMINS_REMOVE = "admins.remove"
    AGENTS_CREATE = "agents.create"
    IDS_REVOKE = "ids.revoke"
    MEMBERS_ADMIT = "members.admit"
    MEMBERS_REMOVE = "members.remove"
    TEAMS_CREATE = "teams.create"
    TEAMS_DELETE = "teams.delete"
    TEAMS_ROTATE = "teams.rotate"
    TEAMS_VISIBILITY = "teams.visibility"
