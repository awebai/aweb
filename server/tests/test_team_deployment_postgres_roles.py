"""The upgrade step that adds a role to a running bundled PostgreSQL
(OPERATIONS.md, "Before upgrading Secrets to the custody restore ledger")
must run the same statements postgres-roles.sh runs at first start."""

import re
from pathlib import Path

TEAM = Path(__file__).resolve().parents[2] / "deploy" / "team"


def sql_blocks(text: str) -> list[str]:
    return re.findall(r"<<'SQL'\n(.*?)\n\s*SQL\n", text, flags=re.S)


def normalized(block: str) -> list[str]:
    return [line.strip() for line in block.splitlines() if line.strip()]


def test_the_documented_role_block_is_the_first_start_scripts():
    script = sql_blocks((TEAM / "postgres-roles.sh").read_text(encoding="utf-8"))
    documented = sql_blocks((TEAM / "OPERATIONS.md").read_text(encoding="utf-8"))
    assert len(script) == 1, "postgres-roles.sh has one SQL block"
    assert len(documented) == 1, "OPERATIONS.md has one SQL block"
    assert normalized(documented[0]) == normalized(script[0])


def test_the_documented_block_reads_the_password_from_the_roles_file():
    operations = (TEAM / "OPERATIONS.md").read_text(encoding="utf-8")
    assert (
        "-v role=secretsledger -v file=/run/secrets/postgres/roles/secretsledger"
        in operations
    )
    assert (
        "postgresql://secretsledger:<password>@postgres:5432/secretsledger"
        in operations
    )
