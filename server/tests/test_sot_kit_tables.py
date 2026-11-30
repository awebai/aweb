"""docs/aweb-sot.md lists the hooks kit tables the server applies.

The server applies the installed aweb-naapp's `aweb_naapp_hooks` migrations to
its own schema, so the inventory is checked against those installed migrations,
with the same extraction scripts/check_sot_source_inventories.py uses.
"""

import importlib.util
from importlib.resources import files
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SOT = REPO_ROOT / "docs/aweb-sot.md"
INVENTORY = "aweb-kit-tables"


def _inventories():
    spec = importlib.util.spec_from_file_location(
        "check_sot_source_inventories",
        REPO_ROOT / "scripts/check_sot_source_inventories.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _installed_kit_tables(inventories):
    return inventories.extract_sql_tables(
        Path(str(files("aweb_naapp.hooks") / "migrations"))
    )


def test_documented_kit_tables_match_the_installed_hooks_migrations():
    inventories = _inventories()
    documented, error = inventories._documented_inventory(SOT, INVENTORY)
    assert error is None, error
    assert documented == _installed_kit_tables(inventories)


def test_a_kit_table_missing_from_the_document_is_reported(tmp_path):
    inventories = _inventories()
    expected = _installed_kit_tables(inventories)
    assert expected, "the installed hooks kit declares no tables"
    stale = tmp_path / "aweb-sot.md"
    stale.write_text(
        f"<!-- BEGIN SOURCE INVENTORY: {INVENTORY} -->\n"
        f"<!-- END SOURCE INVENTORY: {INVENTORY} -->\n"
    )
    documented, error = inventories._documented_inventory(stale, INVENTORY)
    assert error is None, error
    assert documented != expected
    assert "missing=" in inventories._inventory_error(INVENTORY, expected, documented)
