"""Migrations 008 and 009: a schema 7 store gains invitation names and the
founding's one row."""

import sqlite3

import pytest
from aweb_key_holder.keys import KeyStore, Refused
from legacy_schema import remove_founding


def test_a_version_7_store_gains_names_and_voids_its_open_invitations(tmp_path):
    store = KeyStore.create(tmp_path / "private", organisation="example.test")
    columns = (
        "name",
        "authorising_team",
        "inviter_certificate",
        "address",
        "registering",
    )
    with sqlite3.connect(store.directory / "holder.sqlite") as db:
        remove_founding(db)
        for column in columns:
            db.execute(f"ALTER TABLE issuance_invitations DROP COLUMN {column}")
        for invitation_id, request, response in (
            ("open", None, None),
            ("issued", b"request", b"response"),
        ):
            # unreachable-state: an invitation stored at schema 7, before invitations had names
            db.execute(
                "INSERT INTO issuance_invitations (invitation_id, recipient, policy, "
                "inviter, inviter_key, inviter_chain, created_at, expires_at, "
                "request, response) VALUES (?, 'bob@example.com', "
                "'independent_comparison', 'did:aw:a', 'did:key:a', '[]', 1, 2, ?, ?)",
                (invitation_id, request, response),
            )
        db.execute("PRAGMA user_version=7")
    with pytest.raises(Refused, match="schema_unavailable"):
        KeyStore.open(store.directory)
    store.migrate()
    with KeyStore.open(store.directory)._connection() as db:
        rows = {
            row["invitation_id"]: row
            for row in db.execute("SELECT * FROM issuance_invitations")
        }
    assert rows["open"]["void"] == 1 and rows["issued"]["void"] == 0
    assert all(rows["issued"][column] is None for column in columns)
    with KeyStore.open(store.directory)._connection() as db:
        assert db.execute("SELECT count(*) FROM founding").fetchone()[0] == 0
