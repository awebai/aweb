"""Remove later schema objects when constructing a historical fixture."""


def remove_attestation_inventory(db):
    """Remove the version-six and later objects."""
    remove_issuance_invitations(db)
    db.execute("DROP VIEW active_attestation_inventory")
    db.execute("DROP TRIGGER attestation_inventory_remove_deleted")
    db.execute("DROP TRIGGER attestation_inventory_remove_retired")
    db.execute("DROP TABLE attestation_inventory")


def remove_issuance_invitations(db):
    """Remove the version-seven and later objects."""
    remove_team_admissions(db)
    db.execute("DROP TABLE issuance_invitations")


def remove_team_admissions(db):
    """Remove the version-eight objects."""
    db.execute("DROP TABLE team_admissions")
