"""Control the journal insert clock in a disposable database."""

from aweb.recipient_changes import ChangeTarget, append_change_targets


async def append_aged_change(db, target: ChangeTarget, days: int) -> None:
    """Append via the product writer, with an older insertion timestamp."""
    async with db.transaction() as tx:
        await tx.fetch_value(
            "SELECT set_config('aweb_test.change_age_days', $1, true)", str(days)
        )
        await tx.execute(
            """ALTER TABLE {{tables.recipient_changes}} ALTER COLUMN created_at
               SET DEFAULT now() - make_interval(
                   days => current_setting('aweb_test.change_age_days')::int
               )"""
        )
        await append_change_targets(tx, [target])
        await tx.execute(
            """ALTER TABLE {{tables.recipient_changes}} ALTER COLUMN created_at
               SET DEFAULT now()"""
        )
