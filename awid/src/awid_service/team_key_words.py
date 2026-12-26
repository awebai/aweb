"""What a team says of its members' keys, stored and read.

docs/awid-sot.md, "Not trusted since". The rule is in ``awid.key_times``; here
are the words, whose keys a member has, and what may be said.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from awid.key_times import KeyTime, Word, WordKind, key_times


@dataclass(frozen=True)
class MemberKeys:
    """One member's keys under a team's name.

    ``log`` are those of their permanent ID, oldest first; ``named`` those that
    a certificate of theirs names, in the order in which they were issued, each
    with that certificate."""

    log: tuple[str, ...]
    named: dict[str, str]
    # The key that a certificate names now for the first time: theirs, and not
    # yet among ``named``.
    naming: str | None = None

    def __contains__(self, did_key: str) -> bool:
        return did_key in self.all

    @property
    def all(self) -> set[str]:
        return {*self.log, *self.named, *([self.naming] if self.naming else [])}


async def member_keys(
    tx,
    domain: str,
    team_name: str,
    *,
    did_aw: str | None,
    did_key: str,
    naming: str | None = None,
) -> MemberKeys:
    """The keys of the member with this permanent ID or, without one, this key.

    Their certificates are those of the same ID or key and those that
    ``replaces`` links to one of them. ``naming`` is the ID of the one that is
    being registered."""
    rows = await tx.fetch_all(
        """
        WITH RECURSIVE theirs AS (
            SELECT * FROM (
                SELECT c.id, c.team_uuid, c.certificate_id, c.replaces,
                       c.member_did_key, c.member_did_aw, c.issued_at
                FROM {{tables.team_certificates}} c
                WHERE c.revoked_at IS NOT NULL
                  AND c.revoked_domain = $1 AND c.revoked_team_name = $2
                  AND {{tables.team_member_identity}}(c.member_did_aw, c.member_did_key) = $3
                UNION ALL
                SELECT c.id, c.team_uuid, c.certificate_id, c.replaces,
                       c.member_did_key, c.member_did_aw, c.issued_at
                FROM {{tables.teams}} t
                JOIN {{tables.team_certificates}} c ON c.team_uuid = t.team_uuid
                WHERE t.domain = $1 AND t.name = $2 AND t.deleted_at IS NULL
                  AND c.revoked_at IS NULL
                  AND {{tables.team_member_identity}}(c.member_did_aw, c.member_did_key) = $3
            ) first
            UNION
            SELECT linked.* FROM theirs m CROSS JOIN LATERAL (
                SELECT c.id, c.team_uuid, c.certificate_id, c.replaces,
                       c.member_did_key, c.member_did_aw, c.issued_at
                FROM {{tables.team_certificates}} c
                WHERE c.team_uuid = m.team_uuid AND c.replaces = m.certificate_id
                UNION ALL
                SELECT c.id, c.team_uuid, c.certificate_id, c.replaces,
                       c.member_did_key, c.member_did_aw, c.issued_at
                FROM {{tables.team_certificates}} c
                WHERE c.team_uuid = m.team_uuid AND c.certificate_id = m.replaces
                UNION ALL
                SELECT c.id, c.team_uuid, c.certificate_id, c.replaces,
                       c.member_did_key, c.member_did_aw, c.issued_at
                FROM {{tables.team_certificates}} c
                WHERE c.revoked_at IS NOT NULL
                  AND c.revoked_domain = $1 AND c.revoked_team_name = $2
                  AND {{tables.team_member_identity}}(c.member_did_aw, c.member_did_key)
                      = {{tables.team_member_identity}}(m.member_did_aw, m.member_did_key)
                UNION ALL
                SELECT c.id, c.team_uuid, c.certificate_id, c.replaces,
                       c.member_did_key, c.member_did_aw, c.issued_at
                FROM {{tables.team_certificates}} c
                WHERE c.team_uuid = m.team_uuid AND c.revoked_at IS NULL
                  AND {{tables.team_member_identity}}(c.member_did_aw, c.member_did_key)
                      = {{tables.team_member_identity}}(m.member_did_aw, m.member_did_key)
            ) linked
        )
        SELECT certificate_id, member_did_key, member_did_aw FROM theirs
        ORDER BY issued_at, id
        """,
        domain,
        team_name,
        did_aw or did_key,
    )
    named: dict[str, str] = {}
    for row in rows:
        named.setdefault(row["member_did_key"], row["certificate_id"])
    ids = {row["member_did_aw"] for row in rows if row["member_did_aw"]}
    if did_aw:
        ids.add(did_aw)
    log = await tx.fetch_all(
        """
        SELECT new_did_key FROM {{tables.did_aw_log}}
        WHERE did_aw = ANY($1::text[]) ORDER BY did_aw, seq
        """,
        sorted(ids),
    )
    first = naming is not None and named.get(did_key) == naming
    if first:
        del named[did_key]
    return MemberKeys(
        tuple(row["new_did_key"] for row in log), named, did_key if first else None
    )


def word_of(row) -> Word:
    return Word(
        id=str(row["word_id"]),
        kind=WordKind(row["kind"]),
        said_at=row["said_at"],
        did_key=row["did_key"],
        since=row["since"],
        change=None if row["change_id"] is None else str(row["change_id"]),
    )


class KeyWords:
    """A team's words, in the transaction that adds to them. Either it holds the
    team's row FOR UPDATE, or it calls ``hold`` before it reads."""

    def __init__(self, tx, domain: str, team_name: str) -> None:
        self._tx, self._domain, self._name = tx, domain, team_name

    async def hold(self) -> None:
        """Take the next position of the team's list, whose lock is held until
        the commit: what is read after it is the newest there is."""
        await self._tx.execute(
            "SELECT {{tables.take_team_revocation_position}}($1, $2)",
            self._domain,
            self._name,
        )

    async def now(self) -> datetime:
        return await self._tx.fetch_value("SELECT clock_timestamp()")

    async def of(self, keys: MemberKeys) -> list[Word]:
        return await read_words(self._tx, self._domain, self._name, keys)

    async def times(self, keys: MemberKeys) -> dict[str, KeyTime | None]:
        return key_times(await self.of(keys), key_log=keys.log)

    async def say(
        self,
        keys: MemberKeys,
        kind: WordKind,
        did_key: str,
        *,
        since: datetime | None,
        certificate_id: str,
    ) -> None:
        """Add one word. A member's first brings before it a naming of each key
        that a certificate of theirs names already: the words alone then tell
        which key each one follows."""
        if not any(word.did_key for word in await self.of(keys)):
            for named, certificate in keys.named.items():
                await self._add(WordKind.NAMED, named, None, certificate)
        await self._add(kind, did_key, since, certificate_id)

    async def name(self, keys: MemberKeys, did_key: str, certificate_id: str) -> None:
        """A certificate names the key: a word only for a member who has one, and
        only the first time."""
        words = [word for word in await self.of(keys) if word.did_key]
        if words and not any(
            word.kind is WordKind.NAMED and word.did_key == did_key for word in words
        ):
            await self._add(WordKind.NAMED, did_key, None, certificate_id)

    async def _add(
        self,
        kind: WordKind,
        did_key: str | None,
        since: datetime | None,
        certificate_id: str | None,
        change_id: UUID | None = None,
    ) -> None:
        await self._tx.execute(
            """
            INSERT INTO {{tables.team_key_words}}
                (domain, team_name, position, kind, did_key, since, certificate_id,
                 change_id)
            VALUES ($1, $2, {{tables.take_team_revocation_position}}($1, $2),
                    $3, $4, $5, $6, $7)
            """,
            self._domain,
            self._name,
            kind.value,
            did_key,
            since,
            certificate_id,
            change_id,
        )


async def has_words(db, domain: str, team_name: str) -> bool:
    """Whether the team has said anything of a key: most never have."""
    return await db.fetch_value(
        "SELECT EXISTS (SELECT 1 FROM {{tables.team_key_words}}"
        " WHERE domain = $1 AND team_name = $2)",
        domain,
        team_name,
    )


async def read_words(db, domain: str, team_name: str, keys: MemberKeys) -> list[Word]:
    """The words for a member's keys and the changes of the team's key."""
    wanted: Sequence[str] = sorted(keys.all)
    rows = await db.fetch_all(
        """
        SELECT word_id, kind, did_key, since, change_id, said_at
        FROM {{tables.team_key_words}}
        WHERE domain = $1 AND team_name = $2
          AND (did_key = ANY($3::text[]) OR did_key IS NULL)
        ORDER BY position, ordinal
        """,
        domain,
        team_name,
        wanted,
    )
    return [word_of(row) for row in rows]
