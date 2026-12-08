"""The verifier's own SQLite store: its statement key, challenges and the
events its limits count. Nothing here is shared with an issuer."""

import os
import sqlite3
import stat
from contextlib import contextmanager
from importlib.resources import files
from pathlib import Path

from awid.did import did_from_public_key, generate_keypair

SCHEMA_VERSION = 1


class Unavailable(Exception):
    """The store cannot be read or written now."""


class Store:
    def __init__(self, directory):
        self.directory = Path(directory).absolute()

    @classmethod
    def create(cls, directory):
        store = cls(directory)
        try:
            store.directory.mkdir(mode=0o700)
        except FileExistsError as error:
            raise FileExistsError(f"{store.directory} already exists") from error
        database = store.directory / "verifier.sqlite"
        os.close(os.open(database, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        seed, public_key = generate_keypair()
        with sqlite3.connect(database) as db:
            db.executescript(
                files(__package__).joinpath("migrations/001_challenges.sql").read_text()
            )
            db.execute(
                "INSERT INTO statement_key VALUES (?, ?)",
                (did_from_public_key(public_key), seed),
            )
        return cls.open(directory)

    @classmethod
    def open(cls, directory):
        store = cls(directory)
        with store.connection() as db:
            if db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
                raise Unavailable("schema_unavailable")
            if db.execute("SELECT count(*) FROM statement_key").fetchone()[0] != 1:
                raise Unavailable("key_unavailable")
        return store

    @contextmanager
    def connection(self):
        database = self.directory / "verifier.sqlite"
        try:
            for path in (self.directory, database):
                if stat.S_IMODE(path.stat().st_mode) & 0o077:
                    raise Unavailable("storage_not_private")
            # Refuse a missing file rather than create an empty replacement.
            db = sqlite3.connect(database.as_uri() + "?mode=rw", uri=True, timeout=1)
        except (OSError, sqlite3.Error) as error:
            raise Unavailable("storage_unavailable") from error
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA synchronous=FULL")
            yield db
        except sqlite3.Error as error:
            raise Unavailable("storage_unavailable") from error
        finally:
            db.close()

    def public_key(self):
        with self.connection() as db:
            return db.execute("SELECT did_key FROM statement_key").fetchone()[0]

    def forget_expired(self, now):
        """Delete what retention no longer requires: completed challenges whose
        statement has expired, other challenges a day past their expiry, and
        events older than the longest limit window."""
        at = int(now.timestamp())
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "DELETE FROM challenges WHERE statement_expires_at <= ?"
                " OR (statement IS NULL AND expires_at <= ?)",
                (at, at - 24 * 3600),
            )
            db.execute("DELETE FROM events WHERE at <= ?", (at - 24 * 3600,))
            db.commit()

    def challenge_count(self):
        with self.connection() as db:
            return db.execute("SELECT count(*) FROM challenges").fetchone()[0]
