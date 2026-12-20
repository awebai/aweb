"""Evidence read before a transaction, decided under its locks.

A native send keeps its policy decision through the message commit
(docs/identity-messaging-contract.md:104-108): the rows, their locks and the
decision live inside one transaction. The registry evidence that decision
uses (certificate standing, contact-domain opt-ins) is read over the network,
and a request must never hold a pooled connection, a transaction or a row lock
while it waits on the network.

``request_evidence()`` gives one request a private evidence store. The
request's policy preflight runs in it first, outside any transaction, and
reads the evidence the decision will need. Then ``RequestEvidence.commit``
runs the transaction sealed: an evidence read the store
cannot answer raises ``EvidenceMiss`` instead of touching the network, the
transaction rolls back, the miss is filled outside it, and the commit runs
again. A miss under the locks happens only when the locked rows name evidence
the preflight did not see (a certificate reissued, a membership added in
between); it is never answered with another pair's evidence.

The store lives for one call and is never shared across requests
(docs/aweb-sot.md:522-537 bounds the staleness the evidence owner accepts).
"""

from __future__ import annotations

from collections.abc import AsyncGenerator, Awaitable, Callable, Generator
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, TypeVar

from fastapi import HTTPException

T = TypeVar("T")

# A commit that misses this many times in one request is refused as retryable.
COMMIT_ATTEMPTS = 3

EVIDENCE_CHANGED_DETAIL = {"code": "evidence_changed", "retryable": True}


class EvidenceMiss(Exception):
    """A sealed read needs evidence the request has not read yet.

    Deliberately not an HTTPException: no policy handler may mistake it for an
    unavailable registry and decide on it.
    """

    def __init__(self, fill: Callable[[], Awaitable[None]]) -> None:
        super().__init__("request evidence is missing under the commit's locks")
        self.fill = fill


class EvidenceChanged(HTTPException):
    """The evidence kept changing between reads and locks; the client retries."""

    def __init__(self) -> None:
        super().__init__(
            status_code=503,
            detail=EVIDENCE_CHANGED_DETAIL,
            headers={"Retry-After": "1"},
        )


@dataclass
class RequestEvidence:
    """One request's evidence: entries by key, and whether reads are sealed."""

    entries: dict[Any, Any] = field(default_factory=dict)
    sealed: bool = False

    async def commit(self, commit: Callable[[], Awaitable[T]]) -> T:
        """Run ``commit`` with every evidence read sealed.

        ``commit`` opens and ends its own transaction, so an ``EvidenceMiss``
        raised inside it rolls the transaction back before the miss is filled,
        outside any transaction, and the commit runs again.
        """
        for _ in range(COMMIT_ATTEMPTS):
            try:
                with self._sealed():
                    return await commit()
            except EvidenceMiss as miss:
                fill = miss.fill
            await fill()
        raise EvidenceChanged()

    @contextmanager
    def _sealed(self) -> Generator[None]:
        previous, self.sealed = self.sealed, True
        try:
            yield
        finally:
            self.sealed = previous


_active: ContextVar[RequestEvidence | None] = ContextVar(
    "aweb_request_evidence", default=None
)


def active_request_evidence() -> RequestEvidence | None:
    """The calling request's evidence store, or None outside request_evidence()."""
    return _active.get()


@asynccontextmanager
async def request_evidence() -> AsyncGenerator[RequestEvidence]:
    """One request's evidence store: reads inside it, before ``commit``, fill it."""
    evidence = RequestEvidence()
    token = _active.set(evidence)
    try:
        yield evidence
    finally:
        _active.reset(token)


async def sealed_commit(commit: Callable[[], Awaitable[T]]) -> T:
    """Run one transaction of the current request with its evidence reads sealed."""
    evidence = _active.get()
    if evidence is None:
        raise RuntimeError("sealed_commit runs inside request_evidence()")
    return await evidence.commit(commit)


async def read_request_evidence(key: Any, fetch: Callable[[], Awaitable[T]]) -> T:
    """``fetch()`` once per request, before the commit; never under its locks.

    Outside request_evidence() this is ``fetch()``. Inside, the first read
    fills the store, an error included, and later reads return the same answer
    or raise the same error; a sealed read the store cannot answer raises
    EvidenceMiss.
    """
    evidence = _active.get()
    if evidence is None:
        return await fetch()
    if key not in evidence.entries:

        async def fill() -> None:
            try:
                evidence.entries[key] = await fetch()
            except Exception as exc:  # noqa: BLE001 - raised again where it was asked
                evidence.entries[key] = exc

        if evidence.sealed:
            raise EvidenceMiss(fill)
        await fill()
    found = evidence.entries[key]
    if isinstance(found, Exception):
        raise found
    return found
