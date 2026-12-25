"""Since when a team does not trust a member's key.

docs/awid-sot.md, "Not trusted since": what a team has said of its members'
keys is a list of words that is only added to. This works out from the whole
list, in its order, which time counts now for each key of one member. The
registry and every server that reads the list use it, and nobody stores its
result: when a word falls, all that came after it is worked out again.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class WordKind(StrEnum):
    EFFECTIVE_FROM = "effective_from"
    TRUST_AGAIN = "trust_again"
    # A certificate named the key for the first time.
    NAMED = "named"
    # The team's own key was stolen: ``since`` is the time from which its
    # trust_again words count no more, up to ``until``, the change of the key.
    TEAM_KEY_STOLEN = "team_key_stolen"


@dataclass(frozen=True)
class Word:
    """One word, at its place in the team's list.

    ``place`` orders the words: the position in the list, then the order within
    the transaction that took it. ``said_at`` is the registry's time."""

    id: str
    place: tuple[int, int]
    kind: WordKind
    said_at: datetime
    did_key: str | None = None
    since: datetime | None = None
    until: tuple[int, int] | None = None


@dataclass(frozen=True)
class KeyTime:
    """The key is not trusted since ``since``; ``word`` is the one that decides."""

    since: datetime
    word: Word


def _earlier(one: KeyTime | None, other: KeyTime | None) -> KeyTime | None:
    if one is None or other is None:
        return one or other
    return other if other.since < one.since else one


def fallen(words: Iterable[Word]) -> set[str]:
    """The IDs of the trust_again words that a stolen team key said."""
    words = list(words)
    stolen = [w for w in words if w.kind is WordKind.TEAM_KEY_STOLEN]
    return {
        word.id
        for word in words
        if word.kind is WordKind.TRUST_AGAIN
        and any(word.said_at >= s.since and word.place < s.until for s in stolen)
    }


def key_times(
    words: Iterable[Word], *, named: Iterable[str], key_log: Sequence[str] = ()
) -> dict[str, KeyTime | None]:
    """The time that counts now for each key of one member, or None.

    ``named`` are the keys that a certificate of the member names. One without a
    NAMED word was named before the member had any word. ``key_log`` are the keys
    of the member's permanent ID, oldest first; empty for a member without one.
    """
    words = sorted(words, key=lambda word: word.place)
    dropped = fallen(words)
    named_by_word = {w.did_key for w in words if w.kind is WordKind.NAMED}
    named_now = set(named) - named_by_word
    own: dict[str, KeyTime | None] = dict.fromkeys(named_now)
    # For a key that a trust_again named before any certificate did: what was
    # said since for the key that it follows.
    followed: dict[str, KeyTime | None] = {}

    def before(key: str) -> str | None:
        """The nearest earlier key of the ID that a certificate names."""
        if key not in key_log:
            return None
        earlier = key_log[: key_log.index(key)]
        return next((k for k in reversed(earlier) if k in named_now), None)

    def counts(key: str) -> KeyTime | None:
        if key in named_now:
            return own[key]
        if key in followed:
            return _earlier(own[key], followed[key])
        previous = before(key)
        return None if previous is None else own[previous]

    for word in words:
        key = word.did_key
        if key is None or word.id in dropped:
            continue
        if word.kind is WordKind.NAMED:
            if key not in named_now:
                own[key] = counts(key)
                named_now.add(key)
                followed.pop(key, None)
            continue
        said = None if word.since is None else KeyTime(word.since, word)
        followers = [k for k in followed if before(k) == key]
        if word.kind is WordKind.TRUST_AGAIN:
            own[key] = said
            if key not in named_now:
                followed[key] = None
            for follower in followers:
                followed[follower] = said
        elif word.kind is WordKind.EFFECTIVE_FROM:
            own[key] = _earlier(own.get(key), said)
            for follower in followers:
                followed[follower] = _earlier(followed[follower], said)

    keys = [*key_log, *own]
    return {key: counts(key) for key in dict.fromkeys(keys)}
