"""Since when a team does not trust a member's key.

docs/awid-sot.md, "Not trusted since": what a team has said of its members'
keys is a list of words that is only added to. This works out from the whole
list which time counts now for each key of one member. The registry and every
server that reads the list use it, and nobody stores its result: when a word
falls, all that came after it is worked out again.

The words come in their order. At the registry that is the order in which it
took them. A server numbers them as it first read each one, by its ID: a
registry that lost its newest writes gives their positions again, and a word
that is new to the server came later than all it knew.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class WordKind(StrEnum):
    EFFECTIVE_FROM = "effective_from"
    TRUST_AGAIN = "trust_again"
    # A certificate named the key for the first time. A member's first word
    # brings one of these before it for each key that a certificate names then.
    NAMED = "named"
    # The team's own key was changed. With ``since`` it was stolen: the
    # trust_again words from that time up to the change count no more. Said
    # once more, with an earlier time, ``change`` is the ID of the change.
    TEAM_KEY_CHANGED = "team_key_changed"


@dataclass(frozen=True)
class Word:
    """One word of a team. ``said_at`` is the registry's time."""

    id: str
    kind: WordKind
    said_at: datetime
    did_key: str | None = None
    since: datetime | None = None
    change: str | None = None


@dataclass(frozen=True)
class KeyTime:
    """The key is not trusted since ``since``; ``word`` is the one that decides."""

    since: datetime
    word: Word


def _earlier(one: KeyTime | None, other: KeyTime | None) -> KeyTime | None:
    if one is None or other is None:
        return one or other
    return other if other.since < one.since else one


def fallen(words: Sequence[Word]) -> set[str]:
    """The IDs of the trust_again words that a stolen team key said."""
    order = {word.id: n for n, word in enumerate(words)}
    stolen = [
        # Without the change that it names, all that came before the word itself.
        (word.since, order.get(word.change or word.id, order[word.id]))
        for word in words
        if word.kind is WordKind.TEAM_KEY_CHANGED and word.since is not None
    ]
    return {
        word.id
        for n, word in enumerate(words)
        if word.kind is WordKind.TRUST_AGAIN
        and any(word.said_at >= since and n < change for since, change in stolen)
    }


def key_times(
    words: Sequence[Word], *, key_log: Sequence[str] = ()
) -> dict[str, KeyTime | None]:
    """The time that counts now for each key of one member, or None.

    ``words`` are the team's, or those for the member's keys and the changes of
    the team's key. ``key_log`` are the keys of the member's permanent ID, oldest
    first; empty for a member without one.
    """
    dropped = fallen(words)
    named_now: set[str] = set()
    own: dict[str, KeyTime | None] = {}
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
