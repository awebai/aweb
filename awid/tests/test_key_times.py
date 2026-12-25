"""The time that counts now for a key, by the words of its team."""

from datetime import datetime, timedelta, timezone

from awid.key_times import Word, WordKind, fallen, key_times

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
NEVER = datetime(1970, 1, 1, tzinfo=timezone.utc)
K1, K2, K3, K4 = "K1", "K2", "K3", "K4"


def day(n):
    return T0 + timedelta(days=n)


class Team:
    """Words in the order they are said, one a day at the registry's clock."""

    def __init__(self):
        self.words = []

    def _say(self, kind, key=None, since=None, said_at=None, until=None):
        n = len(self.words) + 1
        word = Word(f"w{n}", (n, 0), kind, said_at or day(100 + n), key, since, until)
        self.words.append(word)
        return word

    def end(self, key, since, **said):
        return self._say(WordKind.EFFECTIVE_FROM, key, since, **said)

    def again(self, key, since=None, **said):
        return self._say(WordKind.TRUST_AGAIN, key, since, **said)

    def name(self, key):
        return self._say(WordKind.NAMED, key)

    def stolen(self, since, until=None):
        n = len(self.words) + 1
        return self._say(WordKind.TEAM_KEY_STOLEN, since=since, until=until or (n, 0))

    def times(self, *named, log=()):
        found = key_times(self.words, named=named, key_log=log)
        return {k: t and t.since for k, t in found.items()}


def test_the_earliest_time_counts_until_the_team_trusts_again():
    team = Team()
    assert team.times(K1) == {K1: None}
    team.end(K1, day(5))
    team.end(K1, day(3))
    team.end(K1, day(4))
    assert team.times(K1) == {K1: day(3)}
    team.again(K1, day(6))
    assert team.times(K1) == {K1: day(6)}
    team.again(K1)
    assert team.times(K1) == {K1: None}
    # Case 22: the time that a certificate carried before can be set again.
    team.end(K1, day(3))
    assert team.times(K1) == {K1: day(3)}


def test_the_order_of_the_list_decides_and_no_clock():
    team = Team()
    team.again(K1, said_at=day(200))
    team.end(K1, day(3), said_at=day(150))
    assert team.times(K1) == {K1: day(3)}


def test_a_key_that_no_certificate_names_follows_the_one_before_it():
    """Case 21: the thief gives the ID a key, and another."""
    log = (K1, K2, K3, K4)
    team = Team()
    team.end(K1, day(3))
    assert team.times(K1, log=log) == {k: day(3) for k in log}
    # The owner's K3, named with the word; the thief's K2 keeps the time.
    team.again(K3)
    team.name(K3)
    assert team.times(K1, K3, log=log) == {
        K1: day(3),
        K2: day(3),
        K3: None,
        K4: None,  # It follows K3.
    }


def test_naming_a_key_clears_nothing():
    """Cases 29 and 32: named with no word, as by a change of the team's key."""
    log = (K1, K2)
    team = Team()
    team.end(K1, day(3))
    team.name(K2)
    assert team.times(K1, K2, log=log) == {K1: day(3), K2: day(3)}
    # Its own from now on: a word for K1 is none for K2.
    team.again(K1)
    assert team.times(K1, K2, log=log) == {K1: None, K2: day(3)}
    team.again(K2)
    assert team.times(K1, K2, log=log) == {K1: None, K2: None}


def test_a_key_named_before_any_word_took_nothing_over():
    team = Team()
    team.end(K1, day(3))
    assert team.times(K1, K2, log=(K1, K2)) == {K1: day(3), K2: None}


def test_a_word_for_a_key_before_a_certificate_names_it():
    """Case 36."""
    log = (K1, K2)
    team = Team()
    team.end(K1, day(3))
    team.again(K2)
    assert team.times(K1, log=log) == {K1: day(3), K2: None}
    team.name(K2)
    assert team.times(K1, K2, log=log) == {K1: day(3), K2: None}

    # Until a certificate names it, what is said later for K1 counts for K2.
    team = Team()
    team.end(K1, day(3))
    team.again(K2)
    team.end(K1, day(2))
    assert team.times(K1, log=log) == {K1: day(2), K2: day(2)}
    team.again(K1)
    assert team.times(K1, log=log) == {K1: None, K2: None}


def test_a_member_without_a_permanent_id_takes_nothing_over():
    """Case 33: their new key is in no log with the old one."""
    team = Team()
    team.end(K1, day(3))
    team.name(K2)
    assert team.times(K1, K2) == {K1: day(3), K2: None}


def test_a_word_of_a_stolen_team_key_falls_and_all_after_it_is_worked_out_again():
    """Cases 24 and 34."""
    log = (K1, K2)
    team = Team()
    team.end(K1, day(3))
    honest = team.again(K2)
    team.end(K2, NEVER)
    owners = team.times(K1, K2, log=log)
    assert owners == {K1: day(3), K2: NEVER}
    thiefs = team.again(K1)
    assert team.times(K1, log=log)[K1] is None
    team.stolen(since=thiefs.said_at)
    assert fallen(team.words) == {thiefs.id}
    assert honest.id not in fallen(team.words)
    assert team.times(K1, log=log) == owners

    team = Team()
    team.end(K1, day(3))
    thiefs = team.again(K1)
    team.name(K2)
    assert team.times(K1, K2, log=log) == {K1: None, K2: None}
    change = team.stolen(since=thiefs.said_at)
    assert team.times(K1, K2, log=log) == {K1: day(3), K2: day(3)}
    # Case 35: TIME said once more, earlier; what came after the change stays.
    after = team.again(K1)
    team.stolen(since=day(1), until=change.place)
    assert fallen(team.words) == {thiefs.id}
    assert after.id not in fallen(team.words)
    assert team.times(K1, K2, log=log) == {K1: None, K2: day(3)}


def test_the_word_that_decides_is_given_with_the_time():
    team = Team()
    team.end(K1, day(5))
    first = team.end(K1, day(3))
    team.name(K2)
    found = key_times(team.words, named=(K1, K2), key_log=(K1, K2))
    assert found[K1].word == found[K2].word == first
