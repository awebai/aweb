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

    def __init__(self, *named):
        self.words = []
        for key in named:
            self.name(key)

    def _say(self, kind, key=None, since=None, said_at=None, change=None):
        n = len(self.words) + 1
        word = Word(f"w{n}", kind, said_at or day(100 + n), key, since, change)
        self.words.append(word)
        return word

    def end(self, key, since, **said):
        return self._say(WordKind.EFFECTIVE_FROM, key, since, **said)

    def again(self, key, since=None, **said):
        return self._say(WordKind.TRUST_AGAIN, key, since, **said)

    def name(self, key):
        return self._say(WordKind.NAMED, key)

    def team_key(self, since=None, change=None):
        return self._say(WordKind.TEAM_KEY_CHANGED, since=since, change=change)

    def times(self, *log):
        found = key_times(self.words, key_log=log)
        return {k: t and t.since for k, t in found.items()}


def test_the_earliest_time_counts_until_the_team_trusts_again():
    team = Team(K1)
    assert team.times() == {K1: None}
    team.end(K1, day(5))
    team.end(K1, day(3))
    team.end(K1, day(4))
    assert team.times() == {K1: day(3)}
    team.again(K1, day(6))
    assert team.times() == {K1: day(6)}
    team.again(K1)
    assert team.times() == {K1: None}
    # Case 22: the time that a certificate carried before can be set again.
    team.end(K1, day(3))
    assert team.times() == {K1: day(3)}


def test_the_order_of_the_list_decides_and_no_clock():
    team = Team(K1)
    team.again(K1, said_at=day(200))
    team.end(K1, day(3), said_at=day(150))
    assert team.times() == {K1: day(3)}


def test_a_key_that_no_certificate_names_follows_the_one_before_it():
    """Case 21: the thief gives the ID a key, and another."""
    log = (K1, K2, K3, K4)
    team = Team(K1)
    team.end(K1, day(3))
    assert team.times(*log) == {k: day(3) for k in log}
    # The owner's K3, named with the word; the thief's K2 keeps the time.
    team.again(K3)
    team.name(K3)
    assert team.times(*log) == {
        K1: day(3),
        K2: day(3),
        K3: None,
        K4: None,  # It follows K3.
    }


def test_naming_a_key_clears_nothing():
    """Cases 29 and 32: named with no word, as by a change of the team's key."""
    log = (K1, K2)
    team = Team(K1)
    team.end(K1, day(3))
    team.name(K2)
    assert team.times(*log) == {K1: day(3), K2: day(3)}
    # Its own from now on: a word for K1 is none for K2.
    team.again(K1)
    assert team.times(*log) == {K1: None, K2: day(3)}
    team.again(K2)
    assert team.times(*log) == {K1: None, K2: None}


def test_a_key_named_before_any_word_took_nothing_over():
    team = Team(K1, K2)
    team.end(K1, day(3))
    assert team.times(K1, K2) == {K1: day(3), K2: None}


def test_a_word_for_a_key_before_a_certificate_names_it():
    """Case 36."""
    log = (K1, K2)
    team = Team(K1)
    team.end(K1, day(3))
    team.again(K2)
    assert team.times(*log) == {K1: day(3), K2: None}
    team.name(K2)
    assert team.times(*log) == {K1: day(3), K2: None}

    # Until a certificate names it, what is said later for K1 counts for K2.
    team = Team(K1)
    team.end(K1, day(3))
    team.again(K2)
    team.end(K1, day(2))
    assert team.times(*log) == {K1: day(2), K2: day(2)}
    team.again(K1)
    assert team.times(*log) == {K1: None, K2: None}


def test_a_key_between_that_is_named_later():
    log = (K1, K2, K3)
    team = Team(K1)
    team.end(K1, day(3))
    team.again(K3)
    team.name(K2)
    # The time that K2 took over is nothing that was said since for K3.
    assert team.times(*log) == {K1: day(3), K2: day(3), K3: None}

    # What was said for K1 while K3 followed it goes on holding K3 back.
    team = Team(K1)
    team.end(K1, day(3))
    team.again(K3)
    team.end(K1, day(2))
    team.name(K2)
    assert team.times(*log) == {K1: day(2), K2: day(2), K3: day(2)}


def test_a_member_without_a_permanent_id_takes_nothing_over():
    """Case 33: their new key is in no log with the old one."""
    team = Team(K1)
    team.end(K1, day(3))
    team.name(K2)
    assert team.times() == {K1: day(3), K2: None}


def test_a_word_of_a_stolen_team_key_falls_and_all_after_it_is_worked_out_again():
    """Cases 24 and 34."""
    log = (K1, K2)
    team = Team(K1)
    team.end(K1, day(3))
    honest = team.again(K2)
    team.end(K1, NEVER)
    owners = team.times(*log)
    thiefs = team.again(K1)
    assert team.times(*log)[K1] is None
    team.team_key(since=thiefs.said_at)
    assert fallen(team.words) == {thiefs.id}
    assert honest.id not in fallen(team.words)
    assert team.times(*log) == owners == {K1: NEVER, K2: NEVER}

    team = Team(K1)
    team.end(K1, day(3))
    thiefs = team.again(K1)
    team.name(K2)
    assert team.times(*log) == {K1: None, K2: None}
    change = team.team_key()
    assert team.times(*log) == {K1: None, K2: None}, "an ordinary change"
    # Case 35: TIME said afterwards; what came after the change stays.
    after = team.again(K1, day(9))
    team.team_key(since=thiefs.said_at, change=change.id)
    assert fallen(team.words) == {thiefs.id}
    assert after.id not in fallen(team.words)
    assert team.times(*log) == {K1: day(9), K2: day(3)}


def test_a_change_that_the_reader_does_not_know():
    """It falls back to what came before the word that names it."""
    team = Team(K1)
    team.end(K1, day(3))
    word = team.again(K1)
    team.team_key(since=day(1), change="lost")
    assert fallen(team.words) == {word.id}


def test_the_word_that_decides_is_given_with_the_time():
    team = Team(K1)
    team.end(K1, day(5))
    first = team.end(K1, day(3))
    team.name(K2)
    found = key_times(team.words, key_log=(K1, K2))
    assert found[K1].word == found[K2].word == first
