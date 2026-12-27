"""Aweb's test-only entry mapping; resource settings remain source-owned."""

import re
import shlex
from .admission import validate_command
from .errors import Refused

# The stages a head declaring none of its own runs: every aweb head before installed-journeys.
STAGES = ("static", "checks", "user-paths", "unit", "artifacts", "integration")
INSTALLED = "installed-journeys"
GATE_COMMAND = "make candidate-gate"
STAGE_SELECTOR = "AWEB_CANDIDATE_STAGES="
CASE_SELECTOR = "AWEB_GATE_INSTALLED_CASE="
# Every stage any head may declare, in the order a head declares them.
KNOWN_STAGES = (
    "static",
    "checks",
    "user-paths",
    INSTALLED,
    "unit",
    "artifacts",
    "integration",
)
# The two literal declarations of a head's complete stage list, read from its Git objects, never executed: the
# suite's own list and the wrapper's, which must agree.
DECLARATIONS = (
    ("scripts/candidate-suite.sh", "all_stages"),
    ("scripts/candidate-docker-gate.sh", "CANDIDATE_STAGES"),
)
# The same two files' lists of stages a run includes only when its selection names them. A head may declare neither.
NAMED_DECLARATIONS = (
    ("scripts/candidate-suite.sh", "named_stages"),
    ("scripts/candidate-docker-gate.sh", "NAMED_STAGES"),
)
# The supported profile of a selector in its file: exactly one literal NAME="..." line, and otherwise only reads,
# $NAME or ${NAME...}. Every other occurrence of the bare name (an assignment in any spelling, an indexed write, a
# builtin or anything else) is one the reader cannot account for, so it refuses; nothing is evaluated.
OCCURRENCE = r"(?<![\w$])(?<!\$\{{){name}(?!\w)"
LITERAL = r'^{name}="([^"\n]*)"$'


def declared(read, declarations, optional=False):
    """The stages DECLARATIONS name, as READ(path) returns each file of the admitted SHA as text. Each declaration
    must appear exactly once, both must name the same list, and the list must be known stages, each once, in their
    order. OPTIONAL allows a head that has none of them, giving ()."""
    found = []
    for path, name in declarations:
        try:
            source = read(path)
        except Exception:
            raise Refused(f"{path} is not readable at the head") from None
        occurrences = [
            m.start() for m in re.finditer(OCCURRENCE.format(name=name), source)
        ]
        literals = [
            m.start() for m in re.finditer(LITERAL.format(name=name), source, re.M)
        ]
        values = re.findall(LITERAL.format(name=name), source, re.M)
        if optional and not occurrences:
            found.append(None)
            continue
        if len(literals) != 1 or occurrences != literals:
            raise Refused(
                f"{path} binds {name} {len(occurrences)} times outside $-reads; "
                f'exactly one {name}="..." line is supported'
            )
        found.append(tuple(values[0].split()))
    if found[0] != found[1]:
        raise Refused(f"the head's suite declares {found[0]}, its wrapper {found[1]}")
    stages = found[0]
    if stages is None:
        return ()
    if not stages or stages != tuple(s for s in KNOWN_STAGES if s in stages):
        raise Refused(
            f"the head declares unknown, duplicate or out-of-order stages {stages}"
        )
    return stages


def head_stages(read):
    """The head's complete candidate stage list."""
    return declared(read, DECLARATIONS)


def named_stages(read, head):
    """The stages the head runs only when a selection names them: none of its complete list HEAD."""
    named = declared(read, NAMED_DECLARATIONS, optional=True)
    if set(named) & set(head):
        raise Refused(f"the head's named stages {named} are already in its list {head}")
    return named


def selected(stages, focused, head):
    """The stages a run executes: none for a focused command, else the selection or the head's whole list."""
    if focused is not None:
        return ()
    return tuple(stages.split()) if stages is not None else tuple(head)


def command(*, stages=None, focused=None, intent="branch", head=STAGES, named=()):
    if focused is not None and stages is not None:
        raise Refused("choose stages or a focused command")
    if intent == "train":
        if focused is not None or stages not in (None, " ".join(head)):
            raise Refused("train candidate requires the head's complete gate")
        stages = " ".join(head)
    if focused is not None:
        validate_command(focused)
        return focused
    if stages is None:
        return GATE_COMMAND
    names = stages.split()
    allowed = {*head, *named}
    if not names or names != [x for x in KNOWN_STAGES if x in allowed and x in names]:
        raise Refused("unknown, duplicate or out-of-order gate stages")
    return STAGE_SELECTOR + shlex.quote(" ".join(names)) + " " + GATE_COMMAND


def invocation_stages(invocation):
    """Read a stock candidate invocation: () for the full gate, None for a focused command."""
    try:
        words = shlex.split(invocation or "")
    except ValueError:
        return None
    if words and words[0].startswith(CASE_SELECTOR):
        words = words[1:]
    if words == GATE_COMMAND.split():
        return ()
    if (
        words
        and words[0].startswith(STAGE_SELECTOR)
        and words[1:] == GATE_COMMAND.split()
    ):
        return tuple(words[0].removeprefix(STAGE_SELECTOR).split())
    return None


# The installed lane's own case list, which its gate also checks the selection against.
CASES = "scripts/e2e/installed_cases.py"


def one_case(invocation, case, read):
    """INVOCATION running only CASE of the installed lane. READ(path) returns a file of the admitted SHA as text. A
    head whose list does not name the case is refused: one that predates the selection would run every case."""
    try:
        source = read(CASES)
    except Exception:
        raise Refused(f"--installed-case: the head has no {CASES}") from None
    listed = re.search(r"^REQUIRED_CASES = \[(.*?)\]", source, re.M | re.S)
    cases = re.findall(r'"([a-z0-9]+)"', listed[1]) if listed else []
    if case not in cases:
        raise Refused(f"--installed-case {case!r} is not one of the head's {cases}")
    return f"{CASE_SELECTOR}{case} {invocation}"
