"""Aweb's test-only entry mapping; resource settings remain source-owned."""

import re
import shlex
from .admission import validate_command
from .errors import Refused

# The stages a head declaring none of its own runs: every aweb head before installed-journeys.
STAGES = ("static", "checks", "user-paths", "unit", "artifacts", "integration")
INSTALLED = "installed-journeys"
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
# Any way a shell file could bind NAME: an assignment (NAME= or NAME+=, wherever it stands) or a builtin that sets
# or declares it. A selector is read only when exactly one binding is found and it is the supported literal line.
ASSIGNMENT = r"(?<![\w$]){name}\+?="
BUILTIN = (
    r"\b(?:printf\s+-v|read|declare|typeset|local|export|readonly|unset|mapfile|readarray)\b"
    r"[^\n;|&]*?(?<![\w$]){name}\b"
)
LITERAL = r'^{name}="([^"\n]*)"$'


def head_stages(read):
    """The head's complete candidate stage list. READ(path) returns a file of the admitted SHA as text. Each
    declaration must appear exactly once, both must name the same list, and the list must be known stages, each
    once, in their order."""
    found = []
    for path, name in DECLARATIONS:
        try:
            source = read(path)
        except Exception:
            raise Refused(f"{path} is not readable at the head") from None
        bindings = len(re.findall(ASSIGNMENT.format(name=name), source)) + len(
            re.findall(BUILTIN.format(name=name), source)
        )
        values = re.findall(LITERAL.format(name=name), source, re.M)
        if bindings != 1 or len(values) != 1:
            raise Refused(
                f'{path} binds {name} {bindings} times; exactly one {name}="..." line is supported'
            )
        found.append(tuple(values[0].split()))
    if found[0] != found[1]:
        raise Refused(f"the head's suite declares {found[0]}, its wrapper {found[1]}")
    stages = found[0]
    if not stages or stages != tuple(s for s in KNOWN_STAGES if s in stages):
        raise Refused(
            f"the head declares unknown, duplicate or out-of-order stages {stages}"
        )
    return stages


def selected(stages, focused, head):
    """The stages a run executes: none for a focused command, else the selection or the head's whole list."""
    if focused is not None:
        return ()
    return tuple(stages.split()) if stages is not None else tuple(head)


def command(*, stages=None, focused=None, intent="branch", head=STAGES):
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
        return "make candidate-gate"
    names = stages.split()
    if not names or names != [x for x in head if x in names]:
        raise Refused("unknown, duplicate or out-of-order gate stages")
    return (
        "AWEB_CANDIDATE_STAGES=" + shlex.quote(" ".join(names)) + " make candidate-gate"
    )
