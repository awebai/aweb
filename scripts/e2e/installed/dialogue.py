"""A real terminal for case m's people, beside the reviewed E5 adapter's terminal() (e5-person-pty.py bed0114b),
which is left unchanged and still drives case j.

The E5 terminal answers a fixed list of prompts in a fixed order with fixed answers. Bob's `aweb id enroll` needs
two things it cannot do: the 12-digit code exists only once the verifier has mailed it, so its answer is read from
Mailpit when its prompt appears; and the number of "Passphrase for that human key: " prompts is not pinned by any
test (Registry Proof ce0f38cc), so that answer repeats. Everything else is the E5 terminal's: the child runs with a
PTY as its controlling terminal and echo off, nothing is sent before its prompt appears, the output kept is public
and is discarded whole if a secret answer (a passphrase) ever echoes, and the same result shape is returned (exit,
stdout, prompts, error), so the E5 json_answer() reads it, plus `echoed`: the names of the secret rules whose
answers echoed, which the error also names.

Not every answer is secret. A terminal echoes what a person types at an ordinary prompt (`docker exec -it` gives
the container its own PTY, whose echo is on unless the program turns it off, as the native does for a passphrase),
so a public answer such as a pasted invitation may appear in the output and is kept. A redacted answer (the mailed
code) is kept only as its mark, <NAME>. The first failure is the error: an echo found afterwards is added to it,
never put in its place.

A Rule's answer is a string, or a function of the prompt's match and the seconds left before the terminal's
deadline, returning one; the function must bound its own work by those seconds. An answer ready only after the
deadline is never sent: the child is stopped and the deadline is the error. Among the rules still in play, the
prompt that appears earliest in the output is answered first; a rule that does not repeat is answered once. Which
prompts came, and in which order, is the caller's to judge from `prompts`.
"""

import errno
import os
import pty
import re
import select
import signal
import termios
import time
from dataclasses import dataclass
from typing import Callable

OUTPUT_LIMIT = 524288


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: str
    answer: str | Callable[[re.Match, float], str]
    repeat: bool = False
    secret: bool = False
    redact: bool = False


def terminal(argv: list[str], rules: list[Rule], timeout: float = 120) -> dict:
    pid, fd = pty.fork()
    if pid == 0:
        attributes = termios.tcgetattr(0)
        attributes[3] &= ~termios.ECHO
        termios.tcsetattr(0, termios.TCSANOW, attributes)
        os.execvp(argv[0], argv)
    pending, public, matched, sent = "", "", [], []
    used: set[str] = set()
    deadline = time.monotonic() + timeout
    status, error = None, None
    try:
        while True:
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    "terminal deadline; remote effect may still complete"
                )
            if not select.select(
                [fd], [], [], min(0.1, max(0, deadline - time.monotonic()))
            )[0]:
                continue
            try:
                chunk = os.read(fd, 4096)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                chunk = b""
            if not chunk:
                break
            pending += chunk.decode("utf-8", errors="replace").replace("\r", "")
            if len(public) + len(pending) >= OUTPUT_LIMIT:
                raise RuntimeError("terminal output limit")
            while True:
                found = [
                    (m.start(), m, rule)
                    for rule in rules
                    if rule.repeat or rule.name not in used
                    for m in [re.search(rule.pattern, pending)]
                    if m
                ]
                if not found:
                    break
                _, match, rule = min(found, key=lambda item: item[0])
                public += pending[: match.start()]
                pending = pending[match.end() :]
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError(
                        "terminal deadline; remote effect may still complete"
                    )
                answer = (
                    rule.answer(match, remaining)
                    if callable(rule.answer)
                    else rule.answer
                )
                # As the E5 terminal: the native prints its prompt just before it disables echo.
                time.sleep(0.05)
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        "terminal deadline; an answer was ready too late and was not sent"
                    )
                sent.append((rule, answer))
                matched.append(rule.name)
                used.add(rule.name)
                os.write(fd, answer.encode() + b"\n")
        while status is None:
            ended, candidate = os.waitpid(pid, os.WNOHANG)
            if ended:
                status = candidate
            elif time.monotonic() >= deadline:
                raise RuntimeError(
                    "terminal deadline; remote effect may still complete"
                )
            else:
                time.sleep(0.01)
    except (
        Exception
    ) as exc:  # the child's own failure or an answer that could not be computed
        error = str(exc) or "terminal interrupted; remote effect may still complete"
    finally:
        if status is None:
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, status = os.waitpid(pid, 0)
        os.close(fd)
    output = public + pending
    # The rules whose secret answers echoed, by their own fixed names, never by what echoed.
    echoed = list(
        dict.fromkeys(
            rule.name
            for rule, answer in sent
            if rule.secret and answer and answer in output
        )
    )
    if echoed:
        output = ""
        discarded = f"a secret answer echoed ({', '.join(echoed)}); output discarded"
        error = discarded if error is None else f"{error}; {discarded}"
    for rule, answer in sent:
        if rule.redact and answer:
            output = output.replace(answer, f"<{rule.name}>")
    return {
        "exit": os.waitstatus_to_exitcode(status),
        "stdout": output,
        "prompts": matched,
        "error": error,
        "echoed": echoed,
    }
