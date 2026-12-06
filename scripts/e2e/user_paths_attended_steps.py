#!/usr/bin/env python3
"""The person's steps, one at a time, at the attendee's own terminal in the
client container: `attended next` runs the next user_paths_aweb.PERSON_STEPS
step through the built aweb.

Each step's argv comes from user_paths_aweb.filled_person_step over the run's
inputs and the values earlier steps kept, and runs directly, never through a
shell. The command inherits this terminal, stdin and stderr: native reads
every passphrase and confirmation at the controlling terminal and shows a
request's details on stderr, so nothing typed or prompted passes through
here. Only stdout, the command's public JSON, is kept. A step advances only
after it succeeds; a refusal is recorded as it happened and the same step
stays next. After a person's step the attendee reports what they were asked,
recorded as their own observation.

State: /work/attended/state.json. Inputs: /work/attended-world.json.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import time

# The lane names its aweb binary from AWEB_BIN, which the sheet's attach
# command sets for the attended session.
sys.path.insert(0, "/work")
import user_paths_aweb as lane  # noqa: E402

WORLD = Path("/work/attended-world.json")
STATE = Path("/work/attended/state.json")
# Selecting a home for a person's command would act as someone else.
NOT_FOR_A_PERSON = ("AWEB_IDENTITY_HOME", "AWEB_STANDING_IDENTITY_HOME")
QUESTIONS = [
    (
        "human_key_unlocks",
        "How many times were you asked to unlock the human key ('Unlock human ...')? ",
    ),
    ("signature_lines", "How many 'Sign as ...' lines did you see? "),
    (
        "other_prompts",
        "Any other prompt (choose/repeat passphrase, fingerprint question)? Describe briefly, or press Enter: ",
    ),
]


def load_state():
    if STATE.exists():
        return json.loads(STATE.read_text())
    return dict(next=0, keeps={}, steps=[], attempts=[])


def save_state(state):
    STATE.write_text(json.dumps(state, indent=2) + "\n")


def show(step, total, original, filled, keeps):
    print(
        f"\n=== Step {step + 1} of {total}: {filled['name']} (as {filled['actor']}) ==="
    )
    if filled["actor"] == "person" or filled["attended"]:
        for line in filled["sees"]:
            print("  You will see: " + line)
        if filled["operation"]:
            print(
                "  You will see: "
                + lane.PERSON_UNLOCK.format(
                    person=keeps.get("person", "{person}"),
                    operation=filled["operation"],
                )
            )
            print(
                "  then one 'Sign as ...' line per signature, each naming the request it signs."
            )
    for kept, requester in (("person_fingerprint", 3), ("machine_fingerprint", 12)):
        if any("{" + kept + "}" in line for line in original["sees"]):
            print(
                f"  Step {requester}'s request printed the fingerprint: {keeps[kept]}"
            )
    print("  Command: aweb " + " ".join(filled["argv"]))


def report(state, position):
    """The attendee's report for the step recorded at position, which the
    same save that recorded the step marked incomplete and pending: a report
    cut short stays owed and the next invocation asks it again, running
    nothing. -> 0, or 130 when cut short."""
    record = state["steps"][position]
    try:
        answers = {key: input(question) for key, question in QUESTIONS}
    except (KeyboardInterrupt, EOFError):
        print(
            f"\nStep {record['step']} ran and is recorded; its report is incomplete."
            " Run next again to finish the report."
        )
        return 130
    record["attendee_reported"] = answers
    del state["pending_report"]
    save_state(state)
    return 0


def run_next(steps=lane.PERSON_STEPS, around=None):
    """The next of steps. around may name a step's two reads: one just
    before it runs and one only after it succeeded and its result, keeps
    and owed report are saved."""
    world = json.loads(WORLD.read_text())
    state = load_state()
    if "pending_report" in state:
        position = state["pending_report"]
        print(f"Step {state['steps'][position]['step']} ran; finish its report.")
        return report(state, position)
    index = state["next"]
    if index >= len(steps):
        print("All person steps are done. Tell the run owner.")
        return 0
    step = steps[index]
    before, after = (around or {}).get(step["name"], (None, None))
    filled = lane.filled_person_step(step, {**world["inputs"], **state["keeps"]})
    show(index, len(steps), step, filled, state["keeps"])
    try:
        input("Press Enter to run it, or Ctrl-C to stop here. ")
    except (KeyboardInterrupt, EOFError):
        print("\nStopped before running the step.")
        return 130
    if before:
        before(state)
    env = {k: v for k, v in os.environ.items() if k not in NOT_FOR_A_PERSON}
    env.update(world["env"])
    started = time.time()
    record = dict(
        step=index + 1,
        name=filled["name"],
        actor=filled["actor"],
        attended=filled["attended"],
        started=started,
    )
    command = subprocess.Popen(
        [lane.AWEB, *filled["argv"]], stdout=subprocess.PIPE, env=env
    )
    try:
        raw, _ = command.communicate()
    except KeyboardInterrupt:
        # The terminal's interrupt reached the command too; wait for it.
        raw, _ = command.communicate()
        out = raw.decode(errors="replace")
        state["attempts"].append(
            dict(
                record,
                exit=command.returncode,
                ended=time.time(),
                stdout=out,
                interrupted=True,
            )
        )
        save_state(state)
        print(
            f"\nStep {index + 1} was interrupted (exit {command.returncode}); it stays next."
        )
        return 130
    out = raw.decode(errors="replace")
    sys.stdout.write(out)
    record.update(exit=command.returncode, ended=time.time(), stdout=out)
    if command.returncode != 0:
        state["attempts"].append(record)
        save_state(state)
        print(
            f"\nStep {index + 1} was refused (exit {command.returncode}); it stays next. Tell the run owner."
        )
        return 1
    kept = {}
    if step["keep"]:
        answered = json.loads(out)
        for name, field in step["keep"].items():
            if field not in answered:
                state["attempts"].append(dict(record, missing=field))
                save_state(state)
                print(
                    f"\nStep {index + 1} answered without {field}; it stays next. Tell the run owner."
                )
                return 1
            kept[name] = answered[field]
    record["kept"] = kept
    state["keeps"].update(kept)
    state["steps"].append(record)
    state["next"] = index + 1
    if filled["attended"]:
        # Owed in the same write as the result, so no interrupt can lose it.
        record["attendee_reported"] = "incomplete"
        state["pending_report"] = len(state["steps"]) - 1
    save_state(state)
    if after:
        # Only once the step's outcome is saved: an interrupted read can
        # lose the read, never the step, which is not run again.
        after(state)
        save_state(state)
    print(f"\nStep {index + 1} done.")
    if filled["attended"]:
        return report(state, state["pending_report"])
    return 0


if __name__ == "__main__":
    if sys.argv[1:] != ["next"]:
        print("usage: attended next")
        sys.exit(2)
    try:
        sys.exit(run_next())
    except KeyboardInterrupt:
        print(f"\nStopped. {STATE} records every step that ran; run next to go on.")
        sys.exit(130)
