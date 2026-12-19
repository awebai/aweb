"""Required inventory and qualification, separate from product execution.

On one-organisation the lane runs no aw binary: aw stays with the frozen
service, and main's gate keeps aw's user paths. A user path joins this lane
when the aweb head that adds its command adds the case, run through the built
aweb. Until a case is listed here, the path is pending, and the lane says so.
"""

# Checks of the lane itself, required but not user paths.
HARNESS_CASES = ["aweb/version/head-build"]
# Each aweb head that adds a provisioning or messaging command adds its case.
REQUIRED_CASES = [
    *HARNESS_CASES,
    "aweb/workspace/connect-and-status",
    "aweb/id-create/in-a-prepared-namespace",
    "aweb/id-create/refused-before-the-record",
    "aweb/id-team-create/in-a-prepared-namespace",
    "aweb/id-team-create/refused-without-the-controller",
    "aweb/id-team/register-and-set-server",
    "aweb/id-team/add-member",
    "aweb/id-team/fetch-cert",
    "aweb/id-team/install-cert",
    "aweb/id-exchange/agent-cross-issuer-admission",
    "aweb/id-team/list",
    "aweb/id-team/members",
    "aweb/who",
    "aweb/workspace/status-roster",
    "aweb/id-team/remove-member",
    "aweb/id-create/local",
    "aweb/id-create/no-address",
    "aweb/init/unsupported-zero-effects",
    "aweb/id-human/init-without-a-terminal",
    "aweb/id-parent/request-as-a-person-without-a-terminal",
    "aweb/encryption-key/setup",
    "aweb/encryption-key/rotate",
    "aweb/encryption-key/show",
    "aweb/mail/show-conversation",
    "aweb/mail/threads",
    "aweb/mail/unread-count",
    "aweb/mail/inbox",
    "aweb/mail/send-reply-show",
    "aweb/mail/encrypted-send-reply-show",
    "aweb/mail/global-send-by-address",
    "aweb/mail/ack",
    "aweb/chat/history-plain-and-encrypted",
    "aweb/chat/read-and-extend-wait",
    "aweb/inbound-mode/team-and-contacts-admits-a-teammate",
    "aweb/inbound-mode/contacts-only-refuses-a-non-contact",
    "aweb/contacts/admit-under-contacts-only-until-removed",
    "aweb/mail/nonresident-refused",
    "aweb/chat/pending-and-held-recovery",
    "aweb/events/stream-wakes-and-the-reply-continues",
    "aweb/chat/send-and-leave",
    "aweb/chat/send-and-wait",
    "aweb/chat/send",
    "aweb/id-grant/mint",
    "aweb/id-grant/list-show-revoke",
    "aweb/plugin/install-refusals",
    "aweb/org/own-domain-founding",
    "aweb/org/proof-requested-refused",
]
PENDING_THROUGH_AWEB = [
    "mail: cross-server",
    "retirement",
    "apps: aweb plugin install and approval of a served app, and grant mint binding its tools (the server fetches manifests over HTTPS only; the folio-wakes lane runs them with Folio and Tasks)",
    "human paths: agent-to-human mail by address, human-to-agent mail, human chat refusal, hosted explicit encrypted refusal",
    "identity exchange: attended person, person-to-machine and machine-to-seat (root-to-local-agent is covered)",
]
COVERAGE_SUMMARY = (
    "covers no one-organisation user paths yet; aw's paths are covered by main's gate"
)


def coverage_summary(covered):
    if not covered:
        return COVERAGE_SUMMARY
    return (
        f"covers {len(covered)} one-organisation user paths; "
        f"{len(PENDING_THROUGH_AWEB)} groups pending through aweb; "
        "aw's paths are covered by main's gate"
    )


def qualification(
    outcomes, seconds, cleanup_errors, *, stack_started, invocation_failed=False
):
    observed = {row["case"]: row for row in outcomes}
    missing = sorted(set(REQUIRED_CASES) - observed.keys())
    undeclared = sorted(observed.keys() - set(REQUIRED_CASES))
    failures = [row["case"] for row in outcomes if row["status"] != "PASSED"]
    duplicates = len(outcomes) != len(observed)
    failed = bool(
        not stack_started
        or invocation_failed
        or missing
        or undeclared
        or failures
        or duplicates
        or cleanup_errors
        or seconds >= 600
    )
    # Coverage is a declared user path that passed in a clean invocation.
    covered = (
        []
        if invocation_failed
        else [
            row["case"]
            for row in outcomes
            if row["status"] == "PASSED"
            and row["case"] in REQUIRED_CASES
            and row["case"] not in HARNESS_CASES
        ]
    )
    return dict(
        status="FAILED" if failed else "PASSED",
        seconds=seconds,
        required_cases=REQUIRED_CASES,
        missing_cases=missing,
        undeclared_cases=undeclared,
        invocation_failed=invocation_failed,
        failed_cases=failures,
        duplicate_cases=duplicates,
        covered_user_paths=covered,
        pending_through_aweb=PENDING_THROUGH_AWEB,
        coverage_summary=coverage_summary(covered),
        cleanup_errors=cleanup_errors,
    )
