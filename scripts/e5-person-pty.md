# E5 native first-person fixture adapter

Goal 1: test the shipped own-domain enrollment path without asking the person
to repeat the attended test. Coordinator a939a9a4 authorizes this test harness
slice under .11.1.1. It neither implements nor approves the withdrawn v0.3 UX.
The broader attended/usable first-person task stays with Wake.

This is **test-only new adapter code**, not a completed enrollment result.
The existing `cross-registry-human-journey.py:55-120,1485-1502` supplies the
real terminal/Secret Service approach, but calls `aw`. The native journey
test at `cli/go/aweb/cmd/aweb/id_exchange_root_journey_test.go:146-227` supplies
the operation/authority sequence, with an injected test keychain/terminal.
Neither qualifies a shipped-binary run. This adapter uses the real shipped
binary, terminal prompts and Secret Service instead of those injected owners.

The operator-side Python standard library drives `docker exec -it` through a
controlling terminal. No interpreter/package/image change is needed inside
the already accepted Ubuntu person image. Prompts are matched to their exact
source template; the fingerprint includes the actual request's value. Only
exit, public combined command output and matched prompt names are saved.
No raw transcript, secret, environment dump or keyring output is saved.
The generated fixture passphrase stays in operator memory, is typed at the
terminal, and is never a command argument or environment value.

The runtime environment is inherited, never sanitized. The isolated role
containers must start without agent markers; a marked role is refused rather
than repaired. Both implicit selectors, `AWEB_IDENTITY_HOME` and
`AWEB_STANDING_IDENTITY_HOME`, must also be empty, matching the shipped person's
principal-selection boundary (`person_participation.go:56-65` at d987fdfec9).
Separate negative calls set a marker and require the shipped
client's ordinary `human_approval_required` refusal for init and root approval.
`human_session.go:28-45` remains untouched. Automated fixture confirmation is
explicitly synthetic: it proves neither independent human comparison nor UX.

## Lane handoff (fit and exact-source review required before execution)

Dispatch/Gate VMs own allocation, environment/time admission, first failure
retention and full closure. This script allocates no container and never reads
another run's private state. Do not attach it to the attended or failed run.

On a **fresh disposable world**, reuse the frozen world/namespace preparation
and pinned public `b7-person-read` helper. The following new role assembly is
still owed by Dispatch, not supplied or executed by this adapter:

- Two new `e5p-*` containers, root and person, using the exact image in the
  script. Keep the admitted DNS, network, CA, certificate cutoff and existing
  baseline/cleanup protections. No host sockets, published ports or privilege.
- Root: the new namespace controller's home mounted at `/a`, with an ordinary
  root role UID/HOME. No person credentials in it. Namespace registration uses
  the existing native authority phase; no teams are necessary for this slice.
- Person: the image's non-root person UID and fresh HOME with no `.awid`.
  Its HOME, UID, one D-Bus session and keyring collection survive all commands
  in this one process/run and are destroyed with the container.
- The shipped d987 binary mounted read-only at `/usr/local/bin/aweb` in both.
  Its SHA256 is checked inside each role; no newly built native binary is used.
- The public independent reader mounted read-only at `/b7-person-read` in the
  person role (pin in script). Reuse the retained reviewed helper; do not invent
  a second cryptographic verifier. It reads only the public original response,
  current pinned registry authority/head/key and independently checks all joins.
- One initially empty exchange directory mounted at `/exchange` in both.
  It carries public request/response files only. Output goes to a new protected
  operator evidence directory. Never collect private homes/keyrings as evidence.

After exact review, the operator invocation has this form (actual fresh names,
paths, D and R come from the admitted world):

```text
python3 scripts/e5-person-pty.py --root e5p-root-RUN --person e5p-person-RUN \
  --domain D --registry R --exchange /ABS/FRESH/exchange --output /ABS/NEW/evidence
```

The adapter starts real D-Bus/Secret Service as the person. Collection password
input ends at EOF without a trailing newline, following the existing runner.
It does not write a human record, keychain item, signed CSR or certificate;
only the native commands do that.

## Acceptance and recovery

The exact supported native sequence is human init, root invite, person's
root-parent request, root receive, declined approval, still-pending show,
affirmative approval, retained exact approval replay, own-key import and
registration, retained import replay, then the independent current read.
Command arguments/outputs come from `id_exchange_cmd.go:145-169,195-274`,
`id_exchange.go:128-135,226-242,660-666,769-774` and `id_human.go:67-74,181-186`.
These line numbers are at ee07aacc; the unguarded paths used here are unchanged
from the shipped source d987fdfec9. The adapter never passes
`--expected-binding-file`, which selects the later guarded branches. The original
public request/response bytes remain unmodified. JSON request/certificate joins
do not replace native verification.

The readback must verify the exact issued human leaf, namespace controller,
domain, original subject key and registered current head at the checked R,
as the accepted `person-read/main.go` does. A retained import receipt alone
does not supply this evidence. No team, agent, Tasks or usability credit follows.

Every actual command exit is retained, and the first wrong result stops the
journey. The two deliberately refused guard calls and the deliberate No are
named negative controls, not hidden retries. Approval/import replay uses the
same original on purpose; an uncertain failure triggers no fresh request or
invitation. A terminal/transport deadline may leave a remote native operation
running. The lane must stop/remove both roles, retain uncertainty and clean the
world before any new decision. Killing the local `docker exec` is not proof
that a remote signature or registration did not finish.

Pure local controls:

```text
python3 -B -m unittest discover -s scripts -p test_e5_person_pty.py -v
```

These exercise the adapter's terminal/output handling only. They use scripted
children and are not real native, keychain, DNS, registry or Docker evidence.
The actual native guard, keychain, signed exchange and readback remain owed.
