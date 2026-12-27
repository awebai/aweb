# vm-gate

Dispatch aweb's test-only candidate gate, or a focused command, to a disposable
Linux VM on Hetzner or Merak. The Mac controller stages each invocation in
its own guest and evidence directory. The gate executes as UID 1000.

## Install and configure

Use Python 3.12+ and an isolated environment. Install the pinned provider SDK:

```sh
python3 -m venv /your/external/venv
/your/external/venv/bin/pip install -r scripts/vm-gate/requirements.txt
```

Put that environment's bin directory on PATH. `scripts/vm-gate/vm-gate` is the
entry point. Local Git, SSH/scp/ssh-keygen, bash, make and the repository's lint
prerequisites must be available. Run as a normal operator account.

Create a private JSON config **outside the repository**, and select it with
`VM_GATE_CONFIG` or the global `--config` option. Operator configuration is not
committed or sent to reviewers.

| Field | Value |
|---|---|
| `repo` | Absolute local aweb checkout (optional default for snapshot) |
| `state_root` | Absolute private directory, shared by all dispatcher workers |
| `ledger` | Absolute canonical candidate-gate ledger, shared with the Mac gate |
| `token_file` | Absolute provider credential file, readable by the operator |
| `owner` | Provider-label-safe seat name |
| `location` | Provider location for both VM and Primary IP |
| `snapshot_id` | Integer ID of the existing verified Linux amd64 base |
| `snapshot_manifest` | Absolute path to that base's recorded host manifest |
| `cap_eur` | Cumulative lab ceiling, initially `"150"` |
| `seed_eur` | Historical lab charges before this registry; applied once |
| `run_ceiling_eur` | Optional smaller per-run reservation ceiling |
| `snapshot_type` | `ccx33` by default, or `ccx43` |
| `setup_seconds` | Optional setup bound, default 900 |
| `pull_seconds` | Optional evidence-transfer bound, default 600 |
| `cleanup_seconds` | Optional cleanup allowance, default 300 |
| `margin_seconds` | Optional completion margin, default 300 |

`state_root`, `ledger`, `token_file` and `snapshot_manifest` must be absolute
and outside the selected source repository. Protect config and credential files
with mode 0600. Token input goes only through `preflight.read_hcloud_token`,
selected by `HCLOUD_TOKEN_FILE` in the parent while constructing the provider
client. Its value is never exported to children. All workers must use the same
SQLite registry; creating another state root would create another spend ledger.
Seed historical and concurrent legacy-lab obligations conservatively before the
first dispatcher allocation. Changing `seed_eur` later does not rewrite history.

The manifest records `observed` Go/uv/Node/Python requirements, `commands` with
path/target/sha256 for go, uv, uvx, node, npm, python3, git, make, bash and docker,
and the exact `dpkg` inventory string. Start with the operator's verified base
receipt. Empty hashes or an unverified base are refused. Package/binary identity
and source-derived requirements are checked again on every VM.

## Landing check

Run the reviewed gate tooling from any host with Git and a POSIX shell.
Set `TOOLING` to an aweb checkout containing this checker and `REPO` to the
checkout whose proposed landing you are inspecting.

```sh
"$TOOLING/scripts/vm-gate/check-landing.sh" "$REPO" "$REF"
```

Use this check for landings to aweb `one-organisation` and pilot `main`.
Supply the proposed commit SHA or a ref that resolves to it. The checker
finds the checkout root, fetches `origin` with pruning, and resolves the ref to
a commit. It reports matching paths and line numbers from that commit's tree.
In aweb, it also lists each changed frozen `aw` path since the merge base with
`origin/one-organisation`, including the shared `cli/go/go.mod` and
`cli/go/go.sum` build inputs. Pass a third argument to compare against a specific
base commit or ref. A repository containing the client needs one of these bases.
Exit 0 means no findings, 1 means there are findings for landing review, and 2
means the checker could not complete the check.

The freeze covers the whole `cli/go/internal` tree, including packages outside
the dependency inventory, as in the manual landing check.

`make check-aw-frozen` checks only the frozen paths in `HEAD` using local refs.
Fast repository checks use it on the proposed `one-organisation` merge and set
`AW_FROZEN_BASE` to the pull request's base SHA. The release gate uses the same
checker for its `cli/go/cmd/aw` comparison against synchronized main, matching
the command tree that its ledger records for reuse.

A change to a frozen path that Juan ordered by name is recorded in
[frozen-aw-ordered-changes.txt](frozen-aw-ordered-changes.txt) with his words:
the path and either its mode and blob id or `deleted`. The checker accepts a listed path
only in exactly that state, so a later edit to it fails again.

The three pattern groups live in [landing-patterns.txt](landing-patterns.txt).
Change them through a reviewed tooling change.

## Run

```sh
vm-gate run --repo "$REPO" --sha "$SHA" --type ccx43
vm-gate run --repo "$REPO" --sha "$SHA" --stages 'checks integration'
vm-gate run --repo "$REPO" --sha "$SHA" --command 'make test-one-target' --timeout 1200
vm-gate run --repo "$REPO" --sha "$SHA" --intent train --type ccx43
vm-gate status
vm-gate reap
vm-gate snapshot --repo "$REPO" --sha "$SHA"
```

No selector uses the source's ordinary `make candidate-gate` entry. Stage
subsets use its existing selector. Train intent reproduces the coordinator's
explicit six-stage command: static, checks, user-paths, unit, artifacts,
integration.
A train SHA must contain freshly refreshed real origin/main, and main must not
move before or during the run. A branch qualification recreates a frozen local
origin with its main at the selected SHA; the real main OID and both ancestry
relations remain in source.json/summary.json. The coordinator handles landing
and release tags. Focused commands run as supplied, with no inherited sizing
or stage environment overrides.

Before reading credentials, admission checks config, clean checkout, exact
commit, source pins versus base manifest, bundle refs and shell syntax.

Each admitted run reaps expired dispatcher resources before creating anything.
A capacity refusal names the server type and provider code, with no retry or
fallback. Other failed/uncertain creates reconcile labels and stop. SDK mutation
retries are disabled and read back using hcloud 2.27.0's real client layout.
Reads may retry transient failures three times. A per-run Ed25519 host key is
generated locally and injected with cloud-init's ssh_keys; its public key is
pinned under a separate alias for every server ID before SSH begins.
StrictHostKeyChecking=yes and a private known_hosts file prevent first-contact
key acceptance. After positive pinned readiness, a valid mismatched-key control
must fail specifically at host verification before setup continues. The host
private key exists in provider user-data and local private state for that
disposable run; cleanup and reaping remove the local keys after proven absence.
This is the accepted single-tenant VM trade-off. See the
[cloud-init SSH schema](https://docs.cloud-init.io/en/latest/reference/modules.html#ssh). The gate user belongs to the Docker group; UID admission
is not a privilege-separation claim.

The executor starts a detached, HUP-resistant `runuser` session. GNU timeout
runs inside that UID-1000 session and signals a small supervisor; the supervisor
forwards to the command's separate process group. It permits 120 seconds for
finalization, then kills that owned group. GNU timeout has a 130-second fallback,
and SSH/completion budgeting reserves 150 seconds. Actual command return codes,
forwarded signals, escalation times and completion receipts are retained.
A controller stop requests that same supervisor before collecting evidence.
A completed process group alone does not attest gate cleanup: on interruption,
`finalized` also requires registered current-run gate cleanup receipts, with
matching run IDs, successful wrapper verdicts and completed log writers.
The gate records completed stages first, forwards the signal to its direct
child, waits for child cleanup and its signal-resistant log writer, then records
that observed cleanup outcome in `interruption.tsv`.
Missing/late completion is inconclusive: bounded stop failure never prevents
the subsequent partial-evidence pull or provider cleanup.

Expiry includes setup, full command timeout, TERM/KILL grace, evidence pull,
cleanup and margin. No phase starts if its remaining budget cannot fit.
Deletion runs independently of log transfer, ignores repeated termination
signals during cleanup, and proves paginated-label plus recorded exact-ID
absence for server, Primary IP and SSH key. SIGKILL/host loss needs the next
`run` or an explicit `reap` after expiry. Missing or inconsistent expiry labels
fail closed with resource IDs while unrelated valid expired runs are cleaned.
B2 uses `aweb-vm-gate.*`; legacy B1 diagnostic labels are separate.

## Evidence, ledger and spend

Candidate runs keep timing events alongside their verdicts. Each event is a
tab-separated row with UTC timestamp, monotonic nanoseconds, kind, name,
event and detail. Subtract monotonic timestamps from the same guest for
intervals. The controller receipt still supplies the outer VM wall time.

- `gate-timing.tsv` covers disk admission, source and image preparation,
  lane preparation and execution, and cleanup. A reused lane in a run that
  executes other lanes carries the original log path.
- `lanes/*.timing.tsv` contains each lane's stage and target events.
- `test-egress/timing.tsv` records unit-suite queue and runner boundaries,
  effective worker counts and command exits. Individual suite folders keep
  their target timings where the runner could collect them.

A missing end event means the interval did not close in the recorded
process. Use the original summary and cleanup receipt for the verdict.

`state_root/runs/<run-id>/summary.json` contains SHA/scope, requested work,
per-stage status/time, exit/classification, server/resources, timestamps, sampled
host peak and concurrent cgroup memory sum, estimated billed-hour cost and
cleanup proof. `REUSED` stages have their original log and no invented duration.
Focused commands may have no stages. Full logs, raw archive, source manifest,
bundle, provider events, summary.tsv files and immutable before/after gate
ledger copies remain beside it. Nested prerequisite evidence is retained, but
its unrelated SHA does not become the selected gate's stage result. Sampling
gaps and failed reads remain explicit; a persistent read failure is not assumed
to be a removal race. Each failed cgroup read retains the known PID, cgroup,
failing filename and error type; unavailable context remains null. Other fields
successfully read for that container are retained. Each sample reports the
listed container count, readable `memory.current` count and complete-row count.
The concurrent current-memory figure is labelled **lower bound, N of M containers
read**, with its sample index and completeness, rather than a complete-container
peak or a sum of independent high-water values. Without a listed count, coverage
is inferred from recorded row/error IDs and labelled as such; missing inventory is unknown,
not zero. An incomplete final JSON line is an explicit sample error and cannot
discard completed gate stages. Old errors lacking path context cannot establish
which file failed or why. Raw archives stay local/operator-only.
The UID-1000 candidate can write LOGS, including exit/supervisor receipts; these
are operator observations, not an attestation against malicious candidate code.
Root stop validates the live PID/start-time/UID/command before sending a signal.

[errors.py](vm_gate/errors.py) is the single exit-code authority. Normal gate
exits pass through; refusal and infrastructure errors have separate classes.
Read `summary.infrastructure` to disambiguate a gate using the same numeric code.
An infrastructure failure cannot produce a successful exit. Partial evidence
is attempted after a controller failure without delaying provider cleanup past
its completion bound.

The canonical tree lease is held through source-ledger snapshot, VM execution
and import. Same-tree simultaneous attempts refuse; different trees run in
parallel. New rows append under a writer lock; the original prefix and all
failure rows survive. Remote gate logs are copied to the same absolute canonical
paths. Existing source failed-tree/reuse rules apply equally to VM and Mac rows.
A run never clears a failure row to retry it.

On TERM/INT the gate records only completed PASS rows with this invocation's
matching run-id, summary entry and nonempty stage log. It retains exit 143/130
and appends a `run INTERRUPTED` summary entry; an unfinished stage gets no
invented pass or code-failure verdict. Cleanup receipts remain separate.
An `artifacts` PASS certifies that the artifact build/validation targets passed
for the ledger's tree and effective inputs. It does **not** promise retained
wheels, archives, images or node modules in a later disposable runner.
`candidate-suite.sh` prepares node dependencies and the CLI build before a
resumed integration stage, even when artifacts is reused. The OSS journey
(including its controller-key mutation) builds its CLI and Compose images;
the exact-publish self-tests construct their own fixture outputs. Publication
of particular staged bytes still requires those bytes and their own receipts.

SQLite `registry.sqlite3` serializes registry/spend changes. Reservations count
historical seed, settled charges and all outstanding runs. They use live EUR
server and IPv4 pricing rounded conservatively for the completion budget.
Normal cleanup settles estimated provider billing hours. An uncertain outcome,
unknown pricing or unproven absence keeps the reservation. Reaping settles only
after label and recorded-ID absence, conservatively through reap time. Daily
charges plus outstanding reservations warn at EUR 20; cumulative reservations
refuse past the configured cap. Reconcile actual invoices separately.

## Snapshot updates

A pin mismatch names the tool, required/observed values and selected SHA, and
prints `vm-gate snapshot --sha <SHA>`. The command resolves exact public download
checksums locally, then builds from the configured snapshot, changes Go/uv/Node,
checks package/unrelated binary identity, scrubs source and credentials, and
creates a protected candidate snapshot. A separate restored VM verifies the
new receipt before config changes and before the old base is deleted. Python
base changes require a separate OS migration and refuse before allocation.

A stable exclusive config lease protects rebuild/publish against concurrent
runs using the old base. Config replacement is atomic and synced. Candidate
images are outside the transient cleanup selector from creation: a failed new
snapshot remains labelled and reported for the operator, while the old base is
retained. Successful restored verification publishes the new ID/manifest before
retiring the old image. Compute/IP charges and a conservative fourteen-day
snapshot-storage upper bound count against the cap; the storage allowance is
identified separately from observed compute. Do not delete a retained candidate
or adjust an unknown-cost reservation without reconciling the provider receipt.

## Tests and review

Deterministic tests need no Docker or external database:

```sh
PYTHONPATH=scripts/vm-gate python3 -m unittest discover -s scripts/vm-gate/tests -v
```

The real SDK constructor test makes no network call. The fake provider/SSH tests
cover failed creates, capacity refusal, lost evidence, SIGTERM during cleanup,
parallel reservations, exact-ID absence, stale main, source refs/pins, snapshot
restore failure and conditional old-base retirement.

Real provider acceptance is separate and **opt-in after source review**. Use a
private config pointing at the same lab registry, with `run_ceiling_eur` at most
one quarter of the separate test cap, and setup180/pull60/cleanup60/margin30.
Use two clean, reviewed SHAs with different trees and matching base pins:

```sh
VM_GATE_REAL_PROVIDER=1 python3 scripts/vm-gate/acceptance/real_provider.py \
  --config "$CONFIG" --repo "$REPO" --sha-a "$SHA_A" --sha-b "$SHA_B" \
  --output "$NEW_PRIVATE_RECEIPT_DIR" --max-eur 1.50
```

This runs the parallel and SIGKILL/reaper scenarios once: two overlapping CCX33
focused Docker commands, one killed mid-command, then one next invocation that
must reap the expired victim before its own planted exit-7 control. Four runs
maximum; every live-price reservation has the test ceiling. The output directory
has an exclusive started marker; failures stop instead of creating replacements.
The expiry wait is part of the reaper proof, not permission to shorten a live
run's completion bound. Report provider IDs, overlap, exit-7 propagation,
absence and total cost from acceptance.json. No full-gate PASS is inferred from
these focused infrastructure controls.

## CPU and contention evidence

Each native command captures `host-metrics-before.json`; collection captures
`host-metrics-after.json` even when the command did not return a completed exit
receipt. Each observation is best-effort: a 3-second remote timeout (1-second KILL
grace) and at most 5 seconds of transport time within the existing phase
deadline. Collector exit/stdout/stderr or transport errors are retained in
local `host-metrics-*-observation.json` sidecars when writable. Failed telemetry
does not stop execution or required archive collection; those checks remain
strict. These are guest-visible CPU model/family/stepping, raw `/proc/stat` and
aggregate ticks (including steal/iowait), with SC_CLK_TCK, and CPU/IO PSI text. They are archived
with the existing cgroup/memory samples. Missing/empty reads are explicit errors
with `status=partial`, never invented zeros. Check measurement telemetry quality
separately from the product and provider cleanup outcomes.

The [kernel proc documentation](https://docs.kernel.org/filesystems/proc.html)
notes that iowait is not a reliable universal utilization measure and may
decrease. Raw counters are preserved without guessed percentages. The
[PSI interface](https://docs.kernel.org/accounting/psi.html) supplies trend
averages and cumulative stall time; before/after data supports diagnosis but
does not on its own identify a physical host or prove noisy-neighbor causation.

### A project's gate, with one receipt

`vm-gate run --project aweb|ac|servers --repo PATH --sha S --intent train
--machine M --receipt R` runs one project's full gate on the machine the operator config
names, and writes one flat receipt on every outcome, refusals included, with
every digest as `sha256:<hex>`. `--repo` is that project's local checkout. One
suite has the whole machine: nothing is split and no budget is passed, so each
gate sizes itself from the machine it runs on.

- `aweb`: aweb's candidate gate at S, with S as the guest's main (branch
  scope) because S lands only after this gate; admission refuses S unless real
  main is in its history. `--files DIR` places the release command's built
  files in the guest: the federation journey installs their server wheel in
  both servers, and after the gate the guest rebuilds them from S. Green needs
  the suite green, the rebuild equal to the files and both server containers
  holding the wheel. aweb runs only in a guest.
- `ac`: Cloud's gate from the local checkout, shipped as a bundle, with the
  operator's `hermes_key_file` (0600, removed before collect). With `--image`
  (the amd64 member) and `--aweb-source`, the commit must sit directly on real
  main and the guest runs `make release-gate` on that member; the receipt's
  `aweb_source_built` is the `aweb-built-head` line of Cloud's own
  `inputs.tsv`, never the input copied. Without `--image` the head must have
  real main in its history, and the guest runs `make gate GATE_STAGES=all`.
  Either way green needs every stage PASSED in Cloud's own `summary.tsv`; a
  missing row is red. `ac` also runs on a native host.
- `aweb-cloud`: the pilot repository, on `ac`'s path with its own facts, kept
  with ac's in one table (`release.CLOUD_PROJECTS`). `--image` must name
  `ghcr.io/awebai/awebai-org` (and ac's `ghcr.io/awebai/ac`). With
  `--image-archive`, the image's own OCI export, its index and amd64 member
  are read from that file, checked against their digests and the commit, and
  no registry is asked. The guest runs
  the pilot's own gate script, as its Makefile does, so its exit survives:
  `python3 scripts/gate.py --require-release` with `RELEASE_IMAGE`,
  `RELEASE_IMAGE_ARCHIVE` and `RELEASE_IMAGE_MEMBER` for a release, bare
  `python3 scripts/gate.py` for a train gate. Its exit 2 makes the receipt
  refused and 70 infrastructure, never red. Green needs the one
  `/tmp/aweb-cloud-gate-<sha>/summary.tsv` it writes, read raw: every row
  PASSED, tool-image, checks, storage and image present, and no malformed or
  repeated row. No Hermes key is required or shipped. Its gate builds no aweb,
  so `--aweb-source` is refused before boot; for any Cloud project
  `--aweb-source` pins a release only. It runs only in a guest.
- `servers`: the steps of one reviewed spec, `--steps SPEC`, in one guest.
  The spec names each source as an author's git bundle with its `sha256`, the
  ref that holds it and the commit; `--repo` and `--sha` are its servers bundle
  and that commit. Admission refuses before boot unless every bundle has its
  author's digest and holds its commit at its ref. A step names its checkout,
  its user (`gateuser`, or `root` in a root spec), its command, its expected exit
  (a code, or `"nonzero"` for a red control), the lines it must and must not
  print, structured checks on a line's JSON, the files it must leave, the files
  it takes from an earlier step it needs, and the named artifacts it keeps:
  `artifacts` must each match a regular file inside the step's checkout or
  run directory, links resolved, or the step is red; `optional_artifacts` are
  kept when present. A path starting `{run_dir}/` is under the step's run
  directory, any other under its checkout, for files, inputs and artifacts
  alike; JSON checks compare type as well as value.
  The spec may name a registry image pinned by digest, which the guest starts
  on loopback before the steps and removes after them. The guest gets the
  reviewed spec's bytes and runs nothing unless their sha256 is the admitted
  one. In the guest, `servers_run.py` checks each source out at its commit, timestamps every line
  of each step's output as it arrives and keeps its raw exit apart from its
  verdict; a step whose needs did not pass is recorded unrun. Each step's
  raw exit is recorded before its evidence is read, so a failure collecting
  it, or of the runner itself, leaves the exit and makes the receipt
  infrastructure, not red. The receipt
  carries the spec's digest, each source's author and shipped bundle digests
  and the commit the guest checked out, and the runner's full record. Green
  needs every source at its commit, every step passed and the registry
  removed. Each step's own shell reports, as its log's first line, the
  uid and HOME it runs with; a uid other than its user's (1000 for the gate
  user, 0 for root) is red. A spec marked `"root": true` runs every step as
  the guest's root, and runs only when its sha256 is in the operator config's
  `servers_root_specs`: the flag alone grants nothing, and any change to the
  spec's bytes is refused before boot. Its runner runs as root from the
  root-owned operator tree; its spec and bundles are root's, read-only, and
  its checkouts and run directories are root's alone. The host contract still
  holds as the gate user in prepare. Every other spec keeps the gate user's
  UID-1000 path. `servers` runs only in a guest.
  The spec's closed `images` member may name `registry`, the qualified awid
  registry export, and `cloud`, the Cloud release export. Each names its
  linux/amd64 manifest, config, revision and archive digest, and the completed
  servers run that kept the export: run id, spec digest, source, step,
  artifact and that run's receipt. Admission judges the run by the launcher's
  own records under `state_root`, following no link, and holds the receipt to
  them. A `cloud` entry also names the release's image index, which the
  export's layout must name and which must be in the operator config's
  `servers_cloud_indexes`; its one linux/amd64 member must be the manifest.
  Staging freezes a run-owned copy and reads every blob it reaches. Before
  any step, root loads each copy for linux/amd64 into the guest's containerd
  store and proves it by the immutable digest the layout names, the
  platform-selected manifest and the revision; the steps read the record at
  `/opt/vm-gate/images/<name>.json`. Nothing is pulled.

### Merak

Select the dedicated KVM host with `--target merak`. The Mac operator config
supplies `merak.host` (an SSH alias with a trusted host key),
`merak.base_sha256`, and `merak.launcher_image_id` (the immutable local Docker
image ID including `sha256:`). Set `merak.manifest` to the absolute path of
the approved Merak toolchain manifest and `merak.package_delta` to its recorded
OS package comparison. Each Merak receipt carries both file digests, the
observed Python binary hash and the package comparison itself. Build the launcher from `scripts/vm-gate/merak`
with a digest-pinned Debian base supplied as the `BASE` build argument.

The separate Ubuntu guest-base recipe takes its OS package input from
[`merak/guest-os-packages.txt`](merak/guest-os-packages.txt). Copy the list
from the reviewed source revision beside the guest recipe's `bootstrap.sh`.
Use the list for the initial Ubuntu package installation in that Bash script
and retain the separate pinned Docker package installation.

```bash
mapfile -t guest_os_packages < "$(dirname -- "${BASH_SOURCE[0]}")/guest-os-packages.txt"
apt-get update -qq
apt-get install -y -qq "${guest_os_packages[@]}"
```

The list includes `g++` for Framework CI's native dependencies and `unzip`
for the scripts suite's npm publisher. During base preparation, verify both
commands on `PATH` and record their versions. Capture the new disk's actual
`dpkg` inventory and observed tool records in its manifest. Compare the
inventory, including resolved dependencies, to the reference manifest and
record the comparison digest in `package_delta_sha256`. Activate the reviewed
raw disk digest, manifest and package comparison together.

Whole-host runs get the measured CPUs and memory the host can spare. The
host keeps an eighth of its memory (at least 2 GiB), and each running QEMU
reserves another 4 GiB beyond its guest memory. Whole-host runs, including
the scale harness, hold the existing exclusive lock.

Package branch runs can select a bounded slot with `vm-gate run --target merak
--merak-slot 1 --merak-memory-class package ...`. The operator's
`merak.memory_classes` object maps workload classes to `bounded` or
`whole-host`, for example `{"package": "bounded", "image-journey": "whole-host"}`.
Launchers declare their workload class, including when they call `Runtime`
directly. A slot request needs an explicit `bounded` class. Use the exclusive
whole-host path for jobs that build a candidate image and drive a journey.
With no slot requested, whole-host admission works without a class. An
explicit class is recorded in the controller summary.

The operator's `merak.slots` object defines the available slots (positive
integer keys written as strings) and their limits. For example, a three-slot
package profile for the 12-CPU, 62.1 GiB Merak host is:

```json
{
  "1": {"cpus": 4, "memory_mib": 14336},
  "2": {"cpus": 4, "memory_mib": 14336},
  "3": {"cpus": 4, "memory_mib": 14336}
}
```

The host refuses a busy slot or any allocation that would exceed measured
CPU or memory capacity after counting active guests, each launcher's
overhead and the host memory reserve. A slot stays locked until its own
teardown, and the host holds a shared lock to exclude whole-host runs.
An interrupted controller's recorded allocation remains until its exact
run is reconciled, even if its slot leaves the configured profile. Drain
and reconcile bounded runs before switching all bound-slot launchers to
this version. Older helpers only count reservations for slots 1 and 2, so
upgrade them before starting any guest in a higher-numbered slot. The
admission record names the slot and size. The
bounded receipt also records launcher cgroup CPU time, throttling, peak
memory and peak overlay allocation. Continue to preflight staging and
disk space per run.

Place the verified disk at `~/.local/share/aweb-gates/base/<sha256>.raw` with
mode 0444. Each invocation
boots a new writable overlay and NoCloud seed under
`~/.local/share/aweb-gates/runs/<run-id>`. The controller reaches the guest SSH listener through the launcher container’s
loopback interface using the pinned host connection. The controller checks both SSH pins and runs the shared Linux
executor, host manifest checks and ledger import. The guest has its own Docker
daemon. Its writable disk contains its containers, volumes, networks and source
checkout. Closure records the removed launcher ID and disk directory, and is
read back on a fresh SSH connection.

Set `default_target` to `merak` to queue gates and qualifications on the
dedicated host. An explicit `--target hetzner`, `--type ccx33` or `--type ccx43` selects Hetzner.
The default for configurations without this setting is Hetzner.

The Merak closure includes sampled physical host memory use, minimum host
filesystem free space, peak allocated overlay bytes and the launcher's cgroup
memory peak when readable. Use those figures with the native stage times and
total elapsed time to assess capacity.

A Merak host administrator installs the reviewed helper with
`make merak-egress-install` from the repository root (`MERAK=<ssh host>`
selects the host). It copies `merak_egress.py` to the host, runs
`sudo ./merak_egress.py install` there and checks that the installed digest
equals the file's. Any change to `merak_egress.py`, formatting included,
needs this reinstall before the next Merak run. The installer
checks the nftables policy in a fresh network namespace and validates the
restricted sudo grant. The controller verifies the installed helper digest at
admission. Each run creates its own IPv4 bridge and nftables table before
booting its launcher. The table filters both original and translated destinations,
restricts forwarding to the physical public uplink and pins DNS to 1.1.1.1
and 9.9.9.9. Closure removes the launcher, bridge and table in that order.

### Pilot scale diagnostics on Merak

Dispatch grants one slot for a dataset build or one named scenario at one
scale. Check the release queue before each allocation. Use the normal pinned
guest base and a pinned launcher image built with the harness disk support in
`merak/boot.sh`. The operator's Merak settings include:

| Setting | Value |
| --- | --- |
| `harness_pilot_repo` | Absolute path of the operator's aweb-cloud checkout |
| `harness_cleanup_reserve_bytes` | Host disk space reserved for cleanup |
| `harness_slot_seconds` | Object with separate `build` and `measure` windows, sized from step 0 |
| `release_timeout_seconds` | Execution budget, at most 14,400 seconds |

Pass the estimated peak bytes that coexist in the guest, including staged
dumps, databases and replicas, WAL, restore files and images. Admission checks
the host's current free space for that overlay growth, export disks and cleanup.
Guest preparation compares the estimate with 70% of its current free space.

```sh
vm-gate harness build --repo "$pilot" --sha "$commit" --seed seed.json \
  --guest-peak-bytes "$peak" --full-export-bytes "$full" --small-export-bytes "$small"

vm-gate harness measure --repo "$pilot" --sha "$commit" --scale small \
  --scenario restore --manifest-sha256 "$manifest_digest" --guest-peak-bytes "$peak"
```

Both operations run their fixed Make target as gateuser in the detached pilot
checkout. The launcher supplies `HARNESS_SOURCE_SHA` and an empty
`HARNESS_OUTPUT` directory.

* `make harness-build` reads `HARNESS_SEED_SPEC` (JSON fields `cohort_seed`,
  `scale_parameters` and `cloner_version`). It writes `full.dump`,
  `small.dump`, `full.json` and `small.json` to the output directory. Each
  manifest carries `scale`, `seed`, `migration_heads` (object of revisions),
  `bytes`, `sha256` (lowercase hex) and `created_at` (timestamp with zone).
  Both scales share the seed and migration heads. The compressed dumps together
  fit within 150 GB. Merak exposes only the two bounded export devices.
* `make harness-run` reads `HARNESS_MANIFEST` and `HARNESS_DATASET`, restored
  from one read-only device. It receives one `HARNESS_SCENARIO`, touches
  `HARNESS_SCENARIO_STARTED` at the end of restore, then has up to 90 minutes
  for the scenario. It writes a JSON object to `HARNESS_OUTPUT/report.json`.
  The guest retains the report under `/var/log/vm-gate/harness/`.

Dispatch owns `~/.local/share/aweb-gates/datasets/current` on Merak. Each disk
begins with a 4-byte big-endian manifest length and canonical JSON, followed
by dump bytes at offset 65536. Under the host slot lock, the host verifies
both exports after guest removal and publishes them with one atomic rename.
The host journals the previous generation before switching the pointer. During
recovery it restores that generation unless a per-run publication receipt
commits the new pair. Old-generation deletion errors have their own receipt
field and leave the committed pair usable. The next harness admission
also clears abandoned generations. A measurement hashes its input before
guest boot. The run's `summary.json` records the pilot commit under
`sha`, the tooling commit under `tooling_sha`, the execution budget, total slot occupancy under
`cleanup.slot_seconds`, and either both published manifest digests under
`cleanup.published` or the retained report path and digest. These diagnostics
use a run-local ledger. The host reserves the existing `cleanup_seconds` budget
within each slot and measures elapsed time through lock release. If the optional
launcher memory probe cannot fit its Docker timeout before the work cutoff, the
host records `skipped_for_cleanup` and starts removal. A slot overrun
fails qualification and preserves the target exit and resource removal evidence.
If the helper stops before recording the release time, reconciliation reports
the slot as unverified.

### Hosted founder diagnostic

`run --project aweb-cloud --diagnostic hosted-founder --intent branch` is a
disposable diagnostic, with its own receipt kind and `release_qualified: false`.
It accepts no arbitrary command/stage selector or release image. It selects
exactly `image founder` from the pinned Cloud source, requires its pinned sink
repository and the existing three-file `--pair` / `--pair-receipt-sha256`, and
reuses the pair-source bundle and private-channel teardown. Cloud consumes the
existing `AWEB_GATE_PAIR_*` variables. The required diagnostic rows are
`tool-image`, `image`, and `founder`; missing, duplicate, malformed, failed or
unexpected coverage refuses success. The ordinary full-project invocation and
its all-stage verdict remain unchanged.

```sh
VM_GATE_CONFIG=/path/to/operator.json gate/vm-gate run \
  --project aweb-cloud --diagnostic hosted-founder --intent branch \
  --repo /path/to/cloud --sha <exact-cloud-sha> --machine merak \
  --sink-repo /path/to/ac --pair /path/to/three-file-pair \
  --pair-receipt-sha256 <receipt-sha256> --receipt /path/to/diagnostic.json
```

Source, sink, pair and platform are admitted before Docker. A sink-delivered code
qualifies this diagnostic only: real outbound delivery to an authorised readable
mailbox, public-CA TLS and customer hosted E2E remain separate.
