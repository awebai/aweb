/** lib/kernel-features.mjs — the kernel features this binary implements: `features` in `version --json`
 *  (the Desktop API v1 probe) and in `status --json` (lib/roster-read.mjs), which a remote roster relays
 *  as the host's (feature server-probe-features, lib/servers.mjs hostFeatures). ONE list for both,
 *  emitted at output time, never stored, and frozen: an answer carries it by reference. A name must pass hostFeatures's check
 *  (test/cli-json-contract.test.mjs). Kernel-private, not exported from `./core`. Dependency-free. */
import { SESSION_RESUME_FEATURE } from "./session-resume-contract.mjs";
import { THREAD_STAYS_FEATURE, TOP_LEVEL_THREADS_FEATURE } from "./top-level-threads.mjs";
import { THREAD_TIE_FEATURE } from "./thread-tie.mjs";

/** New rules for an agent that runs (lib/live-renewal.mjs): `oats instance renew` and `oats instance rest`,
 *  `start --continue --no-turn`, and `rules` on the status rows of agents that run. */
export const LIVE_RULES_FEATURE = "live-rules";

/** `oats restart <instance>` (lib/agent-restart.mjs): one agent's program started again with its conversation,
 *  or nothing stopped; with an empty one on `--empty`. */
export const AGENT_RESTART_FEATURE = "agent-restart";

/** The harnesses the kernel can select and advertise without loading the launcher. */
export const LAUNCH_HARNESSES = Object.freeze(["pi", "claude", "codex", "antigravity"]);

/** `oats spawn --task-file -` reads the task from standard input: how a routed spawn's task reaches
 *  its host (lib/servers.mjs routeCommand); a host that does not list this gets it as an argument. */
export const SPAWN_TASK_STDIN_FEATURE = "spawn-task-stdin";
/** Session providers (lib/session-providers.mjs): a session backend a capability supplies, beside the
 *  kernel's built-in ones. A host that lists this takes `--backend <provider>`, records and answers
 *  provider homes; one that does not refuses such a home's session verbs. */
export const SESSION_PROVIDERS_FEATURE = "session-providers";
/** A harness that runs in a provider home OATS recorded stopped is reported on the home's status
 *  row and its remote roster row: `outsideOats` (lib/session-providers.mjs outsideOatsOf). A row
 *  from a kernel that does not list this never carries the key, so its absence says nothing there. */
export const PROVIDER_OUTSIDE_OATS_FEATURE = "provider-outside-oats";
/** A session provider's `check` is handed the model of the launch that is planned (`launch.model`,
 *  only when the launch names one), and what a READY check warned of is relayed in the `warnings`
 *  of a spawn's preview and of a spawn's, a start's and a restart's answer (lib/session-providers.mjs
 *  launchReadiness). A kernel that does not list this hands no model and drops those warnings, so
 *  a provider gates on it what it can only judge from the model. */
export const LAUNCH_MODEL_CHECK_WARNINGS_FEATURE = "launch-model-and-check-warnings";
/** The turn fact (lib/turn-activity.mjs): `activity` on `oats status --json` instance rows and on
 *  `oats server roster --json` rows, `"working"`, `"idle"` or `null`. A kernel that does not list
 *  this never sends the field, so its absence says nothing there. */
export const STATUS_ACTIVITY_FEATURE = "status-activity";
/** `oats session input` to a tmux home refuses E_SESSION_PROMPT_OPEN, nothing typed, while the
 *  session holds a `permission` claim (lib/core.mjs inputInstanceSession, #2125). On a kernel that
 *  does not list this, such an input is typed and its Enter answers the prompt: a client reads the
 *  refusal as "the prompt is open, nothing was sent" only where the feature is listed. */
export const SESSION_INPUT_PERMISSION_REFUSAL_FEATURE = "session-input-permission-refusal";
/** Antigravity input checks its pane before typing and again before submitting the paste. */
export const SESSION_INPUT_SCREEN_REFUSAL_FEATURE = "session-input-screen-refusal";
/** A due wake starts a home on a session provider that OATS stopped, as it starts a stopped tmux
 *  home (lib/schedule.mjs performWake; KP-1, oats-project/oats#2122). A kernel that does not list
 *  this never starts such a home: its wake stays refused until a person starts the home. A client
 *  says which of the two a person can expect only from this. */
export const WAKE_STARTS_PROVIDER_HOME_FEATURE = "wake-starts-provider-home";
/** Provider-declared launch choices (lib/launch-choices.mjs; KP-14, oats-project/oats#2122):
 *  `sessionProviders.<name>.launchChoices` in a manifest, `--launch-choice <name>=<value>` on
 *  `oats spawn`, `oats session start` and `oats session restart`, and `choices` in the planned launch
 *  and the launch input of a provider that declares the name. A kernel that does not list this
 *  refuses the flag as unknown and a manifest that declares the key. `launchOptions` in
 *  `oats version --json` is another thing, the kernel's own launch switches, and does not change. */
export const LAUNCH_CHOICES_FEATURE = "launch-choices";
/** A trigger's failed spawns as rows (lib/triggers.mjs recordFailure; KP-15, oats-project/oats#2122):
 *  `failures` (newest first, at most 50) and `failuresTotal` on each row of `oats trigger status --json`.
 *  A kernel that does not list this sends neither: only `lastError`, the last one. */
export const TRIGGER_FAILURE_HISTORY_FEATURE = "trigger-failure-history";
/** The schedule or trigger that made an instance (lib/made-by-automation.mjs; KP-16, oats-project/oats#2122):
 *  `automation`, `{ kind, id, qualifiedId }` or `null`, in instance.json, on the `spawned` event and on
 *  `oats status --json` and `oats server roster --json` rows. A label, never proof. A kernel that does
 *  not list this never sends the key, so its absence says nothing there. */
export const STATUS_AUTOMATION_FEATURE = "status-automation";
/** `oats settings set|unset <capability> <key> [<value>]` (lib/settings-set.mjs; KP-17,
 *  oats-project/oats#2122): one host setting recorded in the deployment's oats-local.yaml by the kernel's
 *  own writer and checks, an operator's command (E_SETTINGS_OPERATOR_ONLY inside an instance). A kernel
 *  that does not list this has no such command. */
export const SETTINGS_SET_FEATURE = "settings-set";
/** A capability's spawn hook may publish its receipt while it runs (`"spawnReceipt": true` in its
 *  manifest): frames on fd 3, each acknowledged on fd 4 once it is durably in the home's marker
 *  (lib/core.mjs runReceiptHook). A capability that needs this sets its compatibility.oats floor to
 *  the first kernel that lists it. */
export const HOOK_RECEIPT_FEATURE = "hook-receipt";
/** The kernel's built-in session backends: `sessionBackends` in `oats version --json`. A session
 *  provider is never listed there: it is a capability's, named by the homes and souls that have it. */
export const BUILTIN_SESSION_BACKENDS = Object.freeze(["tmux"]);
/** A session provider's name, and what `--backend` takes. */
export const SESSION_PROVIDER_NAME_RE = /^[a-z0-9][a-z0-9-]{0,39}$/;
export const KERNEL_FEATURES = Object.freeze(["retire-home", "session-start", "session-restart", "launch-config", "schedule", "schedule-host-caps", "session-upload", "operations", "instance-git", "instance-git-remote", "souls-declarations", "lifecycle-plans", "retire-retention", "readiness", "spawn-preview", "instance-events", "instance-events-2", "schedule-history", "schedule-read-2", "spawn-preview-2", "spawn-idempotency", "spawn-idempotency-2", "spawn-apply-2", "workspace-v2", "instance-modules", "spawn-provider-payload", "served-identity", "packages-no-approval", "spawn-name", "settings-origins", "team-model-3", "settings-declared", "capabilities-private", "layers-from", "harness", "package-souls", "triggers", "automations", "desktop-facts", "launch-preference", "preview-composed-from", "observe-max-age", "spawn-preview-max-age", "launch-config-default", "capability-show", "capture-file", "workspace-identity", "server-connect", "capability-route", "servers-per-workspace", "operator-default-soul", "waiting-on-you", "automation-descriptions", "souls-capabilities", "soul-composed-instructions", "teams-conditional-default", "server-probe-features", "worktree-event", "trigger-sources", "session-attach-detach-key", "lifecycle-kernel-codes", "schedule-run-warnings", "lifecycle-claim-stop", "launch-prompt-dev-channel", "soul-launch", "retire-plan-own-worktree", "spawn-kernel-codes", "soul-skills", "roster-workspace-key", "spawn-apply-max-age", "status-retire-state", "session-inspect-size", "session-inspect-running", "deployments-list", "soul-composed-skills", "instance-color", "spawn-suggest-name", "instance-upgrade", "session-attach-no-status-line", "session-attach-prefix-scroll", "instance-suggest-name", "spawn-apply-suggest-name", SESSION_RESUME_FEATURE, "session-continue", "instance-background", "instance-pin", "instance-same-work", "instance-related-work", "warm-reader", "status-liveness", "lifecycle-claim-start", "wake-hold", "spawn-attribution", "workspace-tasks-payload", "settings-committed-only", "schedule-host-register-only", SPAWN_TASK_STDIN_FEATURE, "instance-board", SESSION_PROVIDERS_FEATURE, PROVIDER_OUTSIDE_OATS_FEATURE, LAUNCH_MODEL_CHECK_WARNINGS_FEATURE, STATUS_ACTIVITY_FEATURE, SESSION_INPUT_PERMISSION_REFUSAL_FEATURE, SESSION_INPUT_SCREEN_REFUSAL_FEATURE, WAKE_STARTS_PROVIDER_HOME_FEATURE, LAUNCH_CHOICES_FEATURE, TRIGGER_FAILURE_HISTORY_FEATURE, STATUS_AUTOMATION_FEATURE, SETTINGS_SET_FEATURE, HOOK_RECEIPT_FEATURE, "spawn-team", TOP_LEVEL_THREADS_FEATURE, THREAD_TIE_FEATURE, THREAD_STAYS_FEATURE, LIVE_RULES_FEATURE, AGENT_RESTART_FEATURE]);
/** The agent's board (feature instance-board, lib/instance-board.mjs): `boardApi` in the probe, the board
 *  file and the board commands' answers. */
export const BOARD_API = 1;
/** The warm reader's protocol (`oats reader --stdio`, lib/reader.mjs): `readerApi` in the probe and in the reader's hello. */
export const READER_API = 1;
