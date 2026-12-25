/**
 * The errors of Claude's service, as the stream bridge (stream-bridge.mjs) reads them, and its record of
 * the turns that such an error ended and that no mail's record asks for again.
 *
 * The form, seen with Claude Code 2.1.355 (`-p`, stream-json): a turn that an error ended has a line of
 * type `assistant` with the error's text and its kind in `error`, and then a `result` with `is_error: true`,
 * `subtype: "success"` and `terminal_reason: "api_error"`, which has the text and not the kind. So the bridge
 * reads the kind on the `assistant` line, and never the words. The kinds are those of the published type
 * `SDKAssistantMessageError` (`@anthropic-ai/claude-agent-sdk`, `sdk.d.ts`).
 */
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

/** The account cannot be used now, so every request is refused: the sign-in is missing or expired
 *  (`authentication_failed`: 401, "Not logged in"), the subscription is refused (`oauth_org_not_allowed`: 403,
 *  "Claude Code can't use your Claude subscription"), nothing is paid (`billing_error`), or a limit is used
 *  up (`rate_limit`: 429; the service also says it when it limits everybody for a moment). */
const ACCOUNT = new Set(["authentication_failed", "oauth_org_not_allowed", "account_on_hold", "verification_required", "billing_error", "rate_limit", "cloud_credential_error"]);
/** The service is down or cannot be reached (`server_error`: 500, 529, a lost connection). */
const SERVICE = new Set(["server_error", "overloaded"]);

/** Whose fault an error of this kind is: the "account"'s, the "service"'s, or "" for every other one (a full
 *  context, a bad request), which the same turn would meet again. */
export const faultOf = (kind) => (ACCOUNT.has(kind) ? "account" : SERVICE.has(kind) ? "service" : "");

/** What the agent is told of a turn that an error ended, so that it does nothing two times: the error comes
 *  at a request to the model, so each command that ran before it has its result in the conversation. */
export const REPEAT_NOTHING = "Your conversation shows each command that ran and its result: run none of them again. Look at what a background command did before you start it again.";

/** The name of the notice of the turns that an error ended and that no mail's record asks for (stoppedNotice). */
export const STOPPED_NOTICE = "turn_stopped";
/** That notice. `turns`: how many turns; `first` and `last`: when the first and the last of them ended. */
export const stoppedNotice = ({ turns, first, last }) => `<channel source="aweb" type="channel" notice="${STOPPED_NOTICE}">\n${turns > 1
  ? `Errors of Claude's service ended ${turns} turns of yours before they were done, the first at ${first} and the last at ${last}. Go on where each of them stopped.`
  : `An error of Claude's service ended your turn at ${last} before it was done. Go on where you stopped.`} ${REPEAT_NOTHING} What you write as text in this turn reaches nobody: what you owe to somebody goes with the aweb client. When nothing is left to do, end the turn.\n</channel>`;

const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

/** The one record of the turns that an error ended and that no mail's record asks for again,
 *  `.aweb-stream/stopped.json` (mode 0600) in the agent's home: a turn that Claude started by itself, the first
 *  task, a typed line, a chat, a notice, and a turn that went on after its reply was sent. It holds how many
 *  and when, and no text: the turns are in Claude's conversation. It goes when a turn on its notice ends well,
 *  so the next start gives the notice again until then. */
export class StoppedTurns {
  #dir; #file; #say; #now;
  constructor(home, say, now = Date.now) {
    this.#dir = join(home, ".aweb-stream");
    this.#file = join(this.#dir, "stopped.json");
    this.#say = say;
    this.#now = now;
    /** The record, or null when no such turn is open. */
    this.value = this.#load();
  }
  #load() {
    let text;
    try { text = readFileSync(this.#file, "utf8"); } catch (error) {
      if (error.code !== "ENOENT") this.#say(`the record of the turns that an error ended could not be read: ${error.message}`);
      return null;
    }
    try {
      const { turns, first, last } = JSON.parse(text);
      if (Number.isSafeInteger(turns) && turns > 0 && TIME.test(first) && TIME.test(last)) return { turns, first, last };
    } catch { /* said below */ }
    this.#say(`${this.#file} is not a record of the bridge: it is not used`);
    return null;
  }
  /** One more turn ended so, now. `again`: it was the turn on the notice itself, so it is no other turn. */
  add({ again = false } = {}) {
    const last = `${new Date(this.#now()).toISOString().slice(0, 19)}Z`;
    this.value = { turns: (this.value?.turns ?? 0) + (again && this.value ? 0 : 1), first: this.value?.first ?? last, last };
    try {
      mkdirSync(this.#dir, { recursive: true, mode: 0o700 });
      writeFileSync(`${this.#file}.tmp`, `${JSON.stringify(this.value)}\n`, { mode: 0o600 });
      renameSync(`${this.#file}.tmp`, this.#file);
    } catch (error) { this.#say(`the turn that an error ended could not be kept in the home (${error.message}): a stop of the bridge loses it`); }
  }
  clear() {
    this.value = null;
    try { rmSync(this.#file, { force: true }); } catch (error) { this.#say(`${this.#file} could not be removed: ${error.message}`); }
  }
}
