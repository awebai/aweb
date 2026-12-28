// What an ordinary agent's launch already has from this capability, answered whole. A framework that does not
// say that it knows `unchanged` (OATS_LAUNCH_UNCHANGED) takes that answer for an empty one, and drops the
// agent's client, its identity home and its channel for good. This hook is in the agent's home, so a later
// release cannot mend it: every release up to 0.1.10 is such a framework, and a person may go back to one.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { claudeOptions, CLIENT_PLUGIN, shellQuoted } from "./unasked.mjs";

/** The recorded options of Claude with those of unasked.mjs made for `client`. They name the client by its path, and
 *  a move of this capability (seat-upgrade.mjs) sets the client of the launch alone. */
function optionsFor(client, home, recorded) {
  const first = `--plugin-dir ${shellQuoted(CLIENT_PLUGIN)}`;
  if (!recorded?.startsWith(first)) return recorded;
  const channel = recorded.indexOf(" --plugin-dir ", first.length);
  return `${claudeOptions(client, home)}${channel < 0 ? "" : recorded.slice(channel)}`;
}

/** → `{ ok, moved, env, launch }`, or `{ ok: false, code, message }`: a start in another program than the one that the
 *  agent was made for has no channel to give it, as before this capability had a launch hook. `moved`: the client
 *  moved since the options were recorded, so `launch` holds others. */
export function recordedLaunch(env) {
  const { launch: recipe } = JSON.parse(readFileSync(join(env.OATS_INSTANCE_HOME, "instance.json"), "utf8"));
  const row = recipe?.hooks?.contributions?.find((c) => c.capability === "aweb.messaging");
  if (!row) return { ok: true };
  const harnesses = Object.keys(row.launch ?? {}), harness = env.OATS_HARNESS;
  if (harnesses.length && !harnesses.includes(harness)) {
    return { ok: false, code: "seat_harness_changed", message: `this agent hears its mail through ${harnesses.join(" and ")}, and ${harness} would start without a way to hear it` };
  }
  const values = recipe.hooks.env ?? {};
  const claude = optionsFor(values.AWEB_STANDING_CLIENT, dirname(values.AWEB_STANDING_IDENTITY_HOME ?? ""), row.launch?.claude);
  const moved = claude !== row.launch?.claude;
  return { ok: true, moved, env: Object.fromEntries((row.env ?? []).filter((name) => Object.hasOwn(values, name)).map((name) => [name, values[name]])),
    ...(harnesses.length ? { launch: moved ? { ...row.launch, claude } : row.launch } : {}) };
}
