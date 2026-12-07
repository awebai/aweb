// sanitize.mjs <in> <out> (revision 2, the probe packet's, with the release-prep scratch's kernels CAND and B31): host paths out of an evidence file. Each instance home becomes <home:NAME>,
// the deployment <dep>, the kernels <kernel:NEW|K414|OLD>, node <node>, the waiting markers' directory
// <waiting-dir>, the tmux directory <tmux>, the probe scratch <probe>, the host user's home <user-home>.
import { readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { execSync } from "node:child_process";
import { hostname, userInfo } from "node:os";
const [inp, out] = process.argv.slice(2);
const P = dirname(new URL(import.meta.url).pathname).replace(/^\/private/, "");
const H = "<developer-home>";
const tmux = `${P}/t`;
let s = readFileSync(inp, "utf8");
for (const pre of ["/private" + P, P]) s = s.replace(new RegExp(pre.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&") + "/dep/agents/([^/\"' ]+)/instances/([^/\"' \\\\]+)", "g"), (_, agent, inst) => inst.startsWith(".") ? `<dep>/agents/${agent}/instances/${inst}` : `<home:${inst}>`);
const pairs = [
  [`${P}/kernel-b31/framework/bin/oats.mjs`, "<kernel:B31>"], ["/private" + `${P}/kernel-b31/framework/bin/oats.mjs`, "<kernel:B31>"], [`${P}/kernel/framework/bin/oats.mjs`, "<kernel:CAND>"], ["/private" + `${P}/kernel/framework/bin/oats.mjs`, "<kernel:CAND>"], [`${H}/.work-aweb-core-release-prep/framework/node_modules`, "<node_modules>"],
  ["/private" + P + "/dep-sa", "<dep-sa>"], [P + "/dep-sa", "<dep-sa>"],
  [`${H}/evidence/kernel-0.70.8/node_modules/@awebai/oats/bin/oats.mjs`, "<kernel:OLD>"],
  [process.execPath, "<node>"], ["/private" + tmux, "<tmux>"], [tmux, "<tmux>"],
  ["/private" + P + "/dep", "<dep>"], [P + "/dep", "<dep>"], ["/private" + P, "<evidence>"], [P, "<evidence>"], [H, "<developer-home>"], ["<user-home>", "<user-home>"],
];
for (const [a, b] of pairs) s = s.split(a).join(b);
s = s.replace(/(\/private)?\/tmp\/claude-\d+\/s\/\d*(\/scratchpad)?/g, "<scratch>").replace(/\/tmp\/oats-waiting-\d+/g, "<waiting-dir>").replace(/\/tmp\/oats-upgrade-plan-/g, "<tmp>/oats-upgrade-plan-").replace(/local\/\/?<evidence>/g, "local/<evidence>");
// Names of the machine and of its person (revision 2): the login and uid, the host and computer names, the full
// name, the git identity; and the values of the environment names that carry them.
const sh = (c) => { try { return execSync(c, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch { return ""; } };
const me = userInfo(), host = hostname();
const names = [
  [sh("git config --global user.email"), "<user-email>"], [sh("git config --global user.name"), "<user-name>"], [sh("id -F"), "<user-name>"],
  [host, "<host>"], [host.split(".")[0], "<host>"], [sh("scutil --get ComputerName"), "<host>"], [sh("scutil --get LocalHostName"), "<host>"],
  [me.username, "<user>"],
].filter(([a]) => a && a.length >= 3).sort((x, y) => y[0].length - x[0].length);
const envNames = /^(USER|LOGNAME|USERNAME|HOSTNAME|HOST|SSH_[A-Z_]*|TERM_SESSION_ID|ITERM_SESSION_ID|__CF_USER_TEXT_ENCODING|XPC_[A-Z_]*|SECURITYSESSIONID|Apple_PubSub_Socket_Render|DISPLAY)$/;
try { const j = JSON.parse(s); if (j && typeof j === "object" && !Array.isArray(j) && Object.keys(j).some((k) => envNames.test(k))) { for (const k of Object.keys(j)) if (envNames.test(k)) j[k] = "<redacted>"; s = JSON.stringify(j, null, 1); } } catch { /* not an env capture */ }
s = s.replace(/^((?:export )?(?:USER|LOGNAME|USERNAME|HOSTNAME|HOST|SSH_[A-Z_]*|TERM_SESSION_ID|__CF_USER_TEXT_ENCODING)=).*$/gm, "$1<redacted>");
for (const [a, b] of names) s = s.split(a).join(b);
s = s.replace(new RegExp(`(tmux|claude|oats-waiting)-${me.uid}\\b`, "g"), "$1-<uid>");
const leftNames = names.map(([a]) => a).filter((a) => s.includes(a));
if (leftNames.length) { console.error(`LEFT A NAME in ${out}`); process.exitCode = 1; }
if (/\/Users\/|\/private\/|\/tmp\//.test(s)) { const m = s.match(/.{0,40}(\/Users\/|\/private\/|\/tmp\/).{0,60}/); console.error(`LEFT HOST PATH in ${out}: ${m?.[0]}`); process.exitCode = 1; }
writeFileSync(out, s);
