// Marks a mail or chat message read once Claude has taken it. Claude Code runs this for every
// prompt it takes, a channel message included, and never for a message it
// ignored: sending the notification does not tell the two apart. A failure
// leaves the message unread, and never touches the prompt.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

// The tag Claude Code opens this plugin's messages with. It escapes the quotes
// in a value, so a sender's text cannot add an attribute; the rest of the
// prompt is the sender's and is not read.
const TAG = /^<channel source="plugin:aweb-channel-standing:aweb-channel-standing"((?: [a-z_]+="[^"]*")*)>/;

/** The client's arguments that mark what this prompt shows read, or null. */
function markRead(prompt) {
  const tag = TAG.exec(prompt);
  if (!tag) return null;
  const meta = Object.fromEntries([...tag[1].matchAll(/ ([a-z_]+)="([^"]*)"/g)].map(([, name, value]) => [name, value]));
  // A notice that a message could not be decrypted is not the message.
  if (!meta.message_id || meta.decrypted === "false") return null;
  if (meta.type === "mail") return ["mail", "ack", "--", meta.message_id];
  if (meta.type === "chat" && meta.session_id) return ["chat", "read", `--session-id=${meta.session_id}`, `--message-id=${meta.message_id}`];
  return null;
}

const { AWEB_STANDING_CLIENT: client, AWEB_STANDING_IDENTITY_HOME: home } = process.env;
const args = markRead(JSON.parse(readFileSync(0, "utf8")).prompt ?? "");
if (args && client && home) spawnSync(client, ["--identity-home", home, ...args], { stdio: "ignore", timeout: 25_000 });
