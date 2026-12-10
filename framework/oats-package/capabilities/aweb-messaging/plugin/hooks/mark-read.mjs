// Marks a mail read once Claude has taken it. Claude Code runs this for every
// prompt it takes, a channel message included, and never for a message it
// ignored: sending the notification does not tell the two apart. A failure
// leaves the mail unread, and never touches the prompt.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

// The tag Claude Code opens this plugin's messages with. It escapes the quotes
// in a value, so a sender's text cannot add an attribute; the rest of the
// prompt is the sender's and is not read.
const TAG = /^<channel source="plugin:aweb-channel-standing:aweb-channel-standing"((?: [a-z_]+="[^"]*")*)>/;

function shownMailID(prompt) {
  const tag = TAG.exec(prompt);
  if (!tag) return null;
  const meta = Object.fromEntries([...tag[1].matchAll(/ ([a-z_]+)="([^"]*)"/g)].map(([, name, value]) => [name, value]));
  // A notice that a mail could not be decrypted is not the mail.
  if (meta.type !== "mail" || meta.decrypted === "false") return null;
  return meta.message_id || null;
}

const { AWEB_STANDING_CLIENT: client, AWEB_STANDING_IDENTITY_HOME: home } = process.env;
const id = shownMailID(JSON.parse(readFileSync(0, "utf8")).prompt ?? "");
if (id && client && home) spawnSync(client, ["--identity-home", home, "mail", "ack", "--", id], { stdio: "ignore", timeout: 25_000 });
