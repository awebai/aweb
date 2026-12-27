#!/usr/bin/env node
// turn-record — single shipped entry point for the record core.
//
//   turn-record capture [...]   land sessions and aw logs in the record
//   turn-record recall  [...]   search the record
//
// The subcommand scripts read process.argv.slice(2), so the subcommand name
// is removed before importing them.

const sub = process.argv[2];
const rest = () => process.argv.splice(2, 1);

switch (sub) {
  case "capture":
    rest();
    await import("./capture.mjs");
    break;
  case "recall":
    rest();
    await import("./recall.mjs");
    break;
  default:
    console.error(
      "usage: turn-record <capture|recall> [options]\n" +
        "  capture [--status|--owner <name>|--root <dir>]\n" +
        "  recall  [--kind k] [--thread t] [--from f] [--show id] <query>",
    );
    process.exit(sub === undefined || sub === "--help" || sub === "-h" ? 0 : 2);
}
