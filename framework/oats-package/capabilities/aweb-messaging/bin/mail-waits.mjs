#!/usr/bin/env node
// Claude's hook after a tool call behind the stream bridge (lib/mail-waits.mjs says what it does):
//   node mail-waits.mjs <home>/.aweb-stream/waiting
// It always ends with exit 0. main() keeps its own time limit (WORK_LIMIT_MS); the timer below is a
// backstop that ends the process at TIME_LIMIT_MS. It can fire only while main() waits for Claude's
// input, before the lock is taken: the rest of main() runs without a pause.
import { TIME_LIMIT_MS, main } from "../lib/mail-waits.mjs";

setTimeout(() => process.exit(0), TIME_LIMIT_MS).unref();
process.on("uncaughtException", () => process.exit(0));
process.on("unhandledRejection", () => process.exit(0));
await main();
