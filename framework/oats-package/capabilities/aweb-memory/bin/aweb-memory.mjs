#!/usr/bin/env node
// aweb.memory's hooks. The kernel runs it as `node <this> <event>` and reads the last line as JSON:
//   spawn    the start card, as the agent's brief (lib/memory.mjs startCard); it never fails a start
//   upgrade  a move of the module is always taken, also back: the capability keeps no state, so the
//            move needs no apply and may be made while the agent runs (live)
import { startCard } from "../lib/memory.mjs";

const event = process.argv[2];
if (event === "spawn") console.log(JSON.stringify(await startCard(process.env)));
else if (event === "upgrade") console.log(JSON.stringify(process.env.OATS_UPGRADE_PHASE === "apply" ? { meta: {} } : { adopt: true, undo: true, live: true }));
else {
  process.stderr.write(`aweb.memory: no event ${event}\n`);
  process.exitCode = 2;
}
