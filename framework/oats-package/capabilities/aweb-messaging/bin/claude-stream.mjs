#!/usr/bin/env node
// aweb.messaging:claude-stream-bridge:1
// The stream form of a Claude agent (lib/stream-bridge.mjs). A launch configuration names this
// file as its `executable`, with harness claude: the launcher then runs it in place of Claude,
// with Claude's own arguments, and it runs Claude itself. The line above is how the seat's start
// knows it, and so passes Claude no channel: do not change it.
import { main } from "../lib/stream-bridge.mjs";

process.exit(await main(process.argv.slice(2)));
