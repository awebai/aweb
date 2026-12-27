#!/usr/bin/env node
// aweb.messaging:claude-stream-bridge:1
// The stream form of a Claude agent (lib/stream-bridge.mjs). It runs in place of Claude, with
// Claude's own arguments, and it runs Claude itself. A launch configuration reaches it through
// the launcher beside it (bin/claude-stream, copied to a fixed path of the machine), or names
// this file itself where it has a fixed path. The line above is how the seat's start knows a
// stream launch, and so passes Claude no channel: do not change it.
import { main } from "../lib/stream-bridge.mjs";

process.exit(await main(process.argv.slice(2)));
