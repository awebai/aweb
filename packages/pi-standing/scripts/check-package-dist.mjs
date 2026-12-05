#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { join } from "node:path";

const root = new URL("..", import.meta.url);
const distPath = join(root.pathname, "dist", "index.js");
let selectedDistPath = distPath;
for (let index = 2; index < process.argv.length; index += 1) {
  if (process.argv[index] !== "--dist" || !process.argv[index + 1]) {
    throw new Error("usage: check-package-dist.mjs [--dist PATH]");
  }
  selectedDistPath = process.argv[index + 1];
  index += 1;
}

const dist = readFileSync(selectedDistPath, "utf8");

// The seat's bound client owns the event stream, decryption and sender
// verification (its own bundle checks guard them). Pi's dist must run that
// client, acknowledge only mail the session took, and open no stream of its own.
const requiredMarkers = [
  ["the seat's bound client", "AWEB_STANDING_CLIENT"],
  ["the client's channel stdio", '"channel", "stdio"'],
  ["acknowledgment through the client", '"mail", "ack"'],
  ["no acknowledgment of mail the channel could not decrypt", 'decrypted === "false"'],
];
const forbiddenMarkers = [
  ["a second event stream for the seat's identity", "event stream heartbeat timed out"],
  ["a second event stream for the seat's identity", "event stream local deadline reached"],
  ["the frozen aw client", "@awebai/aw"],
];

function validatePackageDist(candidate) {
  for (const [what, marker] of requiredMarkers) {
    if (!candidate.includes(marker)) {
      throw new Error(`pi-extension dist is missing ${what} (marker: ${JSON.stringify(marker)})`);
    }
  }
  for (const [what, marker] of forbiddenMarkers) {
    if (candidate.includes(marker)) {
      throw new Error(`pi-extension dist contains ${what} (marker: ${JSON.stringify(marker)})`);
    }
  }
}

validatePackageDist(dist);
console.log("pi-extension package dist runs the seat's bound client and opens no event stream of its own");
