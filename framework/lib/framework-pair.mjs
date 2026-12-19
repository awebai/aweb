/** Whether the native pair's launcher started this kernel.
 *  Only the launcher sets it, in this process, before it imports bin/oats.mjs. It lives in module
 *  state, so no environment variable can set it and no child inherits it. It imports nothing, so it
 *  loads on any Node that runs ESM. */
let pair = false;
export function enterFrameworkPair() { pair = true; }
export function isFrameworkPair() { return pair; }
/** The command a person runs this kernel by, as a message names it. */
export function clientCommand() { return pair ? "aweb" : "oats"; }
