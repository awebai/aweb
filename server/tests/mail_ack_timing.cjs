// Observe the test's actual Pi child processes without wrapping the executable.
const childProcess = require("node:child_process");
const { writeSync } = require("node:fs");
const { syncBuiltinESMExports } = require("node:module");

const spawn = childProcess.spawn;
childProcess.spawn = function (command, args, options) {
  if (command !== process.env.AWEB_STANDING_CLIENT || args?.[0] !== "mail" || args[1] !== "ack") {
    return spawn(command, args, options);
  }

  const record = (event, outcome = {}) => writeSync(2, `mail ack timing ${JSON.stringify({
    at: new Date().toISOString(), message_id: args[2], event, ...outcome,
  })}\n`);
  record("start");
  const child = spawn(command, args, options);
  child.once("spawn", () => record("spawned"));
  child.once("exit", (code, signal) => record("exit", { code, signal }));
  child.once("error", (error) => record("error", { code: error.code }));
  return child;
};
syncBuiltinESMExports();
