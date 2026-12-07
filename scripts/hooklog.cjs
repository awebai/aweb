// Receipt: one line per run of a core hook script, by any node that loads it.
const a = process.argv[1] || "";
if (/oats-core\.mjs$/.test(a)) require("fs").appendFileSync(require("path").join(__dirname, "hook-log"), new Date().toISOString() + " pid=" + process.pid + " instance=" + (process.env.OATS_INSTANCE || "") + " event=" + (process.argv[2] || "") + " oatsEvent=" + (process.env.OATS_EVENT || "") + " script=" + a + "\n");
