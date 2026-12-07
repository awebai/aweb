// Probe receipt: one line per run of a core hook script (spawn | launch | upgrade), by any node that loads it.
const a = process.argv[1] || "";
if (/oats-core\.mjs$/.test(a)) require("fs").appendFileSync("<probe>/hook-log", new Date().toISOString() + " pid=" + process.pid + " instance=" + (process.env.OATS_INSTANCE || "") + " event=" + (process.argv[2] || "") + " preview=" + (process.env.OATS_LAUNCH_PREVIEW || "0") + " oatsEvent=" + (process.env.OATS_EVENT || "") + " upgradePhase=" + (process.env.OATS_UPGRADE_PHASE || "-") + " script=" + a + "\n");
