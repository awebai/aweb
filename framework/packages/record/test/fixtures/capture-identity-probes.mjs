import childProcess from "node:child_process";

// Capture lock records read Darwin's boot and process-start identity before
// starting the worker. Everything else must use the fixture's manager or
// asynchronous worker path.
export function guardCaptureSyncChildren(message, fakeManager) {
  const { spawnSync, execFileSync } = childProcess;
  const startOptions = ["-o", "lstart=", "-o", "stat=", "-p"];
  const refuse = () => { throw new Error(message); };
  childProcess.spawnSync = (command, args, options) => {
    if (process.platform === "darwin" && command === "ps" && args?.length === startOptions.length + 1 &&
        startOptions.every((option, index) => args[index] === option) &&
        /^[1-9]\d*$/.test(args[5]) && !options?.shell) {
      return spawnSync(command, args, options);
    }
    if (fakeManager && ["launchctl", "systemctl"].includes(command)) return fakeManager(command, args);
    return refuse();
  };
  childProcess.execFileSync = (command, args, options) => {
    if (process.platform === "darwin" && command === "/usr/sbin/sysctl" && args?.length === 2 &&
        args[0] === "-n" && args[1] === "kern.boottime" && !options?.shell) {
      return execFileSync(command, args, options);
    }
    return refuse();
  };
}
