/** Launch-only tmux observations of the visible pane. Both identity and
 * geometry reads must agree, and every physical row must be accounted for. */
import { execFileSync } from 'node:child_process';
import { isAbsolute } from 'node:path';

export const LAUNCH_PANE_FORMAT = '#{window_id}\t#{pane_id}\t#{pane_pid}';
const SNAPSHOT_FORMAT = `${LAUNCH_PANE_FORMAT}\t#{pane_width}\t#{pane_height}\t#{window_panes}`;
export function launchPaneTarget(socket, output) {
  const fields = String(output).trim().split('\t');
  if (!isAbsolute(socket || '') || fields.length !== 3 || !/^@\d+$/.test(fields[0]) || !/^%\d+$/.test(fields[1]) || !/^[1-9]\d*$/.test(fields[2])) throw new Error('invalid launch pane identity');
  return { socket, windowId: fields[0], paneId: fields[1], pid: fields[2] };
}
export function launchPromptTransport(io, { preserveTrailingSpaces = false } = {}) {
  const run = (target, args, timeout) => {
    if (!isAbsolute(target.socket || '') || !/^%\d+$/.test(target.paneId || '') || !Number.isFinite(timeout) || !(timeout > 0)) throw new Error('invalid launch target');
    return String((io?.exec || execFileSync)('tmux', ['-u', '-S', target.socket, ...args], {
      encoding: 'utf8', timeout: Math.max(1, Math.floor(timeout)), killSignal: 'SIGKILL', maxBuffer: 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    }));
  };
  const transport = {
    // Called only before this invocation respawns an already-owned exact pane.
    identity(socket, paneId) {
      return launchPaneTarget(socket, run({socket, paneId}, ['display-message', '-p', '-t', paneId, LAUNCH_PANE_FORMAT], 1000));
    },
    snapshot(target, timeout, { beforeRespawn = false } = {}) {
      // The prior screen can contain a soft-wrapped shell prompt. Observe its
      // physical rows for freshness. On the current trust screen, -J keeps
      // printed trailing spaces and the row count rejects joined soft wraps.
      const keepSpaces = preserveTrailingSpaces && !beforeRespawn;
      const captureFlags = keepSpaces ? ['-p', '-J'] : ['-p'];
      const out = run(target, ['display-message', '-p', '-t', target.paneId, SNAPSHOT_FORMAT, ';',
        'capture-pane', ...captureFlags, '-t', target.paneId, ';',
        'display-message', '-p', '-t', target.paneId, SNAPSHOT_FORMAT], timeout);
      const lines = out.split('\n');
      if (lines.at(-1) === '') lines.pop();
      const first = lines.shift(), last = lines.pop();
      if (first !== last) throw new Error('launch pane identity or geometry changed');
      const fields = first?.split('\t') || [];
      if (fields.length !== 6 || fields[5] !== '1' || !/^[1-9]\d*$/.test(fields[3]) || !/^[1-9]\d*$/.test(fields[4])) throw new Error('launch pane is not exclusively owned');
      const actual = launchPaneTarget(target.socket, fields.slice(0, 3).join('\t'));
      if (actual.windowId !== target.windowId || actual.paneId !== target.paneId || actual.pid !== String(target.pid)) throw new Error('launch pane replaced');
      if (lines.length !== Number(fields[4])) throw new Error('incomplete visible capture');
      const text = lines.join('\n') + '\n';
      // Compare with the same per-row trimming as the prior capture. The
      // current text stays exact for matching and recapture before Enter.
      return { ...actual, width: Number(fields[3]), height: Number(fields[4]), text,
        ...(keepSpaces ? { respawnText: text.replace(/ +\n/g, '\n') } : {}) };
    },
    send(target, key, timeout) {
      if (key !== 'Enter') throw new Error('invalid launch action');
      run(target, ['send-keys', '-t', target.paneId, key], timeout);
      return { status: 'submitted' };
    },
  };
  return transport;
}
