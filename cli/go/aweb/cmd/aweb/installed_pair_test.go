//go:build linux || darwin

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

func fileSHA(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// installStandInClaude puts the stand-in harness where the native installer
// puts claude: ~/.local/bin, which a login shell's profile puts on PATH. A
// pane runs its harness from the login shell's PATH, not the unit's
// (framework/lib/login-environment.mjs captureLoginEnvironment; core.mjs
// launchLookup). It is created only if nothing is there, and removed only
// while it is still the file this case created.
func installStandInClaude(t *testing.T, home, markers string) string {
	t.Helper()
	return installStandIn(t, home, "claude", standInClaude(markers))
}

// installStandIn is installStandInClaude for the harness name, whose program
// is script.
func installStandIn(t *testing.T, home, name, script string) string {
	t.Helper()
	localBin := filepath.Join(home, ".local", "bin")
	standIn := filepath.Join(localBin, name)
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		t.Fatal(err)
	}
	created, err := os.OpenFile(standIn, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatalf("this case puts its stand-in harness at %s: %v", standIn, err)
	}
	ours, err := created.Stat()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		now, err := os.Lstat(standIn)
		if err != nil || !os.SameFile(ours, now) {
			t.Errorf("the stand-in harness at %s is no longer the file this case created; left as it is: %v", standIn, err)
			return
		}
		if err := os.Remove(standIn); err != nil {
			t.Errorf("remove the stand-in harness: %v", err)
		}
	})
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	_, werr := created.WriteString("#!" + node + "\n" + script)
	if cerr := created.Close(); werr != nil || cerr != nil {
		t.Fatalf("write the stand-in harness: %v %v", werr, cerr)
	}
	return standIn
}

// standInClaude is the stand-in harness: it leaves its marker (the directory it
// started in and the instance home it was given), then does what Claude does
// for a start the framework watches. Launched with the development-channel
// flag, it draws the confirmation for the channel it was given, and on Enter
// a session screen; the kernel answers that confirmation and completes the
// start only on it (framework/lib/launch-prompts.mjs claudeDevChannelScreens).
// A bare prompt, which is all it drew before, holds still as an unexpected
// screen and ends the start E_SPAWN_INCOMPLETE. The confirmation is the
// framework's own synthetic one (framework/test/launch-prompt-integration.test.mjs
// confirm-stub).
//
// As Claude does, it keeps its conversation under ~/.claude/projects, and goes
// on in the one that --resume names; the markers conversation and resumed say
// which. It ends by itself after 20 seconds, unless there is a marker stays.
//
// And as Claude does, it starts the servers that the plugin of --plugin-dir
// names, once the channel is confirmed, and hears what they push: the marker
// heard-claude has each push as a line, and deaf-claude why there is none.
func standInClaude(markers string) string {
	return `const fs = require('fs');
fs.writeFileSync(` + strconv.Quote(markers) + ` + '/started-' + process.pid, (process.env.PWD || process.cwd()) + '\n' + (process.env.OATS_INSTANCE_HOME || '') + '\n');
const markers = ` + strconv.Quote(markers) + ` + '/', resumes = process.argv.indexOf('--resume');
if (resumes > 0) fs.writeFileSync(markers + 'resumed', process.argv[resumes + 1]);
else if (process.env.OATS_INSTANCE_HOME) {
  const id = require('crypto').randomUUID(), dir = (process.env.CLAUDE_CONFIG_DIR || process.env.HOME + '/.claude') + '/projects/stand-in';
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(dir + '/' + id + '.jsonl', JSON.stringify({ type: 'user', cwd: fs.realpathSync(process.env.OATS_INSTANCE_HOME), sessionId: id }) + '\n');
  fs.writeFileSync(markers + 'conversation', id);
}
setTimeout(() => process.exit(0), fs.existsSync(markers + 'stays') ? 1200000 : 20000);
const flag = process.argv.indexOf('--dangerously-load-development-channels');
if (flag < 0) { process.stdout.write('> '); return; }
const paragraphs = ['WARNING: Loading development channels',
  '--dangerously-load-development-channels is for local channel development only. Do not use this option to run channels you have downloaded off the internet.',
  'Please use --channels to run a list of approved channels.', 'Channels: ' + process.argv[flag + 1],
  '\u276f 1. I am using this for local development', '  2. Exit', 'Enter to confirm \u00b7 Esc to cancel'];
const cols = process.stdout.columns || 80;
const wrap = p => { const rows = []; let row = ''; for (const w of p.split(' ')) { if (row && row.length + 1 + w.length > cols - 2) { rows.push('  ' + row); row = w; } else row += (row ? ' ' : '') + w; } rows.push('  ' + row); return rows; };
process.stdout.write(['\u2500'.repeat(cols), ...paragraphs.flatMap(p => [...wrap(p), ''])].join('\n'));
process.stdin.setRawMode(true); process.stdin.resume();
const listen = () => {
  const plugin = process.argv[process.argv.indexOf('--plugin-dir') + 1], deaf = why => fs.appendFileSync(markers + 'deaf-claude', why + '\n');
  try {
    for (const server of Object.values(JSON.parse(fs.readFileSync(plugin + '/.mcp.json', 'utf8')).mcpServers)) {
      const child = require('child_process').spawn(server.command, server.args.map(a => a.replaceAll('${CLAUDE_PLUGIN_ROOT}', plugin)), { stdio: ['pipe', 'pipe', 'ignore'] });
      const say = message => child.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n');
      child.on('error', error => deaf(String(error)));
      child.on('exit', code => deaf('the channel ended: ' + code));
      child.stdin.on('error', () => {});
      require('readline').createInterface({ input: child.stdout }).on('line', line => {
        const message = JSON.parse(line);
        if (message.id === 1) say({ method: 'notifications/initialized' });
        if (message.method === 'notifications/claude/channel') fs.appendFileSync(markers + 'heard-claude', JSON.stringify(message.params) + '\n');
      });
      say({ id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: { experimental: { 'claude/channel': {} } }, clientInfo: { name: 'stand-in', version: '1' } } });
    }
  } catch (error) { deaf(String(error)); }
};
let confirmed = false;
process.stdin.on('data', d => {
  if (!d.includes(13)) return;
  process.stdout.write('\x1b[2J\x1b[Hsession ready\n> ');
  if (!confirmed) listen();
  confirmed = true;
});
`
}
