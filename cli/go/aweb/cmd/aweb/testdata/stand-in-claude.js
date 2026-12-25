const at = process.argv.indexOf('--dangerously-load-development-channels');
const cols = process.stdout.columns || 80;
const wrap = p => { const rows = []; let row = ''; for (const w of p.split(' ')) { if (row && row.length + 1 + w.length > cols - 2) { rows.push('  ' + row); row = w; } else row += (row ? ' ' : '') + w; } rows.push('  ' + row); return rows; };
const session = () => process.stdout.write('\x1b[2J\x1b[HSYNTHETIC session ready\n> ');
if (at < 0) session();
else process.stdout.write(['─'.repeat(cols), ...['WARNING: Loading development channels',
  '--dangerously-load-development-channels is for local channel development only. Do not use this option to run channels you have downloaded off the internet.',
  'Please use --channels to run a list of approved channels.', 'Channels: ' + process.argv[at + 1],
  '❯ 1. I am using this for local development', '  2. Exit', 'Enter to confirm · Esc to cancel'].flatMap(p => [...wrap(p), ''])].join('\n'));
process.stdin.setRawMode(true); process.stdin.resume();
process.stdin.on('data', d => { if (d.includes(13)) session(); });
