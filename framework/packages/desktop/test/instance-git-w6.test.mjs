import "../../../scripts/test-file-tmpdir.mjs";
// W6 Developer tab (Git and GitHub; design): Branch and Changes from a real `oats instance git` /
// `oats instance diff` capture (the CLI's own JSON, paths under /fixture/base).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { JSDOM } from 'jsdom';
import { createInstanceGitPanel, instanceGitCSS, changeLetter } from '../renderer/instance-git.mjs';
import { gitTargetKey } from '../../client/instance-git-contract.mjs';

const capture = name => JSON.parse(readFileSync(new URL(`./fixtures/instance-git/w6-${name}.json`, import.meta.url), 'utf8')).result;
const tick = () => new Promise(resolve => setImmediate(resolve));
const git = capture('git'), diff = capture('diff');
const target = { workspace: '/fixture/base/oats', instance: git.instance, agent: git.agent, agentsRoot: git.home.split(`/${git.agent}/instances/`)[0], home: git.home, server: null };
const answer = data => ({ instanceGitApi: 1, minimumVersion: '0.24.7', status: 'available', target, data, reason: null, observationKey: null });

function mount(t) {
  const dom = new JSDOM('<!doctype html><body><aside></aside></body>'), doc = dom.window.document, host = doc.querySelector('aside');
  const style = doc.createElement('style'); style.textContent = instanceGitCSS; doc.head.append(style);
  const calls = [];
  const view = createInstanceGitPanel(host, { request: (_ws, body) => { calls.push(body); return answer(body.action === 'git' ? git : diff); } });
  t.after(() => { view.dispose(); dom.window.close(); });
  return { doc, host, calls, one: s => host.querySelector(s), show: () => view.update({ active: true, workspace: target.workspace, instance: target, key: gitTargetKey(target) }) };
}

test('Branch: the branch, its distance from the default branch, the work mode, the repo and how clean it is', async t => {
  const u = mount(t); await u.show();
  const heads = [...u.host.querySelectorAll('.git-head h3')].map(h => h.textContent);
  assert.deepEqual(heads.slice(0, 2), ['Branch', 'Changes'], 'the design\'s section order');
  assert.equal(u.one('.git-head-aside').textContent, git.workMode);
  assert.equal(u.one('.git-branch').textContent, git.observation.branch);
  const { ahead, behind } = git.base;
  assert.deepEqual([ahead, behind], [0, 1], 'the capture: at main, one commit behind it');
  assert.equal(u.one('.git-ahead').textContent, '↓1 from main', 'v4.1: only the non-zero side, never "↑0"');
  assert.equal(u.one('.git-ahead').title, `${ahead} ahead of, ${behind} behind origin/main`);
  assert.equal(u.one('.git-branch-sub').textContent, `oats · ${git.files.length} files changed · ↓1 from main`, 'v4.1: the distance moves to the subline');
  assert.equal(u.one('.git-ahead').parentElement, u.one('.git-branch-sub')); assert.equal(u.one('.git-branch').title, git.observation.branch);
  assert.equal(u.one('.git-head-count').textContent, String(git.files.length), 'the Changes header counts the files');
  assert.match(u.one('.git-footer').textContent, /^Checked .+ · Refresh$/); assert.equal(u.one('.git-checked').title, git.observation.at);
  assert.equal(u.one('.git-more'), null, 'no Details disclosure on a healthy read');
});

test('Changes: one row per file with its status letter and path; Open diff reads the first file, a row reads its own', async t => {
  const u = mount(t); await u.show();
  const rows = [...u.host.querySelectorAll('button.git-file')];
  assert.deepEqual(rows.map(r => [r.querySelector('.git-letter').textContent, r.querySelector('.git-file-path').textContent]),
    git.files.map(f => [changeLetter(f), f.path]));
  assert.ok(git.files.some(f => f.kind === 'untracked') && rows.some(r => r.querySelector('.git-letter').textContent === '?'), 'an untracked file reads "?"');
  assert.match(rows.find(r => r.querySelector('.git-letter').textContent === '?').title, /^untracked · read diff: /);
  const open = u.one('.git-changes-section .git-head button.git-link');
  assert.equal(open.textContent, 'Open diff'); open.click(); await tick();
  const first = git.files.find(f => f.id === diff.file.id);
  assert.deepEqual(u.calls.at(-1), { action: 'diff', selector: { instance: target.instance, agent: target.agent, agentsRoot: target.agentsRoot, server: null },
    fileId: git.files[0].id, revision: git.observation.revision, indexRevision: git.observation.indexRevision });
  assert.equal(first, git.files[0], 'the capture\'s diff is the first file\'s');
  assert.equal(rows[0].getAttribute('aria-pressed'), 'true');
  assert.equal(u.one('.git-diff h4').textContent, first.path); assert.ok(u.one('.git-patch').textContent.length > 0);
});

test('a clean worktree says so and offers no Open diff', async t => {
  const clean = { ...git, files: [], summary: { changed: 0, renamed: 0, copied: 0, unmerged: 0, untracked: 0 } };
  const dom = new JSDOM('<!doctype html><body><aside></aside></body>'), host = dom.window.document.querySelector('aside');
  const view = createInstanceGitPanel(host, { request: () => answer(clean) }); t.after(() => { view.dispose(); dom.window.close(); });
  await view.update({ active: true, workspace: target.workspace, instance: target, key: gitTargetKey(target) });
  assert.equal(host.querySelector('.git-branch-sub').textContent, 'oats · clean · ↓1 from main');
  assert.equal(host.querySelector('.git-changes-section .git-link').hidden, true); assert.equal(host.querySelector('.git-head-count').textContent, '');
  assert.equal(host.querySelector('.git-files .git-dashed').textContent, 'No uncommitted changes.');
  assert.equal(host.querySelector('.git-files').classList.contains('git-card'), false, 'a dashed note, not a bordered list');
});

// Line counts (kernel #238, passed through by #245), on the engineer's real capture
// (test/fixtures/workspace-v2/instance-git-counts): an added file, a binary one, a modified one, an untracked one.
test('Changes rows show "+N −M" as reported; binary says so; unknown (null) and older kernels show nothing, never "+0"', async t => {
  const counted = JSON.parse(readFileSync(new URL('./fixtures/workspace-v2/instance-git-counts/instance-git.json', import.meta.url), 'utf8')).result;
  const t2 = { workspace: '/fixture/base/northwind-workspace', instance: counted.instance, agent: counted.agent, agentsRoot: counted.home.split(`/${counted.agent}/instances/`)[0], home: counted.home, server: null };
  const dom = new JSDOM('<!doctype html><body><aside></aside></body>'), host = dom.window.document.querySelector('aside');
  const view = createInstanceGitPanel(host, { request: () => ({ instanceGitApi: 1, minimumVersion: '0.24.7', status: 'available', target: t2, data: counted, reason: null, observationKey: null }) });
  t.after(() => { view.dispose(); dom.window.close(); });
  await view.update({ active: true, workspace: t2.workspace, instance: t2, key: gitTargetKey(t2) });
  const rows = Object.fromEntries([...host.querySelectorAll('button.git-file')].map(b => [b.querySelector('.git-file-path').textContent, b]));
  const counts = path => rows[path].querySelector('.git-counts')?.textContent ?? null;
  assert.deepEqual(counted.files.map(f => [f.path, f.additions, f.deletions, f.binary]),
    [['NEW.md', 2, 0, false], ['blob.bin', null, null, true], ['capabilities/nw-house-style/injects/house-style.md', 4, 1, false], ['scratch.txt', null, null, null]]);
  assert.equal(counts('NEW.md'), '+2', 'a zero side is not shown');
  assert.equal(counts('blob.bin'), 'binary');
  assert.equal(counts('capabilities/nw-house-style/injects/house-style.md'), '+4−1');
  assert.equal(rows['capabilities/nw-house-style/injects/house-style.md'].querySelector('.git-count-del').textContent, '−1');
  assert.equal(counts('scratch.txt'), null, 'untracked: unknown, so nothing');
  assert.match(rows['NEW.md'].title, /^added · 2 lines added · read diff: NEW\.md$/);
  // My earlier capture predates #238: no count keys, no counts.
  const u = mount(t); await u.show();
  assert.equal(u.host.querySelector('.git-counts'), null);
});

test('v4.1: a changed file is one line: the directory muted and clipped from the left, then the file name; the full path in the title', async t => {
  const u = mount(t); await u.show();
  const nested = git.files.find(f => f.path.includes('/')); assert.ok(nested, 'the capture has a nested path');
  const row = [...u.host.querySelectorAll('button.git-file')].find(b => b.querySelector('.git-file-path').textContent === nested.path);
  const path = row.querySelector('.git-file-path'), cut = nested.path.lastIndexOf('/') + 1;
  assert.equal(path.title, nested.path);
  assert.equal(path.querySelector('.git-file-dir').dir, 'rtl'); assert.equal(path.querySelector('.git-file-dir bdi').textContent, nested.path.slice(0, cut));
  assert.equal(path.querySelector('.git-file-name').textContent, nested.path.slice(cut));
  const flat = git.files.find(f => !f.path.includes('/'));
  if (flat) assert.equal([...u.host.querySelectorAll('.git-file-path')].find(p => p.textContent === flat.path).querySelector('.git-file-dir'), null);
  assert.match(instanceGitCSS, /\.git-file-dir \{[^}]*text-overflow:ellipsis; color:var\(--muted\)/);
  assert.match(instanceGitCSS, /\.git-branch \{[^}]*text-overflow:ellipsis; white-space:nowrap/);
});
