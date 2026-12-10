import "../../../scripts/test-file-tmpdir.mjs";
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { JSDOM } from 'jsdom';
import * as hierarchy from '../renderer/views/hierarchy.mjs';
import { projectActivePanel, canAddressInstance } from '../renderer/active-observation.mjs';
import { currentWorkspace, setWorkspace } from '../renderer/views/common.mjs';

const tick = () => new Promise(resolve => setImmediate(resolve));
const deferred = () => { let resolve, reject; const promise = new Promise((yes, no) => { resolve = yes; reject = no; }); return { promise, resolve, reject }; };
const instance = (name = 'dev', fields = {}) => ({ instance: name, agent: 'soul', agentsRoot: '/team/agents', home: `/team/agents/soul/instances/${name}`, running: true, repoName: 'reported-repo', runtime: 'pi', branch: 'reported-branch', ...fields });
const panel = (instances = [instance()], id = currentWorkspace()) => ({ instances, workspace: { id }, workspaces: [{ id: '/team', name: 'Team' }, { id: '/other', name: 'Other' }], generatedAt: 'observation-time' });

async function setup(t, options = {}) {
  const mod = options.module || hierarchy, dom = new JSDOM('<body><main id="host"></main></body>', { url: 'http://localhost' });
  const doc = dom.window.document, host = doc.querySelector('main'), old = { window: globalThis.window, document: globalThis.document, setInterval: globalThis.setInterval, ws: currentWorkspace() };
  const polls = []; globalThis.window = dom.window; globalThis.document = doc; globalThis.setInterval = fn => { polls.push(fn); return 0; };
  // The window's focus as the document reports it (jsdom reports none): focused unless a test says otherwise.
  let focused = options.focused ?? true; doc.hasFocus = () => focused;
  setWorkspace('/team');
  let read = options.api || (() => panel(options.instances));
  const calls = [], opened = [], started = [], restarted = [], brains = [], views = [];
  const ctx = { hasWorkspaceSwitcher: true, api: (path, opts) => { calls.push({ path, opts }); return read(path, opts); },
    openTerminal: ref => { opened.push(ref); return options.openTerminal?.(ref); },
    startInstance: ref => started.push(ref), restartInstance: ref => restarted.push(ref),
    openBrain: ref => brains.push(ref), openView: name => views.push(name) };
  const dispose = mod.mount(host, ctx);
  t.after(() => { dispose(); setWorkspace(old.ws); globalThis.window = old.window; globalThis.document = old.document; globalThis.setInterval = old.setInterval; dom.window.close(); });
  await tick();
  const canvas = host.querySelector('.hier-canvas');
  canvas.getBoundingClientRect = () => ({ left: 0, top: 0, width: 1200, height: 800 });
  const mouse = (target, type, fields = {}) => target.dispatchEvent(new dom.window.MouseEvent(type, { bubbles: true, button: 0, ...fields }));
  return { mod, dom, doc, host, canvas, calls, opened, started, restarted, brains, views, dispose, mouse,
    one: selector => host.querySelector(selector), all: selector => [...host.querySelectorAll(selector)],
    nodes: () => [...host.querySelectorAll('.hnode')],
    setRead: value => { read = value; }, poll: () => polls[0](), focus: value => { focused = value; }, retry: () => host.querySelector('.hier-retry').click(),
    key: (key, fields = {}, target = canvas) => { const event = new dom.window.KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...fields }); target.dispatchEvent(event); return event; },
  };
}

test('frame07 counts relation groups separately from independents, named by their root instance (never a reported groupName) and truthful K7/K1 limits', async t => {
  const roster = [instance('root', { task: 'Asked about PR #412 — waiting on you', groupName: 'invented-group', git: { dirty: 42, pr: '#412' } }),
    instance('child', { parentInstance: 'root', agentsRoot: '/other/agents', home: '/other/child', repoName: 'other-repo', running: false }),
    instance('peer', { siblingInstance: 'root' }), instance('independent', { running: null, activity: 'blocked' })];
  const u = await setup(t, { instances: roster });
  assert.match(u.one('.hier-sum').textContent, /2 running.*1 stopped.*1 unknown.*1 group.*1 independent/);
  assert.equal(u.all('.hier-cluster').length, 1); assert.equal(u.all('.hier-solo .hnode').length, 1);
  // root and its sibling peer are both roots; the lexically-smallest root
  // names the group — the same deterministic label the sidebar group shows.
  assert.equal(u.one('.hier-chead .cnm').textContent, 'peer', 'the group is named like its sidebar group');
  assert.match(u.one('.hier-chead .cct').textContent, /^3 · (reported-repo · other-repo|other-repo · reported-repo)$/);
  assert.equal(u.one('.hier-context'), null, 'reported contexts live in the one header line');
  // Spec G: parent edges are OAS's cubic S-curves (bottom-centre to top-centre), no square elbows.
  assert.ok(u.all('.hier-edges path:not(.sib)').every(path => /^M \S+ \S+ C \S+ \S+, \S+ \S+, \S+ \S+$/.test(path.getAttribute('d'))));
  assert.ok(u.all('.hier-edges path').every(path => !/[VH]/.test(path.getAttribute('d'))), 'no elbow segments remain');
  assert.equal(u.all('.hier-edges .sib').length, 1);
  u.mouse(u.nodes().find(n => n.dataset.name === 'root'), 'click');
  assert.equal(u.one('.pavailability').textContent, 'Activity: unknown · Waiting on you: unknown');
  // Exactly two acts, in this order; the K1/P1 Git and Brain stand-ins and their notes are gone.
  assert.deepEqual(u.all('.pacts button').map(b => [b.className, b.textContent]), [['act pterm', 'Go to instance'], ['act psoul', 'Go to soul']]);
  assert.equal(u.one('.pactions-note'), null);
  assert.match(u.one('.pbranch').textContent, /Reported branch: reported-branch/);
  assert.doesNotMatch(u.host.textContent, /invented-group|#412|±42|Asked about|blocked/);
  assert.equal(u.one('.ptask'), null);
  assert.ok(u.calls.every(call => call.path.startsWith('/api/panel?ws=') && !call.opts));
});

test('no-op polls retain popup controls, focus, selection and pan/zoom despite ignored metadata/time changes', async t => {
  const u = await setup(t); u.mouse(u.nodes()[0], 'click');
  const node = u.nodes()[0], pop = u.one('.hier-pop'), button = u.one('.pterm'); button.focus();
  u.one('.zin').click(); const transform = u.one('.hier-stage').style.transform;
  u.setRead(() => ({ ...panel(), generatedAt: 'new time', instances: [instance('dev', { task: 'new prose', next: 'waiting', git: { dirty: 999 }, groupName: 'not-authority' })] }));
  for (let n = 0; n < 4; n++) { u.poll(); await tick(); }
  assert.equal(u.nodes()[0], node); assert.equal(u.one('.hier-pop'), pop); assert.equal(u.one('.pterm'), button);
  assert.equal(u.doc.activeElement, button); assert.equal(u.one('.hier-stage').style.transform, transform);
  assert.equal(node.getAttribute('aria-selected'), 'true');
  assert.equal(u.canvas.getAttribute('aria-activedescendant'), node.id);
});

test('same-named instances are visibly distinguished by reported root/home/host, not just internal keys', async t => {
  const u = await setup(t, { instances: [
    instance('twin', { agentsRoot: '/a/project/agents', home: '/a/project/agents/soul/i/twin' }),
    instance('twin', { agentsRoot: '/b/project/agents', home: '/b/project/agents/soul/i/twin' }),
    instance('intra', { home: '/team/agents/one/i/intra' }), instance('intra', { home: '/team/agents/two/i/intra' }),
    instance('remote', { server: 'host-a', addressable: true }), instance('remote', { server: 'host-b', addressable: true }),
  ] });
  for (const name of ['twin', 'intra', 'remote']) {
    const nodes = u.nodes().filter(node => node.dataset.name === name);
    assert.equal(new Set(nodes.map(node => node.querySelector('.hmeta').textContent)).size, 2);
    assert.equal(new Set(nodes.map(node => node.getAttribute('aria-label'))).size, 2);
    for (const node of nodes) { u.mouse(node, 'click'); assert.equal(u.one('.pidentity').hidden, false); assert.match(u.one('.pidentity').textContent, /Host:.*Root:.*Home:/); }
  }
  assert.match(u.nodes().find(node => node.dataset.name === 'twin').title, /Home: \/a\/project/);
});

test('meaningful updates keep the actual selected popup/focus, and its actions resolve current state', async t => {
  const u = await setup(t); u.mouse(u.nodes()[0], 'click');
  const pop = u.one('.hier-pop'), control = u.one('.pterm'); control.focus();
  u.setRead(() => panel([instance('dev', { running: false, branch: 'changed' })])); u.poll(); await tick();
  assert.equal(u.one('.hier-pop'), pop); assert.equal(u.one('.pterm'), control); assert.equal(u.doc.activeElement, control);
  assert.equal(control.textContent, 'Start…'); assert.match(u.one('.pbranch').textContent, /changed/);
  control.click(); assert.equal(u.started.length, 1); assert.equal(u.opened.length, 0);
  assert.equal(u.started[0].home, '/team/agents/soul/instances/dev');
});

for (const outcome of ['success', 'rejection']) test(`workspace switch synchronously revokes graph, popup and gestures; old ${outcome} cannot revive them`, async t => {
  const u = await setup(t); u.mouse(u.nodes()[0], 'click'); const oldNode = u.nodes()[0], oldButton = u.one('.pterm');
  const requests = []; u.setRead(() => { const d = deferred(); requests.push(d); return d.promise; });
  u.poll(); // old A poll
  u.mouse(oldNode, 'mousedown', { clientX: 10, clientY: 10 });
  u.mouse(u.dom.window, 'mousemove', { clientX: 50, clientY: 60 });
  setWorkspace('/other');
  assert.equal(u.nodes().length, 0); assert.equal(u.one('.hier-pop'), null);
  u.mouse(oldNode, 'dblclick'); oldButton.dispatchEvent(new u.dom.window.Event('click')); u.key('Enter');
  u.mouse(u.dom.window, 'mousemove', { clientX: 100, clientY: 120 }); u.mouse(u.dom.window, 'mouseup');
  assert.equal(u.opened.length + u.started.length, 0);
  requests[1].resolve(panel([instance('current')], '/other')); await tick();
  if (outcome === 'success') requests[0].resolve(panel([instance('stale')], '/team')); else requests[0].reject(new Error('stale error'));
  await tick(); assert.match(u.host.textContent, /current/); assert.doesNotMatch(u.host.textContent, /stale error|stale/);
});

async function sameWorkspaceRace(t, outcome, mod = hierarchy) {
  const u = await setup(t, { module: mod });
  u.setRead(() => Promise.reject(new Error('initial outage'))); u.poll(); await tick();
  const requests = []; u.setRead(() => { const d = deferred(); requests.push(d); return d.promise; });
  u.retry(); u.retry(); assert.equal(requests.length, 2);
  if (outcome === 'success') requests[1].reject(new Error('newest failure'));
  else requests[1].resolve(panel([instance('newest')]));
  await tick();
  if (outcome === 'success') requests[0].resolve(panel([instance('stale')])); else requests[0].reject(new Error('old failure'));
  await tick();
  return () => {
    if (outcome === 'success') { assert.match(u.one('.hier-notice').textContent, /newest failure/); assert.doesNotMatch(u.host.textContent, /stale/); }
    else { assert.equal(u.one('.hier-notice').hidden, true); assert.match(u.host.textContent, /newest/); }
  };
}
for (const outcome of ['success', 'rejection']) test(`same-workspace old ${outcome} cannot replace a newer observation/failure`, async t => {
  (await sameWorkspaceRace(t, outcome))();
});

test('unchanged observation recovers stale controls without rebuilding them; slow polling does not starve an in-flight read', async t => {
  const u = await setup(t); u.mouse(u.nodes()[0], 'click'); const pop = u.one('.hier-pop'), button = u.one('.pterm');
  const pending = deferred(); u.setRead(() => pending.promise); u.poll(); const count = u.calls.length;
  u.poll(); u.poll(); assert.equal(u.calls.length, count, 'timer joins/skips its in-flight read rather than superseding forever');
  pending.reject(new Error('offline')); await tick(); assert.equal(button.disabled, true);
  button.dispatchEvent(new u.dom.window.Event('click')); u.mouse(u.nodes()[0], 'dblclick'); assert.equal(u.opened.length, 0);
  u.setRead(() => panel()); u.retry(); await tick();
  assert.equal(u.one('.hier-pop'), pop); assert.equal(u.one('.pterm'), button); assert.equal(button.disabled, false); assert.equal(u.one('.hier-notice').hidden, true);
});

test('changed observations wait until node drag release, preserving offsets and following edges', async t => {
  const u = await setup(t, { instances: [instance('parent'), instance('child', { parentInstance: 'parent' })] });
  const old = u.nodes().find(n => n.dataset.name === 'child'), left = parseFloat(old.style.left);
  u.mouse(old, 'mousedown', { clientX: 10, clientY: 10 }); u.mouse(u.dom.window, 'mousemove', { clientX: 70, clientY: 40 });
  const path = u.one('.hier-edges path').getAttribute('d');
  u.setRead(() => panel([instance('parent'), instance('child', { parentInstance: 'parent', branch: 'new-observation' })])); u.poll(); await tick();
  assert.equal(u.nodes().find(n => n.dataset.name === 'child'), old, 'pending observation cannot replace a live drag reference');
  assert.match(u.one('.hier-notice').textContent, /apply on release/);
  u.mouse(u.dom.window, 'mousemove', { clientX: 110, clientY: 40 }); assert.notEqual(u.one('.hier-edges path').getAttribute('d'), path);
  u.mouse(u.dom.window, 'mouseup');
  const current = u.nodes().find(n => n.dataset.name === 'child'); assert.notEqual(current, old);
  assert.equal(parseFloat(current.style.left), left + 100); assert.match(current.textContent, /new-observation/);
  u.mouse(current, 'click'); assert.ok(u.one('.hier-pop'), 'old drag suppression cannot swallow a later replacement-node click');
});

test('drag suppression expires after its native click window instead of swallowing a later intentional click', async t => {
  const u = await setup(t), node = u.nodes()[0];
  u.mouse(node, 'mousedown', { clientX: 0, clientY: 0 }); u.mouse(u.dom.window, 'mousemove', { clientX: 40, clientY: 0 }); u.mouse(u.dom.window, 'mouseup');
  u.mouse(node, 'click'); assert.equal(u.one('.hier-pop'), null, 'same-gesture native click is consumed');
  await new Promise(resolve => u.dom.window.setTimeout(resolve, 5));
  u.mouse(node, 'click'); assert.ok(u.one('.hier-pop'));
  u.mouse(node, 'mousedown', { clientX: 0, clientY: 0 }); u.mouse(u.dom.window, 'mousemove', { clientX: 40, clientY: 0 }); u.mouse(u.dom.window, 'mouseup');
  await new Promise(resolve => u.dom.window.setTimeout(resolve, 5));
  u.mouse(node, 'click'); assert.ok(u.one('.hier-pop'), 'mouseup elsewhere cannot suppress a later click');
});

test('a newer failure discards a queued gesture observation rather than applying stale success on release', async t => {
  const u = await setup(t); u.mouse(u.nodes()[0], 'mousedown', { clientX: 0, clientY: 0 }); u.mouse(u.dom.window, 'mousemove', { clientX: 30, clientY: 10 });
  u.setRead(() => panel([instance('not-applied')])); u.poll(); await tick();
  u.setRead(() => Promise.reject(new Error('current failed'))); u.retry(); await tick();
  u.mouse(u.dom.window, 'mouseup'); assert.match(u.one('.hier-notice').textContent, /current failed/); assert.doesNotMatch(u.host.textContent, /not-applied/);
});

test('popup remains screen-sized and bounded through zoom/pan/resize; hidden views cannot act or reclaim focus', async t => {
  const u = await setup(t); u.mouse(u.nodes()[0], 'click'); const pop = u.one('.hier-pop'), control = u.one('.pterm'); control.focus();
  u.one('.zout').click();
  assert.equal(pop.parentElement, u.canvas, 'popup is outside the scaled graph stage');
  assert.equal(pop.style.transform, ''); assert.ok(parseFloat(pop.style.left) >= 8);
  u.canvas.getBoundingClientRect = () => ({ left: 0, top: 0, width: 360, height: 300 });
  u.dom.window.dispatchEvent(new u.dom.window.Event('resize'));
  assert.ok(parseFloat(pop.style.left) + 224 <= 352); assert.ok(parseFloat(pop.style.top) >= 8);
  u.host.hidden = true;
  u.setRead(() => panel([instance('dev', { branch: 'new while hidden' })])); u.poll(); await tick();
  assert.notEqual(u.doc.activeElement, control, 'no focus restoration into a hidden stage');
  control.dispatchEvent(new u.dom.window.Event('click')); u.mouse(u.nodes()[0], 'dblclick');
  u.key('S'); assert.equal(u.opened.length, 0); assert.equal(u.views.length, 0);
  u.host.hidden = false;
});

test('Spec E: the overview header has no Spawn button; its S key still opens Workspace', async t => {
  const u = await setup(t);
  assert.equal(u.one('.spawnbtn'), null, 'no "+ Spawn" in the Active header');
  assert.doesNotMatch(u.one('.hier-bar').textContent, /Spawn/);
  u.canvas.focus(); u.key('S');
  assert.deepEqual(u.views, ['spawn'], 'hier.spawn (S) is kept');
});

test('window blur cancels a gesture and prevents hidden movement/action dispatch until focus returns', async t => {
  const u = await setup(t), node = u.nodes()[0];
  u.mouse(node, 'mousedown', { clientX: 0, clientY: 0 }); u.mouse(u.dom.window, 'mousemove', { clientX: 20, clientY: 20 });
  const left = node.style.left; u.dom.window.dispatchEvent(new u.dom.window.Event('blur'));
  u.mouse(u.dom.window, 'mousemove', { clientX: 200, clientY: 200 }); assert.equal(node.style.left, left);
  u.mouse(node, 'dblclick'); assert.equal(u.opened.length, 0);
  u.dom.window.dispatchEvent(new u.dom.window.Event('focus')); u.mouse(node, 'dblclick'); assert.equal(u.opened.length, 1);
});

test('background panning defers a changed observation, then preserves the user camera on release', async t => {
  const u = await setup(t);
  u.mouse(u.canvas, 'mousedown', { clientX: 10, clientY: 10 }); u.mouse(u.dom.window, 'mousemove', { clientX: 50, clientY: 70 });
  const stage = u.one('.hier-stage'), transform = stage.style.transform;
  u.setRead(() => panel([instance('new')])); u.poll(); await tick(); assert.equal(u.one('.hier-stage'), stage);
  u.mouse(u.dom.window, 'mouseup');
  assert.notEqual(u.one('.hier-stage'), stage); assert.equal(u.one('.hier-stage').style.transform, transform); assert.match(u.host.textContent, /new/);
});

function luminance(hex) {
  assert.match(hex, /^#[0-9a-f]{6}$/i);
  const c = hex.slice(1).match(/../g).map(value => parseInt(value, 16) / 255).map(value => value <= .04045 ? value / 12.92 : ((value + .055) / 1.055) ** 2.4);
  return c[0] * .2126 + c[1] * .7152 + c[2] * .0722;
}
for (const theme of ['light', 'solarized', 'dark']) test(`${theme}: actual Active graph/popup foregrounds meet computed-token AA`, async t => {
  const u = await setup(t, { instances: [instance('root'), instance('child', { parentInstance: 'root' }), instance('root', { agentsRoot: '/other/agents', home: '/other/root' })] });
  const style = u.doc.createElement('style'); style.textContent = readFileSync(new URL('../renderer/theme.css', import.meta.url), 'utf8'); u.doc.head.append(style); u.doc.documentElement.dataset.theme = theme;
  u.mouse(u.nodes()[0], 'click'); const root = u.dom.window.getComputedStyle(u.doc.documentElement);
  for (const [selector, background, fg, bg] of [
    ['.hier-sum', '.hier-bar', 'muted', 'surface'], ['.hier-chead .cct', '.hier-cluster', 'muted', 'surface-2'],
    ['.hier-chead .cnm', '.hier-cluster', 'muted', 'surface-2'], ['.hnode.sel .nm', '.hnode.sel', 'fg', 'surface'],
    ['.hnode.sel .hmeta', '.hnode.sel', 'muted', 'surface'], ['.pavailability', '.hier-pop', 'muted', 'surface'],
    ['.pname', '.hier-pop', 'fg', 'surface'], ['.pidentity', '.hier-pop', 'muted', 'surface'], ['.psoul', '.psoul', 'faint', 'surface-2'],
  ]) {
    const el = u.one(selector), painted = u.one(background); assert.ok(el && painted);
    assert.equal(u.dom.window.getComputedStyle(el).color, `var(--${fg})`, selector);
    assert.equal(u.dom.window.getComputedStyle(painted).background, `var(--${bg})`, background);
    const a = luminance(root.getPropertyValue(`--${fg}`).trim()), b = luminance(root.getPropertyValue(`--${bg}`).trim());
    assert.ok((Math.max(a, b) + .05) / (Math.min(a, b) + .05) >= 4.5, selector);
    for (let parent = el; parent; parent = parent.parentElement) assert.equal(u.dom.window.getComputedStyle(parent).opacity, '1');
  }
});

test('remote twins preserve server/home identity; unknown or unaddressed nodes cannot act, and Go to soul never guesses', async t => {
  const shared = { home: '/same/home', agentsRoot: '/same/agents', addressable: true };
  const u = await setup(t, { instances: [instance('twin', { ...shared, server: 'a' }), instance('twin', { ...shared, server: 'b' }),
    instance('unknown', { running: null }), instance('unrouted', { server: 'c', savedRoute: true, addressable: false }),
    instance('weak', { home: '', agentsRoot: '' })] });
  const twins = u.nodes().filter(n => n.dataset.name === 'twin'); for (const n of twins) u.mouse(n, 'dblclick');
  assert.deepEqual(u.opened.map(i => i.server), ['a', 'b']); assert.ok(u.opened.every(i => i.home === '/same/home'));
  for (const n of u.nodes().filter(n => n.dataset.name !== 'twin')) { u.mouse(n, 'dblclick'); u.mouse(n, 'click'); assert.equal(u.one('.pterm').disabled, true); }
  assert.equal(u.opened.length, 2); assert.equal(u.started.length, 0);
  // The B key and its Brain stand-in are gone: B does nothing here. A remote twin's soul is its host's agent dir,
  // read from the host's catalog (none here: the read answers no souls list), so Go to soul stays disabled.
  u.mouse(twins[0], 'click'); u.key('B'); assert.equal(u.brains.length, 0); assert.deepEqual(u.views, []);
  await tick(); await tick();
  assert.equal(u.one('.psoul').disabled, true); assert.match(u.one('.psoul').title, /^Could not read this deployment's souls: /);
  u.one('.psoul').click(); assert.deepEqual(u.views, [], 'a disabled Go to soul opens nothing');
});

test('popup native controls own Enter; detached popup buttons and late action failures cannot beat a new selection', async t => {
  const action = deferred(); const u = await setup(t, { instances: [instance('a'), instance('b')], openTerminal: () => action.promise });
  u.mouse(u.nodes()[0], 'click'); const button = u.one('.pterm');
  const e = u.key('Enter', {}, button); assert.equal(e.defaultPrevented, false); assert.equal(u.opened.length, 0);
  button.click(); assert.equal(u.opened.length, 1);
  u.mouse(u.nodes()[1], 'click'); button.dispatchEvent(new u.dom.window.Event('click')); assert.equal(u.opened.length, 1);
  action.reject(new Error('late terminal error')); await tick(); assert.equal(u.one('.pstatus').textContent, '');
});

for (const [label, data] of [
  ['invalid shape', {}], ['duplicate identity', panel([instance(), instance()], '/team')],
  ['foreign workspace', panel([instance()], '/foreign')], ['invalid instance address', panel([instance('dev', { server: {} })], '/team')],
]) test(`${label} is unavailable, not an empty healthy roster`, async t => {
  const u = await setup(t, { api: () => data }); assert.match(u.one('.hier-notice').textContent, /Roster unavailable/);
  assert.equal(u.one('.hier-sum').textContent, 'Roster unknown'); assert.equal(u.nodes().length, 0); assert.equal(u.one('.empty'), null);
});

test('failed empty remote observation is not healthy absence; reported error rows have unknown runtime state', async t => {
  const u = await setup(t, { api: () => ({ ...panel([], '/team'), error: 'probe unavailable' }) });
  assert.equal(u.one('.hier-sum').textContent, 'Roster unknown'); assert.equal(u.one('.empty'), null);
  u.setRead(() => ({ ...panel([instance('cached')]), error: 'probe unavailable' })); u.retry(); await tick();
  assert.match(u.one('.hier-sum').textContent, /0 running.*0 stopped.*1 unknown/);
  u.mouse(u.nodes()[0], 'click'); assert.equal(u.one('.pterm').disabled, true);
});

test('malicious metadata stays inert; unnegotiated activity/task/git fields never become observations', async t => {
  const hostile = `x'\"><img src=x onerror=bad()>[data-id=x]`;
  const u = await setup(t, { instances: [instance(hostile, { repoName: hostile, branch: hostile, task: 'secret-task-decoy', activity: 'waiting', git: { pr: 'secret-pr-decoy' } })] });
  u.mouse(u.nodes()[0], 'click');
  assert.equal(u.one('.pname').textContent, hostile); assert.ok(u.one('.pbranch').textContent.includes(hostile));
  assert.equal(u.one('img,script,iframe'), null); assert.doesNotMatch(u.host.textContent, /secret-task-decoy|secret-pr-decoy/);
  assert.equal(u.nodes()[0].id.includes(hostile), false, 'opaque identity never becomes a selector/id');
  assert.equal(projectActivePanel(panel([instance('unknown', { running: 'true' })], '/team')).instances[0].running, null);
  assert.equal(canAddressInstance(instance('missing-route', { server: 'host' })), false);
  assert.equal(canAddressInstance(instance('bad-home', { home: 'relative-home' })), false, 'malformed primary home must not fall back to another root/name target');
});

test("the overview's projection keeps who made a row's text (#982): one of the three speakers, beside a text, and nothing else", () => {
  const row = fields => projectActivePanel(panel([instance('dev', { running: null, ...fields })], '/team')).instances[0];
  for (const origin of ['kernel', 'terminal-probe', 'roster-read']) {
    assert.equal(row({ runtimeError: 'the session did not answer', runtimeErrorOrigin: origin }).runtimeErrorOrigin, origin);
  }
  for (const origin of [undefined, null, '', 'server-probe', 'Kernel', true, 1, {}, ['kernel'], '__proto__', 'constructor']) {
    assert.equal(Object.hasOwn(row({ runtimeError: 'the session did not answer', runtimeErrorOrigin: origin }), 'runtimeErrorOrigin'), false, JSON.stringify(origin) ?? String(origin));
  }
  // A mark with no text beside it names nobody.
  for (const runtimeError of [undefined, null, '', 7, {}]) {
    assert.equal(Object.hasOwn(row({ runtimeError, runtimeErrorOrigin: 'kernel' }), 'runtimeErrorOrigin'), false, JSON.stringify(runtimeError) ?? String(runtimeError));
  }
});

test("the overview's projection keeps a kept failure as the shared home's rule reads it (#982): a string is a failure whatever it holds, and its speaker only the kernel", () => {
  const project = extra => projectActivePanel({ ...panel([instance('dev', { running: true })], '/team'), ...extra });
  for (const error of ['the cache is locked', '', '   ']) {
    const kept = project({ error, errorOrigin: 'kernel' });
    assert.deepEqual([kept.error, kept.errorOrigin, kept.instances[0].running], [error, 'kernel', null], JSON.stringify(error));
    const bare = project({ error });
    assert.deepEqual([bare.error, Object.hasOwn(bare, 'errorOrigin'), bare.instances[0].running], [error, false, null], JSON.stringify(error));
  }
  for (const errorOrigin of ['roster-read', 'terminal-probe', 'Kernel', true, 1, {}, ['kernel']]) assert.equal(Object.hasOwn(project({ error: 'm', errorOrigin }), 'errorOrigin'), false, JSON.stringify(errorOrigin));
  // No failure: null, no speaker, and the rows keep their reported state.
  for (const extra of [{}, { error: null }, { error: undefined, errorOrigin: 'kernel' }, { errorOrigin: 'kernel' }]) {
    const live = project(extra);
    assert.deepEqual([live.error, Object.hasOwn(live, 'errorOrigin'), live.instances[0].running], [null, false, true], JSON.stringify(extra));
  }
  assert.throws(() => project({ error: 7 }), /unreadable roster error/);
});

async function mutatedModule(before, after) {
  let source = readFileSync(new URL('../renderer/views/hierarchy.mjs', import.meta.url), 'utf8'); assert.ok(source.includes(before));
  source = source.replace(before, after).replace(/from "(\.[^"]+)"/g, (_all, path) => `from ${JSON.stringify(new URL(path, new URL('../renderer/views/hierarchy.mjs', import.meta.url)).href)}`);
  return import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`);
}
for (const outcome of ['success', 'rejection']) test(`${outcome} race pin detects weakened per-request ownership`, async t => {
  const mod = await mutatedModule('s.alive && request === s.request && myGen === workspaceGeneration()', 's.alive && myGen === workspaceGeneration()');
  const assertCurrent = await sameWorkspaceRace(t, outcome, mod); assert.throws(assertCurrent);
});

for (const weakened of [false, true]) test(`global workspace generation protects refresh without a mounted local reset (weakened=${weakened})`, async t => {
  const mod = weakened ? await mutatedModule('s.alive && request === s.request && myGen === workspaceGeneration()', 's.alive && request === s.request') : hierarchy;
  const dom = new JSDOM('<body><main><div class="hier-canvas"></div><span class="hier-sum"></span><select class="wssel"></select><div class="hier-notice"></div></main></body>');
  const doc = dom.window.document, el = doc.querySelector('main'), pending = deferred(), previous = { ws: currentWorkspace(), document: globalThis.document };
  globalThis.document = doc; setWorkspace('/team');
  t.after(() => { setWorkspace(previous.ws); globalThis.document = previous.document; dom.window.close(); });
  const s = { el, alive: true, ctx: { api: () => pending.promise }, panel: { instances: [] },
    canvas: el.querySelector('.hier-canvas'), q: cls => el.querySelector(`.${cls}`), nodeEls: new Map(), nodeOffsets: new Map(), fitted: true, tx: 40, ty: 40, z: 1 };
  const reading = mod.refresh(s);
  setWorkspace('/other'); setWorkspace('/team'); // no mounted reset/ticket increment to mask a missing global guard
  pending.resolve(panel([instance('stale')], '/team')); await reading;
  const assertCurrent = () => assert.equal(s.panel.instances.length, 0);
  if (weakened) assert.throws(assertCurrent); else assertCurrent();
});

test('disposed view ignores pending observations and retained instance actions', async t => {
  const u = await setup(t); u.mouse(u.nodes()[0], 'click'); const button = u.one('.pterm'), old = u.nodes()[0];
  const request = deferred(); u.setRead(() => request.promise); u.poll(); u.dispose();
  request.resolve(panel([instance('late')])); await tick();
  button.dispatchEvent(new u.dom.window.Event('click')); u.mouse(old, 'dblclick');
  assert.equal(u.host.innerHTML, ''); assert.equal(u.opened.length, 0);
});

// Spec F, Part 4: every node is reachable from the keyboard, and the canvas has zoom keys.
test('keyboard: Up/Down walk the Independent grid row by row, and a selected node is panned into view', async t => {
  const solos = Array.from({ length: 7 }, (_, n) => instance(`solo-${n + 1}`));
  const u = await setup(t, { instances: solos });
  const selected = () => u.nodes().find(n => n.getAttribute('aria-selected') === 'true')?.dataset.name;
  u.canvas.focus(); u.key('ArrowRight');
  assert.equal(selected(), 'solo-1');
  u.key('ArrowDown'); assert.equal(selected(), 'solo-4', 'the node below in the next row of three');
  u.key('ArrowDown'); assert.equal(selected(), 'solo-7');
  u.key('ArrowDown'); assert.equal(selected(), 'solo-7', 'no row below: stays');
  u.key('ArrowUp'); assert.equal(selected(), 'solo-4');
  u.key('ArrowRight'); u.key('ArrowRight'); assert.equal(selected(), 'solo-6');
  u.key('ArrowUp'); assert.equal(selected(), 'solo-3');
  // Zoomed in and panned away, the next keyboard selection pans the camera to show it.
  for (let n = 0; n < 4; n++) u.key('=');
  const stage = u.one('.hier-stage'), before = stage.style.transform;
  u.key('ArrowDown'); assert.equal(selected(), 'solo-6');
  u.key('ArrowDown'); assert.equal(selected(), 'solo-7', 'a shorter row below: its nearest node');
  assert.notEqual(stage.style.transform, before, 'the camera moved to reveal the node');
  const [, tx, ty, z] = stage.style.transform.match(/translate\((-?[\d.]+)px, (-?[\d.]+)px\) scale\(([\d.]+)\)/).map(Number);
  const node = u.nodes().find(n => n.dataset.name === 'solo-7'), group = node.parentElement;
  const x = (parseFloat(group.style.left || 0) + parseFloat(node.style.left)) * z + tx, y = (parseFloat(group.style.top || 0) + parseFloat(node.style.top)) * z + ty;
  assert.ok(x >= 0 && x < 1200 && y >= 0 && y < 800, `solo-7 is on screen (${x}, ${y})`);
});

test('keyboard: - and = zoom, 0 fits (the canvas has focus)', async t => {
  const u = await setup(t, { instances: [instance('a'), instance('b')] });
  const zoom = () => Number(u.one('.hier-stage').style.transform.match(/scale\(([\d.]+)\)/)?.[1] ?? 1);
  u.canvas.focus();
  u.key('0'); const fitted = zoom();
  u.key('='); assert.ok(zoom() > fitted, '= zooms in');
  u.key('-'); u.key('-'); assert.ok(zoom() < fitted, '- zooms out');
  u.key('0'); assert.equal(zoom(), fitted, '0 fits again');
});

test('the Deployments view (Workspace › Machines) in an unfocused window reads its roster at the blurred cadence (#481)', async t => {
  const s = await setup(t);
  const reads = () => s.calls.filter(c => c.path.startsWith('/api/panel')).length;
  const before = reads();
  s.poll(); await tick();
  assert.equal(reads(), before + 1, 'focused: every 4 s tick reads');
  s.focus(false);
  for (let n = 0; n < 6; n++) { s.poll(); await tick(); }
  assert.equal(reads(), before + 1, 'unfocused: ticks inside the blurred interval read nothing');
  const realNow = Date.now; Date.now = () => realNow() + 31_000;
  try { s.poll(); await tick(); } finally { Date.now = realNow; }
  assert.equal(reads(), before + 2, 'unfocused: one read per blurred interval');
  s.focus(true);
  s.poll(); await tick();
  assert.equal(reads(), before + 3, 'focused again: every tick');
});

test('a Deployments view (Workspace › Machines) mounted in a window that is already unfocused starts at the blurred cadence (#481)', async t => {
  // A restored window can lose focus before its renderer mounts: no blur event ever reaches the stage.
  const s = await setup(t, { focused: false });
  const reads = () => s.calls.filter(c => c.path.startsWith('/api/panel')).length;
  const before = reads();
  for (let n = 0; n < 6; n++) { s.poll(); await tick(); }
  assert.equal(reads(), before, 'no read every 4 s');
});

test('#802: a held home on the canvas names its state and starts or opens nothing', async t => {
  const roster = [instance('spawning', { running: false, spawnInProgress: true }), instance('left', { running: true, rollbackIncomplete: true }),
    instance('both', { running: false, spawnInProgress: true, rollbackIncomplete: true })];
  const u = await setup(t, { instances: roster });
  const node = name => u.nodes().find(n => n.dataset.name === name);
  assert.match(node('spawning').getAttribute('aria-label'), /^spawning, Spawning \(setting up worktree\)/);
  assert.match(node('spawning').querySelector('.hmeta').textContent, /Setting up worktree…/);
  assert.match(node('left').getAttribute('aria-label'), /^left, Spawn didn't finish/);
  assert.match(node('both').getAttribute('aria-label'), /^both, Spawn didn't finish/, 'rollbackIncomplete wins');
  for (const name of ['spawning', 'left']) {
    u.mouse(node(name), 'click');
    const terminal = u.one('.pterm');
    assert.equal(terminal.disabled, true, `${name}: no Start… or Go to instance`);
    assert.equal(u.one('.prestart'), null, `${name}: Restart with… is the roster menu's and the instance panel's, not the popover's`);
    terminal.dispatchEvent(new u.dom.window.Event('click')); u.mouse(node(name), 'dblclick');
  }
  assert.match(u.one('.pstate').textContent, /Reported state: Spawn didn't finish/);
  assert.equal(u.opened.length + u.started.length + u.restarted.length, 0, 'nothing opened or started');
});
