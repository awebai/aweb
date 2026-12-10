import "../../../scripts/test-file-tmpdir.mjs";
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { createDeploymentObserver, MAX_DEPLOYMENT_OBSERVATIONS } from '../../client/deployment-observer.mjs';
import { cliDeploymentRead, DEPLOYMENT_READ_TIMEOUT, DEPLOYMENT_READ_MAX_BUFFER } from '../../client/deployment-read-cli.mjs';
const fixture = name => JSON.parse(readFileSync(new URL(`./fixtures/workspace-v2/${name}.json`, import.meta.url), 'utf8'));
const status = fixture('status'), header = fixture('workspace-status'), version = fixture('version');
const context = dirname(status.root);
const cli = () => ({ ...structuredClone(version), ok: true, bin: '/fixture/bin/oats' });
const deferred = () => { let resolve, reject; const promise = new Promise((a, b) => { resolve = a; reject = b; }); return { promise, resolve, reject }; };
const flush = async () => { for (let n = 0; n < 8; n++) await Promise.resolve(); };
const answer = (action, dir = context) => ({ ok: true, document: JSON.parse(JSON.stringify(action === 'status' ? status : header).replaceAll(context, dir)) });
function setup(read) {
  const state = { deployment: context, revision: 1, cli: cli() };
  const observer = createDeploymentObserver({ getContext: id => id === state.deployment ? state : null, read });
  return { state, ...observer };
}

test('observer joins native producer documents, coalesces in flight only, and isolates waiters', async () => {
  const waiting = deferred(); let calls = 0;
  const owner = setup(async (_cli, { action }) => { calls++; await waiting.promise; return answer(action); });
  const first = owner.observe(context), second = owner.observe(context); await flush(); assert.equal(calls, 2);
  waiting.resolve(); const [a, b] = await Promise.all([first, second]);
  assert.equal(a.ok, true); assert.deepEqual(a, b);
  assert.equal(a.deployment, context); assert.equal(a.workspaceStatus.workspace.name, 'northwind');
  assert.equal(a.roster.agents[0].instances[0].modules.length, 5);
  a.roster.agents[0].name = 'caller changed'; assert.notEqual(b.roster.agents[0].name, a.roster.agents[0].name);
  await owner.observe(context); assert.equal(calls, 4, 'settled observations are not an authority cache');
});

test('unknown deployment and missing capability do not dispatch', async () => {
  const owner = setup(() => assert.fail('unexpected read'));
  assert.equal((await owner.observe('/unregistered')).reason.code, 'E_BAD_ARGS');
  owner.state.cli.features = owner.state.cli.features.filter(f => f !== 'instance-modules');
  assert.equal((await owner.observe(context)).reason.feature, 'instance-modules');
});

test('invalidation before dispatch is inert', async () => {
  const owner = setup(() => assert.fail('revoked read dispatched'));
  const pending = owner.observe(context); owner.state.revision++;
  assert.equal((await pending).reason?.code, 'E_DEPLOYMENT_STALE');
});

test('ownership is checked before each actual invocation, not just before batching', async () => {
  let calls = 0; let owner;
  owner = setup((_cli, { action }) => { calls++; owner.state.revision++; return answer(action); });
  assert.equal((await owner.observe(context)).reason?.code, 'E_DEPLOYMENT_STALE');
  assert.equal(calls, 1);
});

for (const reject of [false, true]) for (const invalidate of ['revision', 'bin', 'features', 'dispose']) test(`${reject ? 'rejection' : 'success'} after ${invalidate} invalidation is stale`, async () => {
  const waiting = deferred();
  const owner = setup(async (_cli, { action }) => { await waiting.promise; return answer(action); });
  const pending = owner.observe(context); await flush();
  if (invalidate === 'revision') owner.state.revision++;
  if (invalidate === 'bin') owner.state.cli.bin = '/different/bin/oats';
  if (invalidate === 'features') owner.state.cli.features = owner.state.cli.features.filter(f => f !== 'served-identity');
  if (invalidate === 'dispose') owner.dispose();
  if (reject) waiting.reject(new Error('untrusted invoker error')); else waiting.resolve();
  assert.equal((await pending).reason?.code, 'E_DEPLOYMENT_STALE');
});

test('pending revoked reservations count across generations; no queue or early release after sibling rejection', async () => {
  const waiting = [], state = { deployment: context, revision: 0, cli: cli() };
  const owner = createDeploymentObserver({ getContext: () => state, read(_cli, { action }) {
    const item = deferred(); waiting.push({ action, ...item }); return item.promise;
  } });
  const first = owner.observe(context); await flush();
  state.revision++; const second = owner.observe(context); await flush();
  assert.equal(waiting.length, MAX_DEPLOYMENT_OBSERVATIONS * 2);
  state.revision++; const blocked = owner.observe(context); await flush();
  assert.equal(waiting.length, MAX_DEPLOYMENT_OBSERVATIONS * 2, 'saturated read must not dispatch or queue');
  assert.equal((await blocked).reason?.code, 'E_DEPLOYMENT_BUSY');
  waiting[0].reject(new Error('first child failed')); await flush();
  const stillBlocked = owner.observe(context); await flush();
  assert.equal(waiting.length, MAX_DEPLOYMENT_OBSERVATIONS * 2, 'rejected child does not release its pending sibling');
  assert.equal((await stillBlocked).reason?.code, 'E_DEPLOYMENT_BUSY', 'other child still owns resources');
  waiting[1].resolve(answer(waiting[1].action)); await first;
  const third = owner.observe(context); await flush(); assert.equal(waiting.length, 6);
  for (const item of waiting.slice(2)) item.resolve(answer(item.action));
  assert.equal((await second).reason?.code, 'E_DEPLOYMENT_STALE'); assert.equal((await third).ok, true);
});

test('foreign producer scope cannot become a public observation', async () => {
  const owner = setup((_cli, { action }) => answer(action, '/another/deployment'));
  assert.equal((await owner.observe(context)).reason?.code, 'E_DEPLOYMENT_SCOPE');
});

test('a current invoker rejection is a stable result, not a promise rejection', async () => {
  const owner = setup(() => { throw new Error('private argv'); });
  const result = await owner.observe(context); assert.equal(result.reason.code, 'E_CLI_PROTOCOL');
  assert.equal(JSON.stringify(result).includes('private argv'), false);
});

test('observedAt: the OLDEST of the two reads\' kernel stamps; a live (--max-age 0) stamp counts; a malformed stamp falls back to completion time and never refuses the roster', async () => {
  const stamped = (action, block) => { const doc = JSON.parse(JSON.stringify(action === 'status' ? status : header)); if (action === 'status') doc.observation = block; else doc.result.observation = block; return { ok: true, document: doc }; };
  const oldest = setup(async (_cli, { action }) => stamped(action, action === 'status' ? { observedAt: '2026-01-02T00:00:00.000Z', reused: true } : { observedAt: '2026-01-01T00:00:00.000Z', reused: false }));
  assert.equal((await oldest.observe(context)).observedAt, '2026-01-01T00:00:00.000Z');
  const live = setup(async (_cli, { action }) => stamped(action, { observedAt: '2026-01-03T00:00:00.000Z', reused: false }));
  assert.equal((await live.observe(context)).observedAt, '2026-01-03T00:00:00.000Z', 'a live observation is stamped like any other');
  const before = Date.now();
  const broken = setup(async (_cli, { action }) => stamped(action, action === 'status' ? { observedAt: 12, reused: 'yes' } : { observedAt: '2026-01-01T00:00:00.000Z', reused: false }));
  const result = await broken.observe(context);
  assert.equal(result.ok, true, 'a bad stamp beside the roster never costs the roster');
  assert.equal(result.observedAt, '2026-01-01T00:00:00.000Z', 'the sound stamp still counts');
  const olderBroken = setup(async (_cli, { action }) => stamped(action, action === 'status' ? { observedAt: '2026-01-01T00:00:00.000Z', reused: true } : { observedAt: 12, reused: false }));
  assert.equal((await olderBroken.observe(context)).observedAt, '2026-01-01T00:00:00.000Z', 'oldest of the SOUND stamps, whichever read carries the bad one');
  const allBroken = setup(async (_cli, { action }) => stamped(action, 'garbage'));
  const fallback = await allBroken.observe(context);
  assert.equal(fallback.ok, true); assert.ok(Date.parse(fallback.observedAt) >= before, 'completion time when no sound stamp exists');
});

// A client that runs the kernel through its own exec gives the observer a reader that closes over it.
test('a reader that closes over a client\'s own exec: every read of an observation runs through that exec, with the options as given', async () => {
  const calls = [];
  const exec = (bin, argv, options, done) => { calls.push({ bin, argv, options }); done(null, JSON.stringify(argv[0] === 'status' ? status : header)); return { pid: 1 }; };
  const env = { PATH: '/fixture/bin', KEEP: 'mine' };
  const owner = setup((cli, options) => cliDeploymentRead(cli, options, { exec, env }));
  const first = await owner.observe(context);
  assert.equal(first.ok, true);
  assert.equal(first.workspaceStatus.workspace.name, 'northwind');
  // Both reads, and nothing else: one `status`, one `workspace status`, on the accepted binary.
  assert.deepEqual(calls.map(c => [c.bin, c.argv]).sort(), [
    ['/fixture/bin/oats', ['status', '--dir', context, '--json']],
    ['/fixture/bin/oats', ['workspace', 'status', '--dir', context, '--json']],
  ].sort());
  // The options reach the exec as the reader built them: it adds none and drops none.
  for (const { options } of calls) {
    assert.deepEqual(Object.keys(options).sort(), ['cwd', 'encoding', 'env', 'maxBuffer', 'shell', 'timeout']);
    assert.deepEqual([options.cwd, options.shell, options.encoding, options.timeout, options.maxBuffer], [context, false, 'utf8', DEPLOYMENT_READ_TIMEOUT, DEPLOYMENT_READ_MAX_BUFFER]);
    assert.equal(options.env.KEEP, 'mine');
  }
  // maxAge rides on both reads for a kernel that declares observe-max-age, through the same exec.
  owner.state.cli.features = [...owner.state.cli.features.filter(f => f !== 'observe-max-age'), 'observe-max-age'];
  calls.length = 0;
  assert.equal((await owner.observe(context, { maxAge: 60 })).ok, true);
  assert.equal(calls.length, 2);
  for (const { argv } of calls) assert.deepEqual(argv.slice(-3), ['--max-age', '60', '--json']);
});

test('a client\'s own exec calls back with execFile\'s own error: a timeout is told by `killed`, an overflow by its code', async () => {
  const failing = error => setup((cli, options) => cliDeploymentRead(cli, options, { exec: (_bin, _argv, _options, done) => { done(error, ''); }, env: {} }));
  assert.equal((await failing({ killed: true }).observe(context)).reason.code, 'E_CLI_TIMEOUT');
  assert.equal((await failing({ code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER' }).observe(context)).reason.code, 'E_CLI_OUTPUT_LIMIT');
  // An exec that replaces that error with its own loses both: the read is a plain failure.
  assert.equal((await failing(new Error('timed out after 30000 ms')).observe(context)).reason.code, 'E_CLI_FAILED');
  // An exec that throws is a failed read, never an exception out of the observer.
  const throwing = setup((cli, options) => cliDeploymentRead(cli, options, { exec: () => { throw new Error('no such file'); }, env: {} }));
  assert.equal((await throwing.observe(context)).reason.code, 'E_CLI_FAILED');
});
