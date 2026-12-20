import "../../../scripts/test-file-tmpdir.mjs";
// One Desktop window per workspace (#481): the window registry in main. At most one window per
// workspace key; opening a workspace that already has a window restores, shows and focuses it and
// creates nothing; a claim for a key another window holds focuses that window (or, for a view that
// moved under a window, does not) and changes nothing; a take-over moves the key from the window asked
// to release it, presenting nothing; closing removes a window.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createWindowSet } from '../window-set.mjs';

function fixture() {
  const log = [], created = [];
  const make = (key) => {
    const win = { key, destroyed: false, minimized: false,
      isDestroyed() { return this.destroyed; }, isMinimized() { return this.minimized; },
      restore() { log.push(['restore', key]); this.minimized = false; }, show() { log.push(['show', key]); }, focus() { log.push(['focus', key]); } };
    created.push(win); return win;
  };
  return { log, created, set: createWindowSet({ create: make }) };
}

test('open creates a window bound to the workspace; opening it again focuses that window and creates nothing', () => {
  const f = fixture();
  const first = f.set.open('/d/a');
  assert.equal(first.opened, true); assert.equal(f.created.length, 1);
  assert.equal(f.set.keyOf(first.win), '/d/a'); assert.equal(f.set.windowOf('/d/a'), first.win);
  first.win.minimized = true;
  const again = f.set.open('/d/a');
  assert.deepEqual({ focused: again.focused, same: again.win === first.win }, { focused: true, same: true });
  assert.equal(f.created.length, 1, 'no duplicate window');
  assert.deepEqual(f.log, [['restore', '/d/a'], ['show', '/d/a'], ['focus', '/d/a']]);
});

test('an unbound window holds no key; it binds by a claim', () => {
  const f = fixture();
  const win = f.set.openUnbound();
  assert.equal(f.set.keyOf(win), null);
  assert.deepEqual(f.set.claim(win, '/d/a'), { ok: true });
  assert.equal(f.set.windowOf('/d/a'), win);
});

test('a claim moves a window to a free key and frees its old one', () => {
  const f = fixture();
  const { win } = f.set.open('/d/a');
  assert.deepEqual(f.set.claim(win, '/d/b'), { ok: true });
  assert.equal(f.set.windowOf('/d/a'), null); assert.equal(f.set.windowOf('/d/b'), win);
  assert.deepEqual(f.set.claim(win, '/d/b'), { ok: true }, 'its own key is always its own');
});

test('a claim for a key another window holds focuses that window and changes nothing', () => {
  const f = fixture();
  const a = f.set.open('/d/a').win, b = f.set.open('/d/b').win;
  f.log.length = 0;
  assert.deepEqual(f.set.claim(a, '/d/b'), { ok: false, code: 'focused-other' });
  assert.equal(f.set.keyOf(a), '/d/a'); assert.equal(f.set.windowOf('/d/b'), b);
  assert.deepEqual(f.log, [['show', '/d/b'], ['focus', '/d/b']]);
});

test('a claim that must not focus (a view that moved under a window) leaves the other window alone', () => {
  const f = fixture();
  const a = f.set.open('/d/a').win; f.set.open('/d/b');
  f.log.length = 0;
  assert.deepEqual(f.set.claim(a, '/d/b', { focus: false }), { ok: false, code: 'open-elsewhere' });
  assert.deepEqual(f.log, []);
  assert.equal(f.set.keyOf(a), '/d/a');
});

test('unbinding frees the key; the window stays registered with none', () => {
  const f = fixture();
  const { win } = f.set.open('/d/a');
  f.set.unbind(win);
  assert.equal(f.set.keyOf(win), null); assert.equal(f.set.windowOf('/d/a'), null);
  assert.equal(f.set.open('/d/a').opened, true, 'the workspace can get a window again');
});

test('closing removes a window from the registry and frees its key', () => {
  const f = fixture();
  const { win } = f.set.open('/d/a');
  f.set.remove(win);
  assert.equal(f.set.windowOf('/d/a'), null); assert.equal(f.set.keyOf(win), undefined);
  assert.deepEqual(f.set.claim(win, '/d/b'), { ok: false, code: 'unknown-window' });
  assert.equal(f.set.open('/d/a').opened, true);
});

test('a destroyed window never holds a key, even before its closed event', () => {
  const f = fixture();
  const old = f.set.open('/d/a').win; old.destroyed = true;
  const next = f.set.open('/d/a');
  assert.equal(next.opened, true); assert.notEqual(next.win, old);
});

test('the most recently focused live window, for a second launch with no workspace', () => {
  const f = fixture();
  const a = f.set.open('/d/a').win, b = f.set.open('/d/b').win;
  assert.equal(f.set.mostRecent(), b, 'with no focus seen, the newest');
  f.set.focused(a); assert.equal(f.set.mostRecent(), a);
  a.destroyed = true; assert.equal(f.set.mostRecent(), b);
  f.set.remove(a); f.set.remove(b); assert.equal(f.set.mostRecent(), null);
});

test('creation options reach create(); focusRecent presents the most recent window', () => {
  const made = [];
  const set = createWindowSet({ create: (key, options) => { made.push([key, options]); const log = [];
    return { log, isDestroyed: () => false, isMinimized: () => true, restore: () => log.push('restore'), show: () => log.push('show'), focus: () => log.push('focus') }; } });
  assert.equal(set.focusRecent(), null, 'no window: nothing');
  const a = set.open('/d/a', { record: 1 }).win, b = set.openUnbound({ record: 2 });
  assert.deepEqual(made, [['/d/a', { record: 1 }], [null, { record: 2 }]]);
  set.focused(a);
  assert.equal(set.focusRecent(), a); assert.deepEqual(a.log, ['restore', 'show', 'focus']); assert.deepEqual(b.log, []);
});

test('a take-over moves the key from the window that held it, which holds none, and presents nothing', () => {
  let changes = 0;
  const log = [];
  const make = (key) => ({ key, isDestroyed: () => false, isMinimized: () => false,
    restore() { log.push(['restore', key]); }, show() { log.push(['show', key]); }, focus() { log.push(['focus', key]); } });
  const set = createWindowSet({ create: make, onChange: () => { changes++; } });
  const a = set.open('/d/a').win, b = set.open('/d/b').win;
  changes = 0;
  assert.deepEqual(set.takeOver(a, '/d/b', b), { ok: true, released: b });
  assert.equal(set.windowOf('/d/b'), a); assert.equal(set.keyOf(a), '/d/b');
  assert.equal(set.keyOf(b), null, 'the holder is left bound to nothing'); assert.equal(set.windowOf('/d/a'), null, 'the asker\'s old key is freed');
  assert.ok(changes > 0, 'main is told of the new window set');
  assert.deepEqual(log, [], 'neither window is restored, shown or focused');
});

test('a take-over of a free key, or of its own, binds in place and releases nothing', () => {
  const f = fixture();
  const a = f.set.open('/d/a').win;
  assert.deepEqual(f.set.takeOver(a, '/d/a', null), { ok: true, released: null }, 'its own key');
  assert.deepEqual(f.set.takeOver(a, '/d/b', null), { ok: true, released: null }, 'a key nobody holds');
  assert.equal(f.set.windowOf('/d/b'), a); assert.equal(f.set.windowOf('/d/a'), null);
  const b = f.set.open('/d/c').win; b.destroyed = true;
  assert.deepEqual(f.set.takeOver(a, '/d/c', b), { ok: true, released: null }, 'a holder destroyed meanwhile holds nothing');
  assert.equal(f.set.windowOf('/d/c'), a);
  assert.deepEqual(f.log, []);
});

test('a take-over is refused when a third window holds the key by now, and for an unknown window', () => {
  const f = fixture();
  const a = f.set.open('/d/a').win, b = f.set.open('/d/b').win, c = f.set.open('/d/c').win;
  // b was asked to release /d/b, but /d/b is c's by the time it answers (c took it over first).
  f.set.takeOver(c, '/d/b', b);
  f.log.length = 0;
  assert.deepEqual(f.set.takeOver(a, '/d/b', b), { ok: false, code: 'open-elsewhere' });
  assert.equal(f.set.windowOf('/d/b'), c); assert.equal(f.set.keyOf(a), '/d/a', 'nothing changes');
  assert.deepEqual(f.log, [], 'and nothing is presented');
  f.set.remove(a);
  assert.deepEqual(f.set.takeOver(a, '/d/b', c), { ok: false, code: 'unknown-window' });
  assert.equal(f.set.windowOf('/d/b'), c);
  const gone = f.set.open('/d/d').win; gone.destroyed = true;
  assert.deepEqual(f.set.takeOver(gone, '/d/b', c), { ok: false, code: 'unknown-window' }, 'a destroyed window is unknown');
});
