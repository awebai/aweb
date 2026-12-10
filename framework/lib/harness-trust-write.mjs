/** Native trust writes: the operator's explicit command, and, under aweb, a start's for its own agent's
 * home (trustAgentHome in core.mjs). No other spawn or start writes any.
 * Native writers do not cooperate with our locks: compare-and-replace narrows,
 * but cannot eliminate, the race immediately before rename. No rollback. */
import * as fs from 'node:fs';
import { join, dirname, basename, resolve, isAbsolute } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { editClaudeTrust } from './harness-trust-json.mjs';
import { editCodexTrust } from './harness-trust-toml.mjs';
import { CONFIG_DIR_VAR, claudeTrusts, codexTrustsRoot, codexTrustedDirs, launchConfigFolder } from './harness-trust.mjs';
import { launchEnvironment, unestablishedNote } from './core.mjs';
import { syncDirectory } from './write-through-private-file.mjs';
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const error = (code, message, details) => Object.assign(new Error(message), { code, details });
const broken = (refusal) => Object.assign(error('E_CONFIG_BROKEN', 'Native trust configuration is unreadable, unsafe, invalid, or outside the supported format; inspect the selected file before retrying.'), { refusal });
/** Which check refused a configuration file: fixed wording, never the file's content, a parser
 * message or another configuration value. The marker case also gives the way forward. */
const REFUSALS = {
  type: 'is not a regular file (a symbolic link, directory or other type)',
  links: 'has more than one hard link',
  owner: 'is owned by another user',
  'special-mode': 'has setuid, setgid or sticky bits set',
  marker: ({ harness, root }) => `has an extended-attribute (@) or ACL (+) marker in ls, which this writer neither copies nor removes; leave the file and its attributes as they are: accept ${harness}'s own folder-trust dialog for ${root} in a ${harness} session that uses this file, then check the harness-trust item of oats readiness`,
  context: 'has a Linux security context that cannot be read',
  metadata: 'its metadata could not be read (the ls probe failed or its answer is not recognized)',
  changed: 'changed while it was being read',
  // Raised while resolving a target, whose callers name it first; kept so the set is closed.
  directory: 'is not in a usable configuration directory (a path that is not a directory, or one with no existing ancestor)',
  size: 'is larger than 8 MiB',
  utf8: 'is not valid UTF-8',
  format: 'is not in the supported format (see "Qualified scope and formats" in docs/harness-trust.md)',
};
/** The `problem` of a file the plan refused. An exception no check named is reported by its errno
 * code alone, else by the generic sentence; its message is never echoed. Exported for tests. */
export function refusalProblem(e, file, context) {
  const wording = REFUSALS[e?.refusal];
  if (wording) return `${file}: ${typeof wording === 'function' ? wording(context) : wording}`;
  if (typeof e?.code === 'string' && /^E[A-Z0-9]+$/.test(e.code)) return `${file}: could not be read (${e.code})`;
  return `${file}: ${broken().message}`;
}
const identity = s => `${s.dev}:${s.ino}`;
function stat(path) { try { return fs.lstatSync(path); } catch (e) { if (e.code === 'ENOENT') return null; throw e; } }
/** GNU ls uses '.' for a security context alone, '+' for an ACL. macOS
 * '@' marks extended attributes. Refuse metadata we cannot preserve; a Linux
 * context is checked on the same-directory candidate before any replacement. */
export function nativeSecurityContext(path, { platform = process.platform, run = execFileSync } = {}) {
  const flags = platform === 'darwin' ? ['-lde', path] : ['-ld', '--', path];
  let mode; try { mode = run('ls', flags, { encoding: 'utf8' }).split(/\s/, 1)[0]; } catch { throw broken('metadata'); }
  if (!/^-[-rwxStTs]{9}$/.test(mode)) {
    const marker = /^-[-rwxStTs]{9}(.)$/.exec(mode)?.[1];
    if (marker === '+' || (platform === 'darwin' && marker === '@')) throw broken('marker');
    if (platform !== 'linux' || marker !== '.') throw broken('metadata');
    let context; try { context = run('ls', ['-Zd', '--', path], { encoding: 'utf8' }).trim().split(/\s/, 1)[0]; } catch { throw broken('context'); }
    if (!context || context === '?' || context.split(':').length < 3) throw broken('context');
    return context;
  }
  return null;
}
function regular(path, metadataProbe) {
  const s = stat(path); if (!s) return null;
  if (!s.isFile()) throw broken('type');
  if (s.nlink !== 1) throw broken('links');
  if (s.uid !== process.getuid?.()) throw broken('owner');
  if (s.mode & 0o7000) throw broken('special-mode');
  s.securityContext = metadataProbe(path);
  return s;
}
function canonicalMissingDirectory(path) {
  let at = resolve(path), tail = [];
  for (;;) {
    const s = stat(at);
    if (s) {
      const real = fs.realpathSync.native(at); if (!fs.statSync(real).isDirectory()) throw broken('directory');
      return join(real, ...tail.reverse());
    }
    const parent = dirname(at); if (parent === at) throw broken('directory'); tail.push(basename(at)); at = parent;
  }
}
function snapshot(file, metadataProbe) {
  const s = regular(file, metadataProbe); if (!s) return { bytes: null, digest: null, identity: null, mode: null, securityContext: null };
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    if (identity(fs.fstatSync(fd)) !== identity(s)) throw broken('changed');
    const bytes = fs.readFileSync(fd); if (bytes.length > 8 * 1024 * 1024) throw broken('size');
    if (identity(fs.lstatSync(file)) !== identity(s)) throw broken('changed');
    return { bytes, digest: digest(bytes), identity: identity(s), mode: s.mode & 0o777, uid: s.uid, gid: s.gid, securityContext: s.securityContext };
  } finally { fs.closeSync(fd); }
}
const same = (a, b) => a.digest === b.digest && a.identity === b.identity && a.mode === b.mode && a.uid === b.uid && a.gid === b.gid && a.securityContext === b.securityContext;
/** The native file `harness` reads under `env`, which holds exactly what selects it: the
 * harness's selector, or the HOME its default folder is under. Nothing is read from this process. */
function nativePath(harness, env) {
  const override = harness === 'claude' ? env.CLAUDE_CONFIG_DIR : env.CODEX_HOME;
  if (override && !isAbsolute(override)) throw broken('relative-override');
  if (!override && !(env.HOME && isAbsolute(env.HOME))) throw broken('relative-home');
  const dir = override || (harness === 'claude' ? env.HOME : join(env.HOME, '.codex'));
  return join(canonicalMissingDirectory(dir), harness === 'claude' ? '.claude.json' : 'config.toml');
}
function validAudit(file, metadataProbe) {
  const observed = snapshot(file, metadataProbe);
  if (observed.bytes) {
    const text = observed.bytes.toString('utf8');
    if (text && !text.endsWith('\n')) throw broken();
    for (const line of text.split('\n').slice(0, -1)) {
      let row; try { row = JSON.parse(line); } catch { throw broken(); }
      if (!row || typeof row !== 'object' || Array.isArray(row)) throw broken();
    }
  }
  return observed;
}
function ensureDirectory(path) {
  if (stat(path)) { if (!fs.lstatSync(path).isDirectory() || fs.realpathSync.native(path) !== path) throw broken(); return; }
  ensureDirectory(dirname(path)); fs.mkdirSync(path, { mode: 0o700 }); syncDirectory(dirname(path));
}
/** The configuration files `name` reads: the ambient one, then one per launch configuration
 * whose env moves the harness's configuration directory (its references resolved from `env`, this
 * process), in name order, deduplicated by canonical directory. A configuration moves it with the
 * harness's selector, or, when the launch has no selector at all (it sets none and the pane has
 * none), with HOME: its default file is then under that HOME, which is the file its launch reads
 * (the same answer, launchEnvironment over the same pane). The ambient file is the one a
 * launch with no launch configuration reads, by the one answer every launch check reads
 * (`launch`: core.mjs launchEnvironment over the deployment's session): the file its selector
 * names, else the default one under its HOME; never this process's own, unless no pane's
 * environment is established, which `note` then says with what was read instead. When that
 * environment cannot be read the ambient target is `unreadable`, with the `problem`: refused, never
 * a file guessed from this process. That holds for a tmux that could not say whether a server
 * runs as well (`unread` on the answer): a failed read. A server known not to run, and a process
 * with no tmux on its PATH to ask with (no prediction is made), leave this process's file as the
 * one to write, with the `note`. No configuration directory is ever created. A launch
 * configuration's directory that cannot be resolved or does not exist is a target with a
 * `problem`: refused. A missing ambient directory means the harness has not run as this user:
 * `skipped` when every harness was asked for (`named` false), a `problem` when this one was named. */
function trustTargets(name, env, launchConfigs, named, launch) {
  const variable = CONFIG_DIR_VAR[name], targets = [], byFile = new Map();
  const add = (target) => {
    if (target.file && byFile.has(target.file)) { byFile.get(target.file).launchConfigs.push(...target.launchConfigs); return; }
    if (target.file) byFile.set(target.file, target);
    targets.push(target);
  };
  const selector = launch.of(variable);
  // The default file is under HOME: read only when a launch has no selector.
  const base = selector.absent ? launch.of('HOME') : null;
  const failed = selector.problem ? selector : base?.problem ? base : null;
  const unread = selector.unread ?? base?.unread;
  const unestablished = what => `the file a ${name} launch with no launch configuration reads could not be established: ${what}`;
  if (failed) add({ ambient: true, unreadable: true, launchConfigs: [], file: null, problem: unestablished(`${failed.problem}${failed.remedy ? `: ${failed.remedy}` : ''}`) });
  else if (unread) add({ ambient: true, unreadable: true, launchConfigs: [], file: null, problem: unestablished(`${unread}. A server that could not be asked may run under another account than this process's, so this process's file is not written in its place`) });
  else {
    const ambientEnv = base ? { HOME: base.value } : { [variable]: selector.value };
    let ambientFile = null, ambientProblem;
    try { ambientFile = nativePath(name, ambientEnv); } catch (e) {
      // What selects it names no usable file: say which name and where it was read, never its value.
      const { source } = base ?? selector;
      ambientProblem = unestablished(e.refusal === 'relative-home' || e.refusal === 'relative-override' ? `${source} is not an absolute path` : `${source} does not select a usable ${name} configuration directory`);
    }
    add({ env: ambientEnv, ambient: true, launchConfigs: [], file: ambientFile, selected: base ? null : selector, note: unestablishedNote(launch, base ? [variable, 'HOME'] : [variable]), ...(ambientProblem ? { problem: ambientProblem } : {}) });
  }
  for (const config of Object.values(launchConfigs).filter(c => c.harness === name).sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) {
    const resolved = launchConfigFolder(variable, config.env, env);
    const named = text => `launch configuration ${config.name}: ${text}`;
    if (!resolved) {
      // No selector of its own: its launch reads the pane's, as the ambient one does, and when
      // there is none, the default file under its HOME. A HOME it sets itself moves that file.
      if (!Object.hasOwn(config.env || {}, 'HOME') || !selector.absent) continue;
      const home = launchEnvironment({ configEnv: config.env, configName: config.name, env, pane: launch.pane }).of('HOME');
      if (home.problem) { add({ ambient: false, launchConfigs: [config.name], file: null, problem: named(home.problem) }); continue; }
      const homeEnv = { HOME: home.value };
      let file; try { file = nativePath(name, homeEnv); } catch (e) { add({ ambient: false, launchConfigs: [config.name], file: null, problem: named(`HOME ${JSON.stringify(home.value)} ${e.refusal === 'relative-home' ? 'is not an absolute path' : `does not select a usable ${name} configuration directory`}`) }); continue; }
      add({ env: homeEnv, ambient: false, launchConfigs: [config.name], file, dir: dirname(file), underHome: true });
      continue;
    }
    if (resolved.problem) { add({ ambient: false, launchConfigs: [config.name], file: null, problem: named(resolved.problem) }); continue; }
    const targetEnv = { [variable]: resolved.dir };
    let file; try { file = nativePath(name, targetEnv); } catch { add({ ambient: false, launchConfigs: [config.name], file: null, problem: named(`${variable} ${resolved.dir} is not a usable directory`) }); continue; }
    add({ env: targetEnv, ambient: false, launchConfigs: [config.name], file, dir: resolved.dir });
  }
  for (const t of targets) if (t.file && !t.problem && !fs.existsSync(dirname(t.file))) {
    if (t.launchConfigs.length) t.problem = `launch configuration ${t.launchConfigs[0]}: ${t.underHome ? `${t.dir} (${name}'s directory under its HOME)` : `${variable} ${t.dir ?? dirname(t.file)}`} does not exist; OATS never creates a harness configuration directory: create it, or start ${name} with it once, then rerun`;
    else if (named) t.problem = `${dirname(t.file)} does not exist: ${name} has not run as this user; OATS never creates a harness configuration directory: start ${name} once, then rerun`;
    else t.skipped = `${dirname(t.file)} does not exist: ${name} has not run as this user`;
  }
  for (const t of targets) t.launchConfigs.sort();
  return targets;
}
/** Planning performs reads only, including when native directories do not exist. `launch`: the
 * one answer for a launch of this deployment with no launch configuration (trustTargets); a caller
 * that gives none has established no pane's environment, so `env` is read and the plan says so.
 * A refusal keeps its code, E_CONFIG_BROKEN, whenever a target is refused for its configuration or
 * its file; E_RUNTIME_ENDPOINT_UNKNOWN when the only refused targets are those whose pane's
 * environment could not be read. Either way the details hold the plan, the refused entries in it. */
export function planHarnessTrust(root, { harness = 'all', env = process.env, launchConfigs = {}, metadataProbe = nativeSecurityContext, launch = launchEnvironment({ env, pane: { unestablished: ': no launch environment was given' } }) } = {}) {
  if (!['all', 'claude', 'codex'].includes(harness)) throw error('E_BAD_ARGS', '--harness must be claude, codex, or all');
  // Native lookup preserves the on-disk casing on case-insensitive APFS; the
  // JS realpath implementation can retain the caller's spelling as a wrong key.
  root = fs.realpathSync.native(root);
  const result = { operation: 'harness-trust', mode: 'plan', root, entries: [], audit: null, warnings: [] }, plans = [], unreadable = new Set();
  for (const name of harness === 'all' ? ['claude', 'codex'] : [harness]) {
    for (const target of trustTargets(name, env, launchConfigs, harness !== 'all', launch)) {
      if (target.note) result.warnings.push(`${name}: ${target.note}`);
      const key = ['projects', root, name === 'claude' ? 'hasTrustDialogAccepted' : 'trust_level'];
      const entry = { harness: name, file: target.file, ambient: target.ambient, launchConfigs: target.launchConfigs, key, current: null, desired: name === 'claude' ? true : 'trusted', beforeDigest: null, afterDigest: null, status: 'refused', ...(target.problem ? { problem: target.problem } : {}) };
      result.entries.push(entry);
      if (target.unreadable) unreadable.add(entry);
      if (target.skipped) { entry.status = 'skipped'; entry.reason = target.skipped; continue; }
      if (target.problem || !target.file) continue;
      try {
        const file = target.file;
        const before = snapshot(file, metadataProbe); entry.beforeDigest = before.digest;
        const text = before.bytes?.toString('utf8') ?? (name === 'claude' ? '{}' : '');
        if (before.bytes && !Buffer.from(text).equals(before.bytes)) throw broken('utf8');
        // An editor's own exception is a format refusal; its message is never inspected.
        let edited; try { edited = (name === 'claude' ? editClaudeTrust : editCodexTrust)(text, root); } catch { throw broken('format'); }
        // Preflight the existing reader's supported representation as well as
        // native syntax; never discover a known compatibility gap after writing.
        if (name === 'codex' && !codexTrustedDirs(edited.text).has(root)) throw broken('format');
        const after = Buffer.from(edited.text);
        entry.current = edited.current; entry.afterDigest = digest(after);
        entry.status = before.bytes?.equals(after) ? 'unchanged' : 'change';
        plans.push({ entry, before, after, env: target.env });
        if (target.ambient && target.selected) result.warnings.push(`${CONFIG_DIR_VAR[name]} selects ${target.selected.value} (${target.selected.source}); effective file ${file}`);
      } catch (e) { if (entry.status === 'refused') entry.problem = refusalProblem(e, target.file, { harness: name, root }); /* Per-file refusal; never echo native content or parser exceptions. */ }
    }
  }
  const problems = result.entries.filter(e => e.problem).map(e => e.problem);
  const refused = result.entries.filter(e => e.status === 'refused');
  if (refused.length && refused.every(e => unreadable.has(e))) throw error('E_RUNTIME_ENDPOINT_UNKNOWN', `Harness trust targets cannot be established; nothing was written: ${problems.join('; ')}`, result);
  // Every refused entry names its problem; the generic sentence is a fallback that should not occur.
  if (refused.length) throw error('E_CONFIG_BROKEN', problems.length ? `Harness trust refused; nothing was written: ${problems.join('; ')}` : broken().message, result);
  return { result, plans };
}
export function harnessTrust(root, { harness = 'all', plan = false, env = process.env, launchConfigs = {}, checkpoint = () => {}, metadataProbe = nativeSecurityContext, launch } = {}) {
  let prepared;
  try { prepared = planHarnessTrust(root, { harness, env, launchConfigs, metadataProbe, ...(launch ? { launch } : {}) }); }
  catch (e) { if (e.details?.operation === 'harness-trust') e.details.mode = plan ? 'plan' : 'apply'; throw e; }
  const { result, plans } = prepared;
  if (plan) return result;
  result.mode = 'apply'; const operationId = randomUUID(), auditPath = join(result.root, '.agents', 'harness-trust.jsonl');
  const locks = [], temps = new Map(), parents = new Map(); let mayHaveChanged = false, currentMayHaveChanged = false, reason = 'audit', current = null, auditSnapshot, failure, acquiringLock;
  result.audit = { path: auditPath, operationId, status: 'incomplete' };
  // Each file is verified through the reader, under the env that selects that file.
  const trusts = p => (p.entry.harness === 'claude' ? claudeTrusts : codexTrustsRoot)(result.root, { env: p.env });
  const checkParent = file => {
    const dir = dirname(file);
    if (fs.realpathSync.native(dir) !== dir || identity(fs.statSync(dir)) !== parents.get(dir)) throw new Error('parent changed');
  };
  const append = (entry, phase, status) => {
    checkpoint('before-audit', { phase, entry });
    checkParent(auditPath);
    const now = validAudit(auditPath, metadataProbe); if (!same(now, auditSnapshot)) throw new Error('audit changed');
    const row = Buffer.from(JSON.stringify({ version: 1, kind: 'harness-trust', at: new Date().toISOString(), operationId, phase, harness: entry.harness, root: result.root, file: entry.file, beforeDigest: entry.beforeDigest, afterDigest: entry.afterDigest, status }) + '\n');
    const expected = digest(Buffer.concat([now.bytes ?? Buffer.alloc(0), row]));
    const fd = fs.openSync(auditPath, fs.constants.O_WRONLY | fs.constants.O_APPEND | fs.constants.O_CREAT | fs.constants.O_NOFOLLOW | (now.identity === null ? fs.constants.O_EXCL : 0), 0o600);
    let writtenIdentity;
    try {
      writtenIdentity = identity(fs.fstatSync(fd));
      if (now.identity !== null && writtenIdentity !== now.identity) throw new Error('audit replaced');
      fs.writeFileSync(fd, row);
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    checkParent(auditPath); syncDirectory(dirname(auditPath));
    const after = validAudit(auditPath, metadataProbe);
    if (after.identity !== writtenIdentity || after.digest !== expected) throw new Error('audit changed after append');
    auditSnapshot = after;
  };
  try {
    // Validate the complete existing audit before creating any directories/locks.
    auditSnapshot = validAudit(auditPath, metadataProbe);
    checkpoint('before-locks', { result }); reason = 'locked';
    const lockPaths = [auditPath, ...plans.map(p => p.entry.file)].map(f => `${f}.oats-trust.lock`).sort();
    for (const lock of lockPaths) {
      acquiringLock = lock;
      ensureDirectory(dirname(lock));
      const dir = dirname(lock), observed = identity(fs.statSync(dir));
      if (parents.has(dir) && parents.get(dir) !== observed) throw new Error('parent changed');
      parents.set(dir, observed);
      const fd = fs.openSync(lock, 'wx', 0o600);
      locks.push({ path: lock, identity: identity(fs.fstatSync(fd)) }); fs.closeSync(fd);
    }
    reason = 'changed';
    for (const p of plans) { checkParent(p.entry.file); if (!same(snapshot(p.entry.file, metadataProbe), p.before)) throw new Error('configuration changed'); }
    if (!same(validAudit(auditPath, metadataProbe), auditSnapshot)) { reason = 'audit'; throw new Error('audit changed'); }
    for (const p of plans) {
      current = p; currentMayHaveChanged = false; reason = 'audit';
      if (p.entry.status === 'unchanged') {
        reason = 'verify';
        if (!trusts(p)) throw new Error('verification failed');
        reason = 'audit'; append(p.entry, 'outcome', 'unchanged'); current = null; continue;
      }
      append(p.entry, 'intent', 'planned'); reason = 'write';
      checkParent(p.entry.file);
      const tmp = join(dirname(p.entry.file), `.${basename(p.entry.file)}.oats-${operationId}.tmp`);
      const parentIdentity = identity(fs.statSync(dirname(p.entry.file)));
      const fd = fs.openSync(tmp, 'wx', p.before.mode ?? 0o600); temps.set(tmp, identity(fs.fstatSync(fd)));
      try {
        if (p.before.uid !== undefined) fs.fchownSync(fd, p.before.uid, p.before.gid);
        fs.fchmodSync(fd, p.before.mode ?? 0o600); fs.writeFileSync(fd, p.after); fs.fsyncSync(fd);
      } finally { fs.closeSync(fd); }
      const candidate = snapshot(tmp, metadataProbe);
      if (p.before.identity !== null && candidate.securityContext !== p.before.securityContext) throw new Error('candidate security context differs');
      reason = 'changed'; checkpoint('before-replace', { entry: p.entry });
      if (identity(fs.statSync(dirname(p.entry.file))) !== parentIdentity || fs.realpathSync.native(dirname(p.entry.file)) !== dirname(p.entry.file) || !same(snapshot(p.entry.file, metadataProbe), p.before)) throw new Error('configuration changed');
      reason = 'write';
      // Once rename is attempted, conservatively report uncertainty on any error.
      mayHaveChanged = true; currentMayHaveChanged = true; fs.renameSync(tmp, p.entry.file); temps.delete(tmp); syncDirectory(dirname(p.entry.file));
      reason = 'verify'; checkpoint('after-replace', { entry: p.entry });
      const observed = snapshot(p.entry.file, metadataProbe);
      const expectedDigest = p.entry.afterDigest; p.entry.afterDigest = observed.digest;
      if (observed.securityContext !== candidate.securityContext || observed.digest !== expectedDigest || !trusts(p)) throw new Error('verification failed');
      p.entry.status = 'applied'; reason = 'audit'; append(p.entry, 'outcome', 'applied'); current = null;
    }
    result.audit.status = 'recorded';
  } catch {
    if (current) {
      current.entry.status = currentMayHaveChanged ? 'incomplete' : 'failed';
      // The intent retains the proposed digest. A failed outcome reports only
      // bytes actually observed, never the proposal as proof of a replacement.
      try { checkParent(current.entry.file); current.entry.afterDigest = snapshot(current.entry.file, metadataProbe).digest; }
      catch { current.entry.afterDigest = null; result.warnings.push(`Final digest unconfirmed for ${current.entry.file}.`); }
      if (reason !== 'audit') { try { append(current.entry, 'outcome', current.entry.status); result.audit.status = 'recorded'; } catch { result.audit.status = 'incomplete'; } }
    }
    for (const p of plans) if (p.entry.status === 'change') p.entry.status = 'not-attempted';
    const failed = result.entries.filter(e => ['failed', 'incomplete'].includes(e.status)).map(e => e.file);
    failure = error('E_HARNESS_TRUST_INCOMPLETE', `Harness trust ${reason} failed${reason === 'locked' && acquiringLock ? `; could not acquire lock ${acquiringLock}` : ''}${failed.length ? `; failed: ${failed.join(', ')}` : ''}; inspect native configuration and ${auditPath} before retrying. No rollback was attempted.`, { ...result, reason, mayHaveChanged });
  } finally {
    // Cleanup is part of the outcome. Do not silently succeed with a lock left
    // behind, and never delete a path another writer replaced.
    for (const [path, owned] of [...temps, ...locks.reverse().map(l => [l.path, l.identity])]) {
      try {
        const observed = stat(path);
        if (!observed) continue;
        if (identity(observed) !== owned) throw new Error('replaced cleanup path');
        fs.unlinkSync(path);
      } catch {
        result.warnings.push(`Cleanup unconfirmed for ${path}; inspect it before retrying.`);
        failure ??= error('E_HARNESS_TRUST_INCOMPLETE', 'Harness trust cleanup failed; native changes and audit are retained. Inspect the reported paths before retrying.', { ...result, reason: 'write', mayHaveChanged });
      }
    }
  }
  if (failure) throw failure;
  return result;
}
