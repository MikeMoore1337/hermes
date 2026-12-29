// #454 owns the SQLite state machine. Only the two disposable devices are simulated.
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { isDeepStrictEqual as equal } from 'node:util';
import { operationAction } from './operations.mts';
import { resolveApprovedWorkspace } from './workspaces.mts';

const hash = value => createHash('sha256').update(value).digest('hex');
const original = 'fixture-original';
const changed = 'fixture-updated';

function device(project, devices) {
  const binding = resolveApprovedWorkspace({project}, devices);
  if (binding.status !== 'resolved' || binding.scope !== 'sandbox') throw Error('not sandbox');
  const folder = mkdtempSync(join(tmpdir(), 'ha3-'));
  const file = join(folder, 'sample.txt');
  writeFileSync(file, original, {flag: 'wx', mode: 0o600});
  const read = () => readFileSync(file, 'utf8');
  const count = {reads: 0, searches: 0, edits: 0, started: 0, reaped: 0};
  const version = () => count.edits + '-' + hash(read());
  const path = binding.root + '/sample.txt';

  function execute(tool, args, expected) {
    if (expected !== version()) throw Error('revision drift');
    if (tool === 'read_file' && equal(args, {path})) {
      count.reads++;
      return {text: read(), version: version()};
    }
    if (tool === 'start_search' && equal(args, {path: binding.root, pattern: 'sample.txt', searchType: 'files'})) {
      count.searches++;
      return {files: readdirSync(folder).filter(name => name === args.pattern)};
    }
    if (tool === 'edit_block') {
      const current = read();
      const next = current === original ? changed : original;
      if (!equal(args, {file_path: path, old_string: current, new_string: next, expected_replacements: 1}))
        throw Error('preimage mismatch');
      writeFileSync(file, next, {flag: 'w', mode: 0o600});
      count.edits++;
      if (read() !== next) throw Error('postimage mismatch');
      return {verified: true, version: version()};
    }
    if (tool === 'start_process' && equal(args, {command: 'printf ha3-done', timeout_ms: 1000})) {
      const p = spawnSync('/usr/bin/printf', ['ha3-done'], {
        cwd: folder, env: {}, shell: false, timeout: 1000, encoding: 'utf8', maxBuffer: 128,
      });
      if (p.error || !p.pid || p.status !== 0 || p.stdout !== 'ha3-done') throw Error('process failed');
      count.started++;
      try { process.kill(p.pid, 0); throw Error('still alive'); }
      catch (e) { if (e.code !== 'ESRCH') throw e; }
      count.reaped++;
      return {stdout: p.stdout, exit: p.status};
    }
    throw Error('invalid fixture operation');
  }
  return {binding, version, execute, stats: () => ({...count, restored: read() === original})};
}

export function executor(devices) {
  const ctx = {userId: 'fixture', clientId: randomUUID()};
  const targets = new Map(['hermes-sandbox', 'hermes-vps-dev'].map(name => {
    const target = device(name, devices);
    return [target.binding.deviceId, target];
  }));
  const grants = new Map([...targets.keys()].map(id =>
    [id, {user_id: ctx.userId, token_hash: randomUUID(), paused: false}]));
  const store = {db: new DatabaseSync(':memory:'), getDevice: id => grants.get(id)};
  const hub = {get(id) {
    const grant = grants.get(id);
    return grant && {ownerId: grant.user_id, socket: {hermesAuthTokenHash: grant.token_hash}};
  }};
  const versions = new Map();
  function invoke(_, __, principal, tool, {deviceId, ...args}, opts) {
    const grant = grants.get(deviceId);
    if (!equal(principal, ctx) || !grant || hash(grant.token_hash) !== opts.expectedGrantHash)
      return {ok: false, message: 'HERMES_OPERATION_GRANT_CHANGED_BEFORE_DISPATCH'};
    try {
      const data = targets.get(deviceId).execute(tool, args, versions.get(opts.requestId));
      return {ok: true, result: {content: [{type: 'text', text: JSON.stringify(data)}]}};
    } catch {
      return {ok: true, result: {isError: true, content: [{type: 'text', text: 'fixture_denied'}]}};
    }
  }

  return async function perform(name, args) {
    // Internal diagnostics: never advertised or reachable from MCP.
    if (name === '_counters') return targets.get(args.deviceId).stats();
    if (name === '_revision') return {version: targets.get(args.deviceId).version()};
    const result = operationAction(name, args, hub, store, ctx, invoke);
    if (name === 'prepare_remote_tool_call' && result.state === 'waiting') {
      const version = targets.get(args.deviceId).version();
      versions.set(result.operationId, version);
      return {...result, version};
    }
    return result;
  };
}
