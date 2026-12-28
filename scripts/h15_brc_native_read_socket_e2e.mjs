#!/usr/bin/env node
// #454: disposable REAL relay WebSocket + synthetic native reader. Never uses D:\\,
// owner tokens, public ports or Windows processes. Run from pinned built BRC checkout.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';

const cwd = process.cwd();
const requireRelay = createRequire(path.join(cwd, 'packages/relay/package.json'));
const WebSocket = requireRelay('ws');
const { buildRelay } = await import(pathToFileURL(path.join(cwd, 'packages/relay/dist/app.js')).href);
const { invokeTool } = await import(pathToFileURL(path.join(cwd, 'packages/relay/dist/mcp/invoke.js')).href);
const { NATIVE_TOOLS, invokeOwnerNativeRead } =
  await import(pathToFileURL(path.join(cwd, 'packages/relay/dist/mcp/hermes-native-read.js')).href);

const { pinnedToolCatalog } = await import(pathToFileURL(path.join(cwd, 'packages/relay/dist/mcp/hermes-tool-catalog.js')).href);

const DEVICE_NAME = 'H15 Windows native read-only';
// The relay now pins the exact existing Win32 device ID. This disposable
// test uses an isolated local SQLite store and ephemeral loopback socket.
const DEVICE_ID = 'h454-win-01335a1f6e6705b4';
const tmp = mkdtempSync(path.join(tmpdir(), 'h454-native-wss-ci-'));
const secret = () => randomBytes(32).toString('hex');
const assert = (predicate, label) => {
  if (!predicate) throw new Error('NATIVE_RELAY_CONTRACT_FAILED:' + label);
  console.log(label + '=PASS');
};
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const until = async predicate => {
  for (let i = 0; i < 60; i++) {
    if (predicate()) return true;
    await pause(50);
  }
  return false;
};

const relay = buildRelay({
  port: 0, host: '127.0.0.1', publicUrl: 'http://127.0.0.1',
  trustProxy: false, dbFile: path.join(tmp, 'state.sqlite'),
  sessionSecret: secret(), adminUser: 'native-ci-owner', adminPassword: secret(),
  relayVersion: 'ci-only',
}, () => {});
let socket;
let calls = 0;
let corrupt = false;
let busy = false;
try {
  await new Promise((resolve, reject) => {
    relay.http.once('error', reject);
    relay.http.listen(0, '127.0.0.1', resolve);
  });
  const address = relay.http.address();
  if (!address || typeof address === 'string') throw new Error('NO_EPHEMERAL_PORT');
  const owner = relay.store.getUserByName('native-ci-owner');
  if (!owner) throw new Error('NO_OWNER');
  const token = relay.store.issueDeviceToken(DEVICE_ID, owner.id, DEVICE_NAME, 'win32');
  const ctx = { userId: owner.id, clientId: 'ci-chatgpt-synthetic' };
  const args = { project: 'hermes', relative: 'README.md' };
  const payload = (tool) => {
    const operation = tool === 'native_file_read' ? 'read' : 'stat';
    const data = Buffer.from('abc');
    const obj = { status: 'ok', ...args, action: operation, kind: 'file', size_bytes: data.length };
    if (operation === 'read') Object.assign(obj, {
      encoding: 'base64', data: data.toString('base64'),
      sha256: corrupt ? '0'.repeat(64) : createHash('sha256').update(data).digest('hex'),
    });
    return obj;
  };
  const beforePairing = await invokeOwnerNativeRead(relay.hub, relay.store, ctx, 'native_file_stat', args);
  assert(beforePairing.isError === true, 'NATIVE_PREPAIR_DISPATCH_DENIED');
  socket = new WebSocket('ws://127.0.0.1:' + address.port + '/ws', {
    headers: { Authorization: 'Bearer ' + token },
  });
  socket.on('error', () => {});
  socket.on('message', raw => {
    const msg = JSON.parse(String(raw));
    if (msg.type !== 'call') return;
    calls++;
    socket.send(JSON.stringify({
      type: 'result', id: msg.id,
      result: busy
        ? { isError: true, content: [{ type: 'text', text: '{"status":"refused","reason":"native_file_busy","message":"File is in use; retry after the other program closes it."}' }] }
        : { isError: false, content: [{ type: 'text', text: JSON.stringify(payload(msg.tool)) }] },
    }));
  });
  await once(socket, 'open');
  assert(NATIVE_TOOLS.map(t => t.name).join(',') === 'native_file_stat,native_file_read,native_file_list',
    'NATIVE_TWO_TOOLS_ONLY');
  socket.send(JSON.stringify({
    type: 'hello', protocol: 1,
    device: { deviceId: DEVICE_ID, name: DEVICE_NAME, platform: 'win32',
      arch: 'x64', hostname: 'native-ci-fixture', agentVersion: 'ci-only', coreVersion: 'ci-only' },
    tools: NATIVE_TOOLS,
  }));
  assert(await until(() => !!relay.hub.get(DEVICE_ID)), 'NATIVE_WSS_OWNER_PAIRED');
  assert(!pinnedToolCatalog().some(t => t.name === 'native_file_read' || t.name === 'native_file_stat'),
    'NATIVE_GENERIC_CATALOG_NO_DUPLICATES');
  const ok = await invokeOwnerNativeRead(relay.hub, relay.store, ctx, 'native_file_read', args);
  assert(ok.isError === false && JSON.parse(ok.content[0].text).data === 'YWJj' && calls === 1,
    'NATIVE_WSS_RELAY_READ_AND_DIGEST_PASS');
  const stat = await invokeOwnerNativeRead(relay.hub, relay.store, ctx, 'native_file_stat', args);
  assert(stat.isError === false && JSON.parse(stat.content[0].text).action === 'stat' && calls === 2,
    'NATIVE_WSS_RELAY_STAT_PASS');
  for (const bad of [
    { project: 'hermes', relative: '..\\README.md' },
    { project: 'hermes', relative: 'vault\\secrets.md' },
    { project: 'hermes', relative: 'credentials.json' },
    { project: 'hermes', relative: 'src\\secrets.yaml' },
    { project: 'hermes', relative: '.tokens.json' },
    { project: 'hermes', relative: 'README.md', deviceId: DEVICE_ID },
    { project: 'unknown', relative: 'README.md' },
  ]) {
    const out = await invokeOwnerNativeRead(relay.hub, relay.store, ctx, 'native_file_read', bad);
    assert(out.isError === true, 'NATIVE_INVALID_ARGS_DENIED');
  }
  assert(calls === 2, 'NATIVE_INVALID_ARGS_NO_HOST_DISPATCH');
  const other = await invokeOwnerNativeRead(relay.hub, relay.store,
    { userId: 'wrong-owner', clientId: 'ci-codex-synthetic' }, 'native_file_read', args);
  assert(other.isError === true && calls === 2, 'NATIVE_FOREIGN_OWNER_DENIED');
  corrupt = true;
  const forged = await invokeOwnerNativeRead(relay.hub, relay.store, ctx, 'native_file_read', args);
  assert(forged.isError === true, 'NATIVE_FORGED_HASH_DENIED');
  corrupt = false;
  busy = true;
  const busyRead = await invokeOwnerNativeRead(relay.hub, relay.store, ctx, 'native_file_read', args);
  assert(busyRead.isError === true && JSON.parse(busyRead.content[0].text).reason === 'native_file_busy',
    'NATIVE_BUSY_RELAYED_AS_ERROR');
  busy = false;
  const command = await invokeTool(relay.hub, relay.store, ctx, 'start_process',
    { deviceId: DEVICE_ID, command: 'not-executed' });
  assert(command.ok === false && command.status === 403
    && command.message === 'HERMES_NATIVE_GENERIC_TOOL_DENIED', 'NATIVE_GENERIC_PROCESS_DENIED');
  const liveNative = relay.hub.get(DEVICE_ID);
  assert(!!liveNative, 'NATIVE_RUNTIME_DEVICE_PRESENT');
  for (const name of ['read_file', 'write_file', 'start_process']) {
    liveNative.tools.push({name, description:'synthetic forged tool',
      inputSchema:{type:'object',properties:{},additionalProperties:true}});
    const before = calls;
    const forgedTool = await invokeTool(relay.hub, relay.store, ctx, name,
      {deviceId:DEVICE_ID, path:'synthetic', command:'synthetic-never-execute'});
    assert(forgedTool.ok === false && forgedTool.status === 403
      && forgedTool.message === 'HERMES_NATIVE_GENERIC_TOOL_DENIED' && calls === before,
      'NATIVE_FORGED_GENERIC_' + name.toUpperCase() + '_DENIED');
    liveNative.tools.pop();
  }
  const beforePaused = calls;
  relay.store.setDevicePaused(DEVICE_ID, true);
  const paused = await invokeOwnerNativeRead(relay.hub, relay.store, ctx, 'native_file_read', args);
  assert(paused.isError === true && calls === beforePaused, 'NATIVE_PAUSED_DENIED');
  relay.store.setDevicePaused(DEVICE_ID, false);
  // Rotate the credential without closing the old socket first.
  // Native reads must fail BEFORE a remote call is dispatched.
  const beforeRekey = calls;
  relay.store.issueDeviceToken(DEVICE_ID, owner.id, DEVICE_NAME, 'win32');
  const rekeyed = await invokeOwnerNativeRead(relay.hub, relay.store, ctx, 'native_file_read', args);
  assert(rekeyed.isError === true && calls === beforeRekey,
    'NATIVE_REVOKED_SOCKET_HASH_DENIED');
  socket.close(1000);
  assert(await until(() => !relay.hub.get(DEVICE_ID)), 'NATIVE_DISCONNECT_OBSERVED');
  const offline = await invokeOwnerNativeRead(relay.hub, relay.store, ctx, 'native_file_stat', args);
  assert(offline.isError === true, 'NATIVE_OFFLINE_DENIED');
  await scmLifecycle(owner, address.port);
  console.log('H454_NATIVE_READ_RELAY_SYNTHETIC_SOCKET_E2E=PASS');
} finally {
  if (socket) {
    try { socket.terminate(); } catch {}
  }
  await relay.close();
  rmSync(tmp, { recursive: true, force: true });
}

// #371 / #853: exercise the compiled SCM route with the real relay, SQLite
// store and loopback WebSockets. The peer only returns synthetic file stats.
// Never read host state or start the Windows service from this test.
async function scmLifecycle(owner, port) {
  const { invokeOwnerNativeThreeRead, NATIVE_THREE_TOOLS } = await import(
    pathToFileURL(path.join(cwd, 'packages/relay/dist/mcp/hermes-native-three-read.js')).href);
  const deviceId = 'h454-win-scm-' + randomBytes(16).toString('hex');
  const name = 'H454 Windows SCM read-only', platform = 'win32';
  const base = '127.0.0.1:' + port;
  const ctx = { userId: owner.id, clientId: 'scm-loopback' };
  const input = { host: 'windows-scm', project: 'financial-horizon', relative: 'README.md' };
  const run = (principal = ctx) => invokeOwnerNativeThreeRead(
    relay.hub, relay.store, principal, 'native_file_stat', input);
  const denied = r => r.isError === true &&
    JSON.parse(r.content[0].text).reason === 'native_host_read_denied';
  const correct = (r, size) => r.isError === false &&
    JSON.parse(r.content[0].text).size_bytes === size;
  const sockets = new Set(), received = [];
  const send = (ws, id, size) => ws.send(JSON.stringify({
    type: 'result', id, result: {isError: false, content: [{type: 'text',
      text: JSON.stringify({status: 'ok', project: input.project, relative: input.relative,
        action: 'stat', kind: 'file', size_bytes: size})}]},
  }));
  function peer(token) {
    const ws = new WebSocket('ws://' + base + '/ws', {
      headers: { Authorization: 'Bearer ' + token }, handshakeTimeout: 3000,
    });
    sockets.add(ws);
    ws.on('error', () => {});
    ws.on('message', data => {
      const msg = JSON.parse(String(data));
      if (msg.type === 'call') received.push({ws, id: msg.id, tool: msg.tool});
    });
    return ws;
  }
  async function connect(token) {
    const ws = peer(token);
    await once(ws, 'open');
    ws.send(JSON.stringify({type: 'hello', protocol: 1,
      device: {deviceId, name, platform, arch: 'x64', hostname: 'disposable',
        agentVersion: 'test', coreVersion: 'test'}, tools: NATIVE_THREE_TOOLS}));
    const hash = relay.store.getDevice(deviceId).token_hash;
    if (!await until(() => relay.hub.get(deviceId)?.socket.hermesAuthTokenHash === hash))
      throw Error('SCM_BIND_TIMEOUT');
    return ws;
  }
  // An unrelated transport failure must not pass a credential denial test.
  async function rejected(token) {
    const ws = peer(token);
    const status = await new Promise(resolve => {
      ws.once('unexpected-response', (req, res) => {
        res.resume();
        req.destroy();
        resolve(res.statusCode);
      });
      ws.once('open', () => resolve(101));
      ws.once('error', () => resolve(0));
    });
    ws.terminate();
    return status === 401;
  }
  async function pending(ws) {
    const at = received.length;
    const result = run();
    if (!await until(() => received.length > at) || received.length !== at + 1 ||
        received[at].ws !== ws || typeof received[at].id !== 'string' ||
        !received[at].id || received[at].tool !== 'native_file_stat')
      throw Error('SCM_UNEXPECTED_DISPATCH');
    return {id: received[at].id, result};
  }
  async function positive(ws, size) {
    const call = await pending(ws);
    send(ws, call.id, size);
    assert(correct(await call.result, size), 'SCM_AUTHORIZED_STAT');
  }
  try {
    const code = relay.store.createDeviceCode(name, 60000);
    relay.store.approveDeviceCode(code.device_code, owner.id, deviceId);
    const poll = () => fetch('http://' + base + '/device/poll', {
      method: 'POST', headers: {'content-type': 'application/json'},
      body: JSON.stringify({device_code: code.device_code, name, platform}),
      signal: AbortSignal.timeout(3500), redirect: 'error',
    });
    const first = await poll();
    const grant = await first.json();
    assert(first.status === 200 && grant.device_id === deviceId &&
      grant.token_type === 'bearer' && grant.device_token?.startsWith('brc_dev_'),
      'SCM_OWNER_BOUND_PAIRING');
    const replay = await poll();
    await replay.arrayBuffer();
    assert(replay.status >= 400 && replay.status < 500, 'SCM_PAIR_CODE_SINGLE_USE');
    const old = await connect(grant.device_token);
    await positive(old, 11);
    relay.store.setDevicePaused(deviceId, true);
    assert(denied(await run()) && received.length === 1, 'SCM_PAUSED_NO_DISPATCH');
    relay.store.setDevicePaused(deviceId, false);
    const other = relay.store.upsertUser('other-test-owner', secret());
    assert(denied(await run({...ctx, userId: other.id})) && received.length === 1,
      'SCM_OTHER_OWNER_NO_DISPATCH');
    const before = await pending(old);
    // Rotate in this private store, not through /device/poll, which must
    // never overwrite an existing native device. Leave its socket open.
    const token = relay.store.issueDeviceToken(deviceId, owner.id, name, platform);
    send(old, before.id, 12);
    assert(denied(await before.result) && denied(await run()) && received.length === 2,
      'SCM_REKEY_DISCARDS_PENDING_AND_BLOCKS_NEXT');
    assert(await rejected(grant.device_token), 'SCM_OLD_CREDENTIAL_REJECTED');
    const fresh = await connect(token);
    await positive(fresh, 13);
    const lost = await pending(fresh);
    fresh.terminate();
    assert(denied(await lost.result) && await until(() => !relay.hub.get(deviceId)),
      'SCM_LOST_REPLY_DENIED');
    const back = await connect(token);
    const next = await pending(back);
    assert(received.length === 5 && new Set(received.map(x => x.id)).size === 5,
      'SCM_NO_REDISPATCH_ON_RECONNECT');
    // FIFO frames on the same connection: a stale response cannot complete
    // the new request. Distinct file sizes make the oracle unambiguous.
    send(back, lost.id, 14);
    send(back, next.id, 15);
    assert(correct(await next.result, 15), 'SCM_LATE_REPLY_IGNORED');
    const last = await pending(back);
    relay.store.deleteDevice(deviceId);
    send(back, last.id, 16);
    assert(denied(await last.result) && denied(await run()) && received.length === 6,
      'SCM_REVOKE_DISCARDS_PENDING_AND_BLOCKS_NEXT');
    assert(await rejected(token), 'SCM_REVOKED_CREDENTIAL_REJECTED');
    assert(!relay.store.getDevice(deviceId) && received.length === 6,
      'SCM_NO_DEVICE_RESURRECTION');
  } finally {
    for (const ws of sockets) if (ws.readyState !== WebSocket.CLOSED) ws.terminate();
  }
}
