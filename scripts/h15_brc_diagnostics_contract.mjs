// #1134. Real compiled relay, isolated SQLite and synthetic owner. No external targets.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const dist = resolve(process.argv[2]);
const { buildRelay } = await import(pathToFileURL(join(dist, 'app.js')));
const { SqliteStore, sha256 } = await import(pathToFileURL(join(dist, 'store/sqlite.js')));
const scope = 'hermes:diagnostics:read', name = 'hermes_diagnostics';
const random = () => randomBytes(32).toString('base64url');
const temp = mkdtempSync(join(tmpdir(), 'h1134-'));
const endpoint = join(temp, 'relay.sock');
const issuer = 'https://relay.example.invalid';
const cfg = {publicUrl: issuer, host: '127.0.0.1', port: 0, trustProxy: false, dbFile: join(temp, 'relay.sqlite'),
  sessionSecret: random(), adminUser: 'test-owner', adminPassword: random(), relayVersion: '1.0.0'};
const seed = new SqliteStore(cfg.dbFile);
const owner = seed.upsertUser(cfg.adminUser, cfg.adminPassword).id;
const resource = issuer + '/mcp';
const clientIds = {};
const redirect = 'https://client.example.invalid/callback';
for (const client of ['chatgpt', 'codex', 'other']) {
  const id = 'cl_' + randomBytes(16).toString('base64url');
  clientIds[client] = id;
  const metadata = {client_id: id, client_name: 'identical', token_endpoint_auth_method: 'none',
    redirect_uris: [redirect + '/first', redirect], grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code']};
  seed.insertClient({client_id: id, client_secret: null, metadata: JSON.stringify(metadata), created_at: Date.now()});
}
seed.close();
const pins = {HERMES_DIAGNOSTICS_GRANTS_FROM: String(Math.floor(Date.now()/1000)),
  HERMES_DIAGNOSTICS_OWNER_SHA256: sha256(owner),
  HERMES_DIAGNOSTICS_CHATGPT_SHA256: sha256(clientIds.chatgpt), HERMES_DIAGNOSTICS_CODEX_SHA256: sha256(clientIds.codex)};
for (const key of Object.keys(pins)) delete process.env[key];

let relay, base, expected, beforeReply, scenario = 'healthy', mode = 'ok';
let frames = 0, expectedClient = 'chatgpt';
const original = net.createConnection;
// Redirect only the constant socket inode in this test process. No test path setting in the relay.
net.createConnection = function (opts, ...args) {
  if (opts?.path === '/run/hermes-diagnostics.sock') {
    // Windows pipes cannot half-close. CI on Linux uses the real Unix socket protocol.
    const target = process.platform === 'win32' ? {host:'127.0.0.1', port:bridge.address().port} : {path:endpoint};
    return original(target, ...args);
  }
  return original(opts, ...args);
};
syncBuiltinESMExports();
const bridge = net.createServer({allowHalfOpen: true}, socket => {
  let line = '';
  socket.on('data', data => { line += data; });
  socket.on('error', () => socket.destroy());
  socket.on('end', async () => {
    frames++;
    assert.match(line, /^(chatgpt|codex) [0-9a-f]{64} hermes:diagnostics:read [0-9]{10} (call|list)\n$/);
    assert.equal(line.split(' ')[0], expectedClient);
    if (mode === 'malformed') return socket.end('private-error');
    if (mode === 'large') return socket.end('x'.repeat(65537));
    const fixture = JSON.parse(execFileSync('python3', ['-B', '-m', 'tests.test_diagnostic_socket',
      scenario, sha256(owner)], {cwd: new URL('../', import.meta.url), input: line, timeout: 5000}));
    expected = fixture.expected;
    if (beforeReply) await beforeReply();
    socket.end(JSON.stringify(fixture.reply));
  });
});
async function start() {
  relay = buildRelay(cfg, () => {});
  relay.http.listen(0, '127.0.0.1');
  await once(relay.http, 'listening');
  base = 'http://127.0.0.1:' + relay.http.address().port;
  return (await (await fetch(base + '/.well-known/oauth-protected-resource/mcp')).json()).scopes_supported;
}
function post(path, data, cookie) {
  return fetch(base + path, {redirect: 'manual', method: 'POST', headers: {origin: issuer, ...(cookie ? {cookie} : {})},
    body: new URLSearchParams(data)});
}
async function grant(client) {
  const client_id = clientIds[client], verifier = random();
  const login = await post('/auth/login', {username: cfg.adminUser, password: cfg.adminPassword});
  const cookie = login.headers.get('set-cookie').split(';')[0];
  const query = new URLSearchParams({response_type: 'code', client_id, redirect_uri: redirect, scope, resource,
    code_challenge_method: 'S256', code_challenge: createHash('sha256').update(verifier).digest('base64url')});
  const consent = await fetch(base + '/authorize?' + query, {redirect: 'manual', headers: {cookie}});
  const html = await consent.text();
  assert.equal(consent.status, 200);
  assert(html.includes('read-only access') && html.includes(redirect + '</code>') && !html.includes('control your paired'));
  const pending = html.match(/name="pending" value="([^"]+)"/)[1];
  const approved = await post('/auth/consent', {decision: 'allow', pending}, cookie);
  const code = new URL(approved.headers.get('location')).searchParams.get('code');
  const exchange = await post('/token', {grant_type: 'authorization_code', code, client_id,
    code_verifier: verifier, redirect_uri: redirect, resource});
  assert.equal(exchange.status, 200);
  const tokens = await exchange.json();
  assert.equal(tokens.scope, scope);
  return tokens;
}
function token(overrides = {}) {
  const raw = 'brc_at_' + random();
  relay.store.insertToken({token_hash: sha256(raw), kind: 'access', client_id: clientIds.chatgpt,
    user_id: owner, scopes: scope, resource, expires_at: Date.now()+60000, created_at: Date.now(), revoked: 0, ...overrides});
  return raw;
}
const call = {jsonrpc:'2.0', id:41, method:'tools/call', params:{name, arguments:{}}};
const list = {jsonrpc:'2.0', id:42, method:'tools/list'};
async function rpc(access, request) {
  const response = await fetch(base + '/mcp', {method:'POST', headers:{'content-type':'application/json',
    accept:'application/json, text/event-stream', ...(access ? {authorization:'Bearer ' + access} : {})},
    body:typeof request === 'string' ? request : JSON.stringify(request)});
  const text = await response.text();
  assert(!text.includes('private-error') && !text.includes(endpoint) && (!access || !text.includes(access)));
  const line = text.split('\n').find(row => row.startsWith('data: '));
  return {status: response.status, ...(line ? JSON.parse(line.slice(6)) : {})};
}
async function denied(access, body = call) {
  const count = frames;
  const reply = await rpc(access, body);
  assert([400,401,403].includes(reply.status) || reply.error || reply.result?.isError);
  assert(!reply.result?.structuredContent);
  assert.equal(frames, count);
}

try {
  if (process.platform === 'win32') bridge.listen(0, '127.0.0.1');
  else bridge.listen(endpoint);
  await once(bridge, 'listening');
  assert.deepEqual(await start(), ['mcp:tools']);
  await denied(token());
  await relay.close();
  Object.assign(process.env, pins);
  assert.deepEqual(await start(), ['mcp:tools', scope]);
  const sessions = {};
  for (const client of ['chatgpt','codex']) {
    expectedClient = client;
    sessions[client] = await grant(client);
    const access = sessions[client].access_token;
    const tools = (await rpc(access, list)).result.tools;
    assert.deepEqual(tools.map(t => t.name), [name]);
    assert.equal(tools[0].annotations.readOnlyHint, true);
    for (scenario of ['healthy','pr_failed','unexpected_agent','expired_commander','switch_pending','low_space','recovered']) {
      const reply = await rpc(access, call);
      assert.equal(reply.id, call.id);
      assert.equal(reply.result.isError, false);
      assert.deepEqual(reply.result.structuredContent, expected);
      assert.deepEqual(JSON.parse(reply.result.content[0].text), expected);
    }
    await denied(access, {...call, params:{name:'list_devices'}});
    await denied(access, {...call, params:{name, arguments:{path:'/tmp'}}});
    await denied(access, {...call, params:{name, owner:71}});
    await denied(access, [call]);
    await denied(access, JSON.stringify(call).replace('"arguments":{}','"argu\\u006dents":{"deviceId":1},"arguments":{}'));
    await denied(access, {...call, params:{name, arguments:{value:'x'.repeat(8192)}}});
  }
  expectedClient = 'chatgpt';
  for (const bad of [null, random(), token({client_id:clientIds.other}), token({user_id:'foreign'}),
    token({scopes:scope+' mcp:tools'}), token({resource:issuer+'/other'}), token({resource:null}),
    token({created_at:Date.now()-3600000}), token({expires_at:Date.now()-1}), token({revoked:1})]) await denied(bad);
  const ordinary = token({scopes:'mcp:tools'});
  for (const key of [ordinary, relay.store.createApiKey(owner, 'synthetic').raw]) {
    const tools = (await rpc(key, list)).result.tools;
    assert(tools.some(t => t.name === 'list_devices') && !tools.some(t => t.name === name));
    await denied(key);
  }
  const client_id = clientIds.chatgpt;
  const refresh = sessions.chatgpt.refresh_token;
  const rotated = await post('/token', {grant_type:'refresh_token', client_id, refresh_token:refresh, resource});
  assert.equal(rotated.status, 200);
  assert(!relay.store.getToken(refresh, 'refresh'));
  sessions.chatgpt = await rotated.json();
  const access = sessions.chatgpt.access_token;
  assert.equal((await rpc(access, call)).result.isError, false);
  process.env.HERMES_DIAGNOSTICS_OWNER_SHA256 = sha256('foreign');
  await denied(access);
  Object.assign(process.env, pins);
  for (mode of ['large','malformed']) assert.equal((await rpc(access, call)).result.isError, true);
  mode = 'ok';
  beforeReply = async () => {
    const revoked = await post('/revoke', {client_id, token:sessions.chatgpt.refresh_token});
    assert.equal(revoked.status, 200);
  };
  assert.equal((await rpc(access, call)).result.isError, true);
  beforeReply = null;
  await denied(access);
  assert.equal((await post('/token', {client_id, grant_type:'refresh_token', refresh_token:sessions.chatgpt.refresh_token})).status,400);
  assert(relay.store.getToken(ordinary,'access'));
  expectedClient = 'codex';
  assert.equal((await rpc(sessions.codex.access_token, call)).result.isError, false);
  await post('/revoke', {client_id:clientIds.codex, token:sessions.codex.access_token});
  assert(!relay.store.getToken(sessions.codex.refresh_token,'refresh'));
  assert.equal(relay.store.listDevices(owner).length,0);
  console.log('H1134_RELAY_PASS oauth=2 comparisons=14 revocation=both activation=no');
} finally {
  net.createConnection = original;
  syncBuiltinESMExports();
  await relay?.close();
  bridge.close();
  rmSync(temp, {recursive:true, force:true});
}
