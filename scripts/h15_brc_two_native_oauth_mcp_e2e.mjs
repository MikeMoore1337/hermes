#!/usr/bin/env node
// #372: complete real browser OAuth PKCE -> HTTP MCP -> two real nonroot
// brc-agent processes in distinct disposable Docker filesystem namespaces.
// This runs INSIDE isolated CI only. Never touches owner machines.
import { createHash, randomBytes } from 'node:crypto';

const base = process.env.PUBLIC_URL ?? 'http://localhost:3000';
const user = process.env.BRC_ADMIN_USER ?? 'ci-owner';
const pass = process.env.BRC_ADMIN_PASSWORD;
if (!pass) throw Error('CI_PASSWORD_NOT_PROVIDED');

const must = (ok, label) => {
  if (!ok) throw Error('TWO_NATIVE_MCP_FAILED:' + label);
  console.log(label + '=PASS');
};
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const readJson = async (res) => JSON.parse(await res.text());
const form = (obj) => new URLSearchParams(obj);
const b64 = (data) => data.toString('base64url');

let online = false;
for (let i = 0; i < 65; i++) {
  try {
    const r = await fetch(base + '/health', { signal: AbortSignal.timeout(1200) });
    const health = await r.json();
    if (r.ok && health.devices === 2) { online = true; break; }
  } catch {}
  await pause(250);
}
must(online, 'TWO_NATIVE_WSS_AGENTS_ONLINE');

const prm = await readJson(await fetch(base + '/.well-known/oauth-protected-resource/mcp'));
const meta = await readJson(await fetch(base + '/.well-known/oauth-authorization-server'));
must(prm.resource === base + '/mcp' && !!meta.authorization_endpoint &&
     !!meta.registration_endpoint && !!meta.token_endpoint,
     'TWO_NATIVE_OAUTH_DISCOVERY');
const redirectUri = 'https://hermes-ci.invalid/oauth-dummy';
const register = await readJson(await fetch(meta.registration_endpoint, {
  method: 'POST', headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ client_name: 'H15 isolated CI only',
    redirect_uris: [redirectUri],
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'], token_endpoint_auth_method: 'none' }),
}));
must(!!register.client_id, 'TWO_NATIVE_CLIENT_REGISTERED');

const verifier = b64(randomBytes(32));
const challenge = b64(createHash('sha256').update(verifier).digest());
const state = b64(randomBytes(12));
const authUrl = new URL(meta.authorization_endpoint);
for (const [k, v] of Object.entries({
  response_type: 'code', client_id: register.client_id,
  redirect_uri: redirectUri, code_challenge: challenge,
  code_challenge_method: 'S256', state, scope: 'mcp:tools',
  resource: prm.resource,
})) authUrl.searchParams.set(k, v);

const loginPage = await fetch(authUrl, { redirect: 'manual' });
const loginLoc = loginPage.headers.get('location') ?? '';
must(loginPage.status === 302 && loginLoc.startsWith('/auth/login'),
     'TWO_NATIVE_OAUTH_REDIRECT_TO_LOGIN');
const logged = await fetch(base + '/auth/login', {
  method: 'POST', redirect: 'manual',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: form({
    username: user, password: pass,
    returnTo: new URL(loginLoc, base).searchParams.get('returnTo') ?? '',
  }),
});
const cookie = (logged.headers.get('set-cookie') ?? '').split(';')[0];
const consentLoc = logged.headers.get('location') ?? '';
must(logged.status === 302 && cookie.startsWith('brc_session='),
     'TWO_NATIVE_OWNER_LOGIN');
const consentPage = await fetch(new URL(consentLoc, base), { headers: { cookie } });
const html = await consentPage.text();
const pending = html.match(/name="pending" value="([^"]+)"/)?.[1];
must(consentPage.status === 200 && !!pending, 'TWO_NATIVE_OWNER_CONSENT_PAGE');
const consent = await fetch(base + '/auth/consent', {
  method: 'POST', redirect: 'manual',
  headers: { cookie, origin: base, 'content-type': 'application/x-www-form-urlencoded' },
  body: form({ pending, decision: 'allow' }),
});
const callback = new URL(consent.headers.get('location') ?? base);
const code = callback.searchParams.get('code');
must(consent.status === 302 && code && callback.searchParams.get('state') === state,
     'TWO_NATIVE_PKCE_CODE_GRANTED');
const token = await readJson(await fetch(meta.token_endpoint, {
  method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: form({
    grant_type: 'authorization_code', code, code_verifier: verifier,
    client_id: register.client_id, redirect_uri: redirectUri,
    resource: prm.resource,
  }),
}));
must(typeof token.access_token === 'string' && token.access_token.length > 20,
     'TWO_NATIVE_OAUTH_ACCESS_TOKEN');

const headers = {
  'content-type': 'application/json',
  accept: 'application/json, text/event-stream',
  authorization: 'Bearer ' + token.access_token,
};
let rpcId = 0;
async function rpc(method, params) {
  const response = await fetch(base + '/mcp', {
    method: 'POST', headers,
    body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method, params }),
    signal: AbortSignal.timeout(10000),
  });
  const text = await response.text();
  const m = text.match(/^data: (.+)$/m);
  const obj = JSON.parse(m?.[1] ?? text);
  if (!response.ok || obj.error) {
    throw Error('MCP_HTTP_ERROR:' + method + ':' + response.status);
  }
  return obj.result;
}
const init = await rpc('initialize', {
  protocolVersion: '2025-06-18', capabilities: {},
  clientInfo: { name: 'hermes-native-ci', version: '1' },
});
must(init.serverInfo?.name === 'brc', 'TWO_NATIVE_MCP_INITIALIZE');
const t = await rpc('tools/list', {});
const tools = new Set(t.tools.map((x) => x.name));
must(tools.has('read_file') && tools.has('write_file') &&
     tools.has('start_process') && tools.has('list_devices'),
     'TWO_NATIVE_MCP_REAL_FILE_AND_PROCESS_TOOLS');
must(tools.has('get_config') && !tools.has('hermes_inspect_personal_config') && !tools.has('hermes_configure_personal_session') && !tools.has('hermes_configure_personal_idle_timeout') && !tools.has('hermes_configure_personal_result_limit') &&
     !tools.has('send_file_transfer') && tools.has('set_config_value') && tools.has('shutdown') &&
     tools.has('review_device_call') && tools.has('get_recent_tool_calls'),
     'TWO_NATIVE_MCP_RESTRICTED_TOOLSET');
const call = (name, args) => rpc('tools/call', { name, arguments: args });

// #454: REAL authenticated OAuth HTTP MCP discovery/calls, not a direct TS unit call.
// Device names and token are disposable CI fixtures. Git checkouts are never mounted.
must(tools.has('list_workspaces') && tools.has('resolve_workspace'),
     'H15_WORKSPACE_TOOLS_ADVERTISED_OVER_OAUTH_MCP');
const workspaceList = await call('list_workspaces', {});
const workspaceCatalog = JSON.parse(workspaceList.content?.[0]?.text ?? '{}');
must(workspaceList.isError !== true && workspaceCatalog.status === 'catalog' &&
     workspaceCatalog.workspaces?.length === 5 &&
     workspaceCatalog.workspaces.every(w => w.scope === 'sandbox' && w.git_verified === false &&
       w.deviceId === 'ci-native-one' && w.device_status === 'online'),
     'H15_OWNER_SCOPED_WORKSPACE_CATALOG_OVER_OAUTH_MCP');
for (const [alias, expected] of [
  ['YFC-sandbox', 'your-fitness-coach'],
  ['toolkit-sandbox', 'ai-development-toolkit'],
  ['second brain-sandbox', 'second-brain'],
  ['hermes-sandbox', 'hermes'],
  ['fh-sandbox', 'financial-horizon'],
]) {
  const result = await call('resolve_workspace', { project: alias });
  const resolved = JSON.parse(result.content?.[0]?.text ?? '{}');
  must(result.isError !== true && resolved.status === 'resolved' &&
       resolved.workspace === expected && resolved.root === '/workspace/projects/' + expected &&
       resolved.deviceId === 'ci-native-one' && resolved.git_verified === false &&
       resolved.verification_required_before_write === true,
       'H15_OAUTH_MCP_RESOLVE_' + expected.toUpperCase().replaceAll('-', '_'));
}
const noOriginal = await call('resolve_workspace', {project:'fh'});
must(noOriginal.isError === true && JSON.parse(noOriginal.content?.[0]?.text ?? '{}').reason ===
     'personal_device_unavailable_use_explicit_sandbox', 'H15_NO_SILENT_SANDBOX_FALLBACK');
for (const args of [
  { project: '../../host-private' },
  { project: 'YFC', deviceId: 'ci-native-two' },
  { project: '/workspace/projects/hermes' },
  {},
]) {
  const result = await call('resolve_workspace', args);
  const refused = JSON.parse(result.content?.[0]?.text ?? '{}');
  must(result.isError === true && refused.status === 'refused',
       'H15_OAUTH_MCP_WORKSPACE_INVALID_REQUEST_DENIED');
}

const list = await call('list_devices', {});
const discovered = JSON.parse(list.content[0].text).devices;
const ids = new Set(discovered.filter((x) => x.online).map((x) => x.deviceId));
must(ids.size === 2 && ids.has('ci-native-one') && ids.has('ci-native-two'),
     'TWO_NATIVE_REAL_MCP_DISCOVERY');
const implicit = await call('read_file', { path: '/workspace/identity.txt' });
must(implicit.isError === true, 'TWO_NATIVE_AMBIGUOUS_DEVICE_REFUSED');

for (const [id, expected] of [
  ['ci-native-one', 'real-ci-agent-one'],
  ['ci-native-two', 'real-ci-agent-two'],
]) {
  const result = await call('read_file', {
    deviceId: id, path: '/workspace/identity.txt',
  });
  const text = JSON.stringify(result);
  must(result.isError !== true && text.includes(expected),
       'TWO_NATIVE_REAL_FILE_READ_' + id.toUpperCase().replaceAll('-', '_'));
  must(!text.includes(id === 'ci-native-one' ? 'real-ci-agent-two' : 'real-ci-agent-one'),
       'TWO_NATIVE_NO_CROSS_DEVICE_CONTENT_' + id.toUpperCase().replaceAll('-', '_'));
}

const write = await call('write_file', {
  deviceId: 'ci-native-one', path: '/workspace/mcp-owner-proof.txt',
  content: 'owner-approved-ephemeral-mcp-file', mode: 'rewrite',
});
must(write.isError !== true, 'TWO_NATIVE_REAL_FILE_WRITE');
const readBack = await call('read_file', {
  deviceId: 'ci-native-one', path: '/workspace/mcp-owner-proof.txt',
});
must(readBack.isError !== true &&
     JSON.stringify(readBack).includes('owner-approved-ephemeral-mcp-file'),
     'TWO_NATIVE_WRITTEN_FILE_READ_BACK');

// Relay-owned history exposes only bounded metadata, not agent history or file contents.
const history = await call('get_recent_tool_calls', {});
const historyBody = JSON.parse(history.content?.[0]?.text ?? '{}');
must(history.isError !== true && historyBody.status === 'ok' && Array.isArray(historyBody.entries) &&
     !JSON.stringify(historyBody).includes('owner-approved-ephemeral-mcp-file') &&
     historyBody.entries.every(row => !('args_hash' in row) && !('client' in row)),
     'TWO_NATIVE_RELAY_HISTORY_REDACTED');

// Actual OAuth MCP -> relay -> real sandbox agent, with one reserved ID and no replay.
const prepared = await call('prepare_remote_tool_call', {deviceId:'ci-native-one'});
const operation = JSON.parse(prepared.content?.[0]?.text ?? '{}');
must(prepared.isError !== true && operation.state === 'waiting', 'TWO_NATIVE_OPERATION_PREPARED');
const startArgs = {operationId:operation.operationId,tool:'read_file',arguments:{path:'/workspace/identity.txt'}};
const started = await call('start_remote_tool_call', startArgs);
must(started.isError !== true, 'TWO_NATIVE_OPERATION_STARTED');
let completed;
for (let attempt=0; attempt<30; attempt++) {
  const result = await call('get_tool_result', {operationId:operation.operationId});
  const body = JSON.parse(result.content?.[0]?.text ?? '{}');
  if (body.state !== 'running' && body.state !== 'waiting') { completed=body; break; }
  await new Promise(resolve => setTimeout(resolve,100));
}
must(completed?.state === 'success' && completed.result_available === true &&
     JSON.stringify(completed.result).includes('real-ci-agent-one'), 'TWO_NATIVE_OPERATION_RESULT');
const duplicateOperation = await call('start_remote_tool_call', startArgs);
must(duplicateOperation.isError === true &&
     JSON.parse(duplicateOperation.content?.[0]?.text ?? '{}').reason === 'operation_already_started_or_finished_do_not_retry',
     'TWO_NATIVE_OPERATION_NO_REPLAY');

const deniedPath = await call('write_file', {
  deviceId: 'ci-native-two', path: '/opt/brc/package.json',
  content: 'unauthorized', mode: 'rewrite',
});
must(deniedPath.isError === true, 'TWO_NATIVE_SOURCE_WRITE_DENIED_BY_KERNEL');
const deniedRead = await call('read_file', {
  deviceId: 'ci-native-two', path: '/root/.ssh/id_ed25519',
});
must(deniedRead.isError === true, 'TWO_NATIVE_HOST_PRIVATE_KEY_UNAVAILABLE');

const terminal = await call('start_process', {
  deviceId: 'ci-native-two', command: 'echo hermes-two-native-ci-shell',
  timeout_ms: 10000,
});
must(terminal.isError !== true &&
     JSON.stringify(terminal).includes('hermes-two-native-ci-shell'),
     'TWO_NATIVE_REAL_SHELL_ECHO');

const disallowed = await call('get_config', { deviceId: 'ci-native-one' });
must(disallowed.isError === true, 'TWO_NATIVE_DIRECT_CONFIG_ACCESS_DENIED');

// The synthetic admin can pause exactly one device while the other
// remains available. Validate through the same MCP HTTP client.
async function reviewDisconnect(expectedApproval, expectedGrant) {
  const reply=await call('review_device_call',{operation:'shutdown',deviceId:'ci-native-two'});
  const body=JSON.parse(reply.content?.[0]?.text ?? '{}');
  must(reply.isError !== true && body.status==='ok' && body.operation==='shutdown' &&
       body.deviceId==='ci-native-two' && body.scope==='new_remote_calls_to_this_device' &&
       body.approval===expectedApproval && body.grant_state===expectedGrant && body.changed_by_tool===false,
       'TWO_NATIVE_DEVICE_REVIEW_GRANT_MISMATCH');
}
await reviewDisconnect('owner_pause_required','active');
const claimedApproval=await call('review_device_call',{operation:'shutdown',deviceId:'ci-native-two',approved:true});
must(claimedApproval.isError === true, 'TWO_NATIVE_DEVICE_REVIEW_REFUSES_CLAIMED_APPROVAL');
const shutdownBefore = await call('shutdown', {deviceId:'ci-native-two'});
const beforeBody = JSON.parse(shutdownBefore.content?.[0]?.text ?? '{}');
must(shutdownBefore.isError === true && beforeBody.status === 'owner_action_required' &&
     beforeBody.changed_by_tool === false && beforeBody.approval === 'not_observed',
     'TWO_NATIVE_SHUTDOWN_REQUIRES_OWNER_ACTION');
const paused = await fetch(base + '/admin/device', {
  method: 'POST', redirect: 'manual',
  headers: { cookie, origin: base, 'content-type': 'application/x-www-form-urlencoded' },
  body: form({ device_id: 'ci-native-two', action: 'pause' }),
});
must(paused.status === 302, 'TWO_NATIVE_OWNER_PAUSE_APPLIED');
await reviewDisconnect('paused_grant_observed','paused');
let shutdownAfter,afterBody;
const disconnectDeadline=Date.now()+10000;
do {
  shutdownAfter=await call('shutdown',{deviceId:'ci-native-two'});
  afterBody=JSON.parse(shutdownAfter.content?.[0]?.text ?? '{}');
  if (afterBody.status==='access_disabled') break;
  must(shutdownAfter.isError === true && afterBody.status==='disconnect_unconfirmed',
    'TWO_NATIVE_SHUTDOWN_UNEXPECTED_STATE');
  await new Promise(resolve=>setTimeout(resolve,100));
} while (Date.now()<disconnectDeadline);
must(shutdownAfter.isError !== true && afterBody.status === 'access_disabled' &&
     afterBody.grant_state === 'paused' && afterBody.changed_by_tool === false &&
     ['no_live_socket_observed','socket_closed_observed'].includes(afterBody.transport) &&
     afterBody.host_power === 'unchanged' && afterBody.in_flight_calls === 'may_continue',
     'TWO_NATIVE_SHUTDOWN_OWNER_PAUSE_OBSERVED');
const pauseResult = await call('read_file', {
  deviceId: 'ci-native-two', path: '/workspace/identity.txt',
});
must(pauseResult.isError === true, 'TWO_NATIVE_PAUSED_DEVICE_REFUSED');
const unaffected = await call('read_file', {
  deviceId: 'ci-native-one', path: '/workspace/identity.txt',
});
must(unaffected.isError !== true && JSON.stringify(unaffected).includes('real-ci-agent-one'),
     'TWO_NATIVE_OTHER_DEVICE_UNAFFECTED');

// Pausing the unrelated VPS agent must not alter the selected Windows workspace.
const stillOnline = await call('resolve_workspace', { project: 'YFC-sandbox' });
must(stillOnline.isError !== true &&
     JSON.parse(stillOnline.content?.[0]?.text ?? '{}').deviceId === 'ci-native-one',
     'H15_OWNER_WORKSPACE_UNRELATED_DEVICE_PAUSE_UNAFFECTED');
const resumed = await fetch(base + '/admin/device', {
  method:'POST', redirect:'manual',
  headers:{cookie,origin:base,'content-type':'application/x-www-form-urlencoded'},
  body:form({device_id:'ci-native-two',action:'resume'}),
});
must(resumed.status === 302, 'TWO_NATIVE_OWNER_RESUME_APPLIED');
await reviewDisconnect('owner_pause_required','active');
let returned=false;
const reconnectDeadline=Date.now()+15000;
do {
  const devices=JSON.parse((await call('list_devices',{})).content?.[0]?.text ?? '{}').devices ?? [];
  returned=devices.some(device=>device.deviceId==='ci-native-two' && device.online===true);
  if (!returned) await new Promise(resolve=>setTimeout(resolve,200));
} while (!returned && Date.now()<reconnectDeadline);
must(returned,'TWO_NATIVE_DEVICE_RECONNECT_AFTER_RESUME');
const resumedRead = await call('read_file',{deviceId:'ci-native-two',path:'/workspace/identity.txt'});
must(resumedRead.isError !== true && JSON.stringify(resumedRead).includes('real-ci-agent-two'),
     'TWO_NATIVE_DEVICE_RECOVERED_AFTER_RESUME');
const shutdownResumed = await call('shutdown',{deviceId:'ci-native-two'});
must(shutdownResumed.isError === true &&
     JSON.parse(shutdownResumed.content?.[0]?.text ?? '{}').status === 'owner_action_required',
     'TWO_NATIVE_SHUTDOWN_STATE_RECHECKED_AFTER_RESUME');

const malformedToken = await fetch(base + '/mcp', {
  method: 'POST',
  headers: { ...headers, authorization: 'Bearer denied-fixture' },
  body: JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'tools/list', params: {} }),
});
must(malformedToken.status === 401, 'TWO_NATIVE_WRONG_OAUTH_TOKEN_REFUSED');
// Pause the actual project device. The relay must refuse workspace resolution.
const pauseWindows = await fetch(base + '/admin/device', {
  method: 'POST', redirect: 'manual',
  headers: { cookie, origin: base, 'content-type': 'application/x-www-form-urlencoded' },
  body: form({ device_id: 'ci-native-one', action: 'pause' }),
});
must(pauseWindows.status === 302, 'H15_WORKSPACE_DEVICE_OWNER_PAUSE_APPLIED');
const stoppedWorkspace = await call('resolve_workspace', { project: 'YFC-sandbox' });
must(stoppedWorkspace.isError === true &&
     JSON.parse(stoppedWorkspace.content?.[0]?.text ?? '{}').reason === 'owner_device_unavailable',
     'H15_WORKSPACE_PAUSED_OWNER_DEVICE_REFUSED');
console.log('H15_OAUTH_MCP_WORKSPACE_ROUTING_E2E=PASS');

console.log('HERMES_BRC_TWO_REAL_NATIVE_AGENTS_OAUTH_MCP_E2E=PASS');
