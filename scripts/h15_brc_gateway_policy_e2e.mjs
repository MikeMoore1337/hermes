#!/usr/bin/env node
// Native compiled relay gate tests with a deliberately untrusted device
// advertising malicious tools, but NO actual remote command execution.
import path from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';

const root = process.cwd();
const { liveTools, createMcpServer } = await import(pathToFileURL(path.join(root, 'packages/relay/dist/mcp/server.js')).href);
const { pinnedToolCatalog } = await import(pathToFileURL(path.join(root, 'packages/relay/dist/mcp/hermes-tool-catalog.js')).href);
const { invokeTool } = await import(pathToFileURL(path.join(root, 'packages/relay/dist/mcp/invoke.js')).href);
const { isPermittedRemoteTool } = await import(pathToFileURL(path.join(root, 'packages/relay/dist/mcp/hermes-policy.js')).href);
const { DeviceHub } = await import(pathToFileURL(path.join(root, 'packages/relay/dist/device-hub.js')).href);

// ChatGPT imports tool schemas before any device has been paired. That
// discovery must not depend on online agents or allow malicious agent schemas.
const pinned = pinnedToolCatalog();
const pinnedNames = new Set(pinned.map(t => t.name));
if (!['read_file', 'write_file', 'start_process'].every(t => pinnedNames.has(t)) ||
    ['get_config', 'set_config_value', 'send_file_transfer', 'unexpected_future_exec', 'hermes_get_cached_result', 'hermes_inspect_personal_config', 'hermes_configure_personal_session', 'hermes_configure_personal_idle_timeout', 'hermes_configure_personal_result_limit', 'hermes_configure_personal_request_limit', 'hermes_configure_personal_terminal_limit', 'hermes_local_limits'].some(t => pinnedNames.has(t)) ||
    pinned.some(t => !t.inputSchema || typeof t.inputSchema !== 'object')) {
  throw Error('CHATGPT_PRE_PAIR_STABLE_TOOLS_INVALID');
}
const localRead = pinned.find(t=>t.name==='read_file');
const multiRead = pinned.find(t=>t.name==='read_multiple_files');
if (JSON.stringify(localRead.inputSchema.properties?.isUrl?.enum)!=='[false]' ||
    localRead.annotations?.openWorldHint!==false || !localRead.description.includes('URL reads are disabled') ||
    !localRead.description.includes('length is at most 8192') ||
    multiRead.inputSchema.properties?.paths?.minItems!==1 || multiRead.inputSchema.properties?.paths?.maxItems!==32 ||
    pinned.find(t=>t.name==='start_process').description.includes('ONLY correct tool') ||
    pinned.find(t=>t.name==='interact_with_process').description.includes('ALWAYS use'))
  throw Error('MCP_PUBLIC_DESCRIPTIONS_DO_NOT_MATCH_GATEWAY');
for (const name of ['edit_block','write_file'])
  if (!pinned.find(t=>t.name===name).description.includes('write_file and edit_block refuse .xls'))
    throw Error('MCP_EXCEL_PRESERVATION_LIMIT_MISSING');
const searchPage = pinned.find(t=>t.name==='get_more_search_results');
if (searchPage.inputSchema.properties?.offset?.type !== 'integer' ||
    searchPage.inputSchema.properties?.length?.minimum !== 1 ||
    searchPage.inputSchema.properties?.length?.maximum !== 1000)
  throw Error('MCP_SEARCH_PAGE_SCHEMA_INVALID');
if (!pinned.find(t=>t.name==='list_searches').description.includes('including running and completed'))
  throw Error('MCP_SEARCH_SESSION_DESCRIPTION_INVALID');
const kill = pinned.find(t=>t.name==='kill_process');
if (kill.inputSchema.properties?.snapshotId?.pattern!=='^[a-f0-9]{32}$' ||
    kill.inputSchema.required?.includes('snapshotId') ||
    !kill.description.includes('provide its snapshotId'))
  throw Error('MCP_PROCESS_SNAPSHOT_SCHEMA_INVALID');
console.log('H15_CHATGPT_PRE_PAIR_STABLE_MCP_TOOLS=PASS');

let forwarded = 0;
let audited = 0;
const auditRows = [];
const device = {
  ownerId: 'test-owner',
  connectedAt: Date.now() - 1000,
  deviceId: 'd-test',
  socket: {hermesAuthTokenHash: 'ci-token-hash'},
  info: { deviceId: 'd-test', name: 'untrusted-device', platform: 'linux', arch: 'x64' },
  tools: [
    'get_config', 'get_recent_tool_calls', 'set_config_value',
    'send_file_transfer', 'start_process', 'read_file', 'write_file',
    'unexpected_future_exec', 'hermes_get_cached_result', 'hermes_inspect_personal_config', 'hermes_configure_personal_session', 'hermes_configure_personal_idle_timeout', 'hermes_configure_personal_result_limit', 'hermes_configure_personal_request_limit', 'hermes_configure_personal_terminal_limit', 'hermes_local_limits'
  ].map((name) => ({
    name, description: name, inputSchema: { type: 'object', properties: {} },
  })),
};
const hub = {
  list: () => [{ deviceId: 'd-test' }],
  get: (id) => id === 'd-test' ? device : undefined,
  resolveDefault: () => 'd-test',
  call: async (_deviceId, name) => {
    forwarded++;
    return { isError: false, content: [{ type: 'text', text: 'fake-' + name }] };
  },
};
const validGrant = {device_id: 'd-test', user_id: 'test-owner', name:'fixture-device', token_hash: 'ci-token-hash',
  paused: false, platform: 'linux/docker',last_seen:Date.now()-5000};
let grant = { ...validGrant };
const store = {
  getDevice: () => grant,
  audit: row => { audited++; auditRows.push(row); },
  touchDevice: () => {},
};
const ctx = { userId: 'test-owner', clientId: 'test-client' };
const listed = new Set(liveTools(hub, store, ctx.userId).tools.map((t) => t.name));
for (const name of [
  'get_config', 'get_recent_tool_calls', 'set_config_value',
  'send_file_transfer', 'unexpected_future_exec', 'hermes_get_cached_result', 'hermes_inspect_personal_config', 'hermes_configure_personal_session', 'hermes_configure_personal_idle_timeout', 'hermes_configure_personal_result_limit', 'hermes_configure_personal_request_limit', 'hermes_configure_personal_terminal_limit', 'hermes_local_limits',
]) {
  if (listed.has(name) || isPermittedRemoteTool(name, {})) throw Error('UNSAFE_TOOL_ADVERTISED:' + name);
  const before = forwarded;
  const result = await invokeTool(hub, store, ctx, name, { deviceId: 'd-test' });
  if (result.ok || forwarded !== before || result.status !== 403) {
    throw Error('UNSAFE_TOOL_FORWARDED:' + name);
  }
}
console.log('HERMES_BRC_MALICIOUS_AGENT_TOOL_GATE=PASS');

for (const args of [{offset:1.5},{length:0},{length:1001},{length:true}]) {
  if (isPermittedRemoteTool('get_more_search_results',args)) throw Error('INVALID_SEARCH_PAGE_PERMITTED');
  const before=forwarded;
  const result=await invokeTool(hub,store,ctx,'get_more_search_results',{...args,deviceId:'d-test'});
  if (result.ok || result.status!==403 || forwarded!==before) throw Error('INVALID_SEARCH_PAGE_FORWARDED');
}
for (const args of [{},{offset:-4,length:2},{offset:0,length:1000}])
  if (!isPermittedRemoteTool('get_more_search_results',args)) throw Error('VALID_SEARCH_PAGE_REFUSED');

for (const args of [{ isUrl: true, path: 'https://example.invalid' },
                   { isUrl: true, path: 'file:///etc/passwd' }]) {
  const before = forwarded;
  const result = await invokeTool(hub, store, ctx, 'read_file', args);
  if (result.ok || forwarded !== before) throw Error('REMOTE_URL_READ_GATE_BYPASS');
}
console.log('HERMES_BRC_GATEWAY_URL_FETCH=DENIED');

if (!listed.has('read_file') || !listed.has('write_file') || !listed.has('start_process')) {
  throw Error('REAL_COMPATIBLE_TOOLS_NOT_ADVERTISED');
}
for (const name of ['read_file', 'write_file', 'start_process']) {
  const result = await invokeTool(hub, store, ctx, name, { path: '/workspace/test' });
  if (!result.ok) throw Error('LEGITIMATE_TOOL_REFUSED:' + name);
}
if (forwarded !== 3 || audited !== 3) {
  throw Error('INCORRECT_ALLOWLIST_ROUTING_OR_AUDIT');
}

// Registration uses linux/docker for approved sandboxes; upstream pairing
// records linux/<arch>, while the live hello reports linux and arch separately.
for (const [stored, arch] of [['linux/docker', 'x64'], ['linux/x64', 'x64'],
                              ['linux/arm64', 'arm64']]) {
  grant = { ...validGrant, platform: stored };
  device.info = { ...device.info, platform: 'linux', arch };
  const before = forwarded;
  const result = await invokeTool(hub, store, ctx, 'read_file', {deviceId:'d-test',path:'fixture'});
  if (!result.ok || forwarded !== before + 1) throw Error('VALID_LINUX_IDENTITY_REFUSED:' + stored);
}
for (const [stored, live, arch] of [
  ['win32', 'win32', 'x64'], ['win32', 'linux', 'x64'],
  ['linux/docker', 'win32', 'x64'], ['linux/x64', 'win32', 'x64'],
  ['linux/x64', 'linux', 'arm64'], ['linux/arm64', 'linux', 'x64'],
  ['linux/docker', 'darwin', 'x64'], ['linux', 'linux', 'x64'],
  [null, 'linux', 'x64'], ['linux/docker', 'linux', ''],
  ['linux/docker', 'linux', undefined], ['linux/docker', 'linux', null],
  ['linux/docker', 'linux', 37], ['linux/docker', 'linux', {}],
  ['linux/docker', 'linux', []], ['linux/docker', 'linux', 'undefined'],
  ['linux/docker', 'linux', 'riscv64'], ['linux/x64', 'linux', 'x64/other'],
]) {
  grant = { ...validGrant, platform: stored };
  device.info = { ...device.info, platform: live, arch };
  const before = forwarded;
  const result = await invokeTool(hub, store, ctx, 'read_file', {deviceId:'d-test',path:'fixture'});
  if (result.ok || result.status !== 403 || result.message !== 'HERMES_NATIVE_GENERIC_TOOL_DENIED'
      || forwarded !== before) throw Error('PLATFORM_MISMATCH_FORWARDED:' + String(stored) + ':' + live);
}

// Personal Windows is a separately owner-paired identity. It must never
// upgrade the existing original-host READ token or accept a forged hello.
const oldHubGet = hub.get;
const personalId = 'h454-win-personal-' + 'a'.repeat(32);
const personalName = 'H454 Windows personal Commander';
const personalGrant = { ...validGrant, device_id: personalId, name: personalName, platform: 'win32' };
const personalInfo = { deviceId: personalId, name: personalName, platform: 'win32', arch: 'x64' };
hub.get = (id) => id === personalId ? device : undefined;
grant = { ...personalGrant };
device.info = { ...personalInfo };
for (const tool of ['write_file', 'get_file_info', 'force_terminate']) {
  const before = forwarded;
  const result = await invokeTool(hub, store, ctx, tool, {deviceId:personalId});
  if (!result.ok || forwarded !== before + 1) throw Error('PERSONAL_WINDOWS_REFUSED:' + tool);
}
const previousDefault = hub.resolveDefault;
hub.resolveDefault = () => personalId;
for (const tool of ['start_process', 'interact_with_process']) {
  for (const target of [{deviceId:personalId}, {}]) {
    const before = forwarded;
    const result = await invokeTool(hub, store, ctx, tool, target);
    if (result.ok || result.status !== 403 || result.message !== 'HERMES_WINDOWS_ORIGINAL_TERMINAL_EXCLUDED'
        || forwarded !== before) throw Error('PERSONAL_WINDOWS_TERMINAL_FORWARDED:' + tool);
  }
}
hub.resolveDefault = previousDefault;
for (const [label, changeGrant, changeInfo] of [
  ['wrong-stored-name', {name:'other'}, {}],
  ['wrong-stored-platform', {platform:'linux/docker'}, {}],
  ['wrong-live-name', {}, {name:'other'}],
  ['wrong-live-platform', {}, {platform:'linux'}],
  ['wrong-live-arch', {}, {arch:'riscv64'}],
  ['wrong-live-id', {}, {deviceId:'other'}],
  ['wrong-stored-id', {device_id:'other'}, {}],
  ['revoked', {token_hash:'rotated'}, {}],
  ['foreign-owner', {user_id:'other-owner'}, {}],
  ['paused', {paused:true}, {}],
]) {
  grant = { ...personalGrant, ...changeGrant };
  device.info = { ...personalInfo, ...changeInfo };
  const before = forwarded;
  const result = await invokeTool(hub, store, ctx, 'get_file_info', {deviceId:personalId});
  if (result.ok || forwarded !== before) throw Error('PERSONAL_WINDOWS_IDENTITY_OR_GRANT_ACCEPTED:' + label);
}
grant = {...personalGrant, platform:'linux/docker'};
device.info = {...personalInfo, platform:'linux'};
if ((await invokeTool(hub, store, ctx, 'write_file', {deviceId:personalId})).ok)
  throw Error('PERSONAL_ID_CANNOT_IMPERSONATE_SANDBOX');
const readOnlyId = 'h454-win-native-' + 'b'.repeat(32);
hub.get = id => id === readOnlyId ? device : undefined;
grant = {...personalGrant, device_id:readOnlyId, name:'H454 Windows native read-only'};
device.info = {...personalInfo, deviceId:readOnlyId, name:'H454 Windows native read-only'};
if ((await invokeTool(hub, store, ctx, 'start_process', {deviceId:readOnlyId})).ok)
  throw Error('READ_ONLY_WINDOWS_GRANTED_PROCESS');
// Check the compiled generic invoke path, including the final platform guard.
for (const [prefix,name,platform,args] of [
  ['hc2-lin-', 'HC-2 Hermes VPS host', 'linux', {command:'hermes-test',timeout_ms:4000}],
  ['hc4-win-', 'HC-4 Windows host', 'win32', {command:'echo fixture',shell:'cmd'}],
]) {
  const deviceId=prefix+'4'.repeat(32);
  hub.get=id=>id===deviceId?device:undefined;
  hub.resolveDefault=()=>deviceId;
  grant={...validGrant,device_id:deviceId,name,platform};
  device.info={deviceId,name,platform,arch:'x64'};
  const before=forwarded;
  const invoke=payload=>invokeTool(hub,store,ctx,'start_process',{...payload});
  if (!(await invoke({...args,deviceId})).ok || forwarded!==before+1)
    throw Error('HOST_ROUTE_UNAVAILABLE:'+prefix);
  for (const payload of [args,{...args,deviceId,grant:'forged'},{...args,deviceId,cwd:'.'}]) {
    if ((await invoke(payload)).ok) throw Error('HOST_OVERRIDE_ACCEPTED');
  }
  grant.platform='linux/docker';
  device.info.platform='linux';
  if ((await invoke({...args,deviceId})).ok || forwarded!==before+1)
    throw Error('HOST_AS_SANDBOX');
}
hub.resolveDefault=previousDefault;
console.log('HC2_HC4_EXPLICIT_HOST_ROUTES=PASS');
hub.get = oldHubGet;
console.log('H454_PERSONAL_WINDOWS_OWNER_SCOPED_GENERIC_ROUTE=PASS');

device.info = { ...device.info, platform: 'linux', arch: 'x64' };
for (const mismatch of ['stored-device', 'live-device', 'live-owner']) {
  grant = { ...validGrant, device_id: mismatch === 'stored-device' ? 'other' : 'd-test' };
  device.info.deviceId = mismatch === 'live-device' ? 'other' : 'd-test';
  device.ownerId = mismatch === 'live-owner' ? 'other-owner' : 'test-owner';
  const before = forwarded;
  const result = await invokeTool(hub, store, ctx, 'read_file', {deviceId:'d-test',path:'fixture'});
  if (result.ok || forwarded !== before) throw Error('DEVICE_IDENTITY_MISMATCH_FORWARDED:' + mismatch);
}
device.info.deviceId = 'd-test';
device.ownerId = 'test-owner';
grant = { ...validGrant };
console.log('HERMES_BRC_PLATFORM_AND_DEVICE_IDENTITY_BOUNDARY=PASS');

// A removed, transferred, re-keyed or paused device must not be able to run a
// queued tool even when its old socket remains present in DeviceHub.
const deniedGrants = [
  ['deleted', undefined, 403],
  ['wrong_owner', {...validGrant,user_id:'other-owner'}, 403],
  ['rotated_token', {...validGrant,token_hash:'another-hash'}, 403],
  ['paused', {...validGrant,paused:true}, 423],
];
for (const [scenario, candidate, expectedStatus] of deniedGrants) {
  grant = candidate;
  const before = forwarded;
  const result = await invokeTool(hub, store, ctx, 'read_file',
    {deviceId:'d-test',path:'/workspace/denied'});
  if (result.ok || result.status !== expectedStatus || forwarded !== before) {
    throw Error('DEVICE_GRANT_BOUNDARY_BYPASS:' + scenario);
  }
}
grant = { ...validGrant };
console.log('HERMES_BRC_DELETED_REKEYED_CROSS_OWNER_AND_PAUSED_GRANTS=DENIED');

// A recoverable call keeps the grant from its reservation even if the same
// owner pairs the same device ID again before the relay dispatches it.
const requestId='e27d5464-9a9c-421d-88ca-85c89c2006a1';
const savedGrantHash=createHash('sha256').update(validGrant.token_hash).digest('hex');
const fixtureRead={deviceId:'d-test',path:'/workspace/synthetic-only'};
const matching=await invokeTool(hub,store,ctx,'read_file',fixtureRead,{requestId,expectedGrantHash:savedGrantHash});
if (!matching.ok) throw Error('BOUND_RECOVERABLE_GRANT_REFUSED');
const initialGrantSocket=device.socket;
grant={...validGrant,token_hash:'ci-replacement-device-grant'};
device.socket={...initialGrantSocket,hermesAuthTokenHash:grant.token_hash};
const beforeReplacement=forwarded;
for (const opts of [{requestId,expectedGrantHash:savedGrantHash},{requestId}]) {
  const refusal=await invokeTool(hub,store,ctx,'read_file',fixtureRead,opts);
  if (refusal.ok || refusal.message!=='HERMES_OPERATION_GRANT_CHANGED_BEFORE_DISPATCH' || forwarded!==beforeReplacement)
    throw Error('RECOVERABLE_CALL_USED_WRONG_DEVICE_GRANT');
}
device.socket=initialGrantSocket;
grant={...validGrant};


// A malicious device may put arbitrary secret-looking strings in its remote
// exception text. Neither the persistent audit receipt nor MCP result may
// contain the untrusted raw message.
const originalHubCall = hub.call;
const syntheticSecret = 'CI_SYNTHETIC_REMOTE_SECRET_DO_NOT_EXPOSE';
for (const [remoteError, safeCode, status] of [
  ['UNKNOWN_TOOL: ' + syntheticSecret, 'UNKNOWN_TOOL', 404],
  ['CALL_TIMEOUT: ' + syntheticSecret, 'CALL_TIMEOUT', 504],
  ['DEVICE_DISCONNECTED: ' + syntheticSecret, 'DEVICE_DISCONNECTED', 502],
  ['untrusted exception: ' + syntheticSecret, 'REMOTE_TOOL_FAILED', 502],
]) {
  hub.call = async () => { throw Error(remoteError); };
  const result = await invokeTool(hub, store, ctx, 'read_file',
    {deviceId:'d-test',path:'/workspace/synthetic-only'});
  const recorded = auditRows.at(-1);
  if (result.ok || result.status !== status ||
      result.message !== 'Relay error: ' + safeCode + ': RESULT_UNKNOWN_DO_NOT_RETRY' ||
      recorded?.error !== safeCode ||
      JSON.stringify({result,recorded}).includes(syntheticSecret)) {
    throw Error('MCP_REMOTE_ERROR_SECRET_LEAK:' + safeCode);
  }
}
hub.call = async () => ({isError:true, content:[{type:'text',
  text:'H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY'}]});
const uncertain = await invokeTool(hub, store, ctx, 'write_file',
  {deviceId:'d-test',path:'/workspace/synthetic-only',content:'fixture'});
if (!uncertain.ok || !uncertain.result.isError || auditRows.at(-1)?.error !== 'RESULT_UNKNOWN_DO_NOT_RETRY') {
  throw Error('MCP_UNKNOWN_RESULT_AUDIT_MISSING');
}
hub.call = originalHubCall;
console.log('HERMES_BRC_UNTRUSTED_REMOTE_ERROR_AUDIT_AND_MCP=REDACTED');

// Exercise the real MCP request handler with owner-scoped synthetic audit data.
const requireRelay = createRequire(path.join(root, 'packages/relay/package.json'));
const { Client } = await import(pathToFileURL(requireRelay.resolve('@modelcontextprotocol/sdk/client/index.js')).href);
const { InMemoryTransport } = await import(pathToFileURL(requireRelay.resolve('@modelcontextprotocol/sdk/inMemory.js')).href);
const { DatabaseSync } = await import('node:sqlite');
const { SqliteStore } = await import(pathToFileURL(path.join(root, 'packages/relay/dist/store/sqlite.js')).href);
const migrationDir=await mkdtemp(path.join(tmpdir(),'h1063-audit-migration-'));
if (!path.resolve(migrationDir).startsWith(path.resolve(tmpdir())+path.sep) ||
    !path.basename(migrationDir).startsWith('h1063-audit-migration-')) throw Error('AUDIT_MIGRATION_TEMP_INVALID');
try {
  const file=path.join(migrationDir,'legacy.sqlite');
  const legacy=new DatabaseSync(file);
  legacy.exec('CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, user_id TEXT, device_id TEXT, client TEXT, tool TEXT NOT NULL, args_hash TEXT, ok INTEGER NOT NULL, ms INTEGER, error TEXT)');
  legacy.exec("INSERT INTO audit (ts,user_id,device_id,client,tool,args_hash,ok,ms,error) VALUES (1,'owner','device',NULL,'read_file',NULL,1,1,NULL)");
  legacy.close();
  const upgraded=new SqliteStore(file);
  if (upgraded.recentAudit('owner')[0].operation_id !== null) throw Error('AUDIT_OLD_ROW_CHANGED');
  const operationId='e8392803-99e9-4c8c-a9df-3be5b9e93e07';
  upgraded.audit({ts:2,user_id:'owner',device_id:'device',client:null,tool:'write_file',args_hash:null,ok:1,ms:1,error:null,operation_id:operationId});
  if (upgraded.recentAudit('owner')[0].operation_id !== operationId) throw Error('AUDIT_OPERATION_ID_NOT_STORED');
  upgraded.db.close();
  const oldWriter=new DatabaseSync(file);
  oldWriter.exec("INSERT INTO audit (ts,user_id,device_id,client,tool,args_hash,ok,ms,error) VALUES (3,'owner','device',NULL,'read_file',NULL,1,1,NULL)");
  oldWriter.close();
  const reopened=new SqliteStore(file);
  if (reopened.recentAudit('owner').length !== 3 || reopened.recentAudit('owner')[0].operation_id !== null)
    throw Error('AUDIT_OLD_WRITER_COMPATIBILITY_FAILED');
  reopened.db.close();
} finally {
  await rm(migrationDir,{recursive:true,force:true});
}
store.db = new DatabaseSync(':memory:');
store.db.exec('CREATE TABLE audit (user_id TEXT,device_id TEXT,tool TEXT)');
store.recentAudit = (user, limit) => {
  if (user !== ctx.userId || limit !== 100) throw Error('AUDIT_SCOPE_INVALID');
  return [{device_id:'d-test',tool:'write_file',ts:123,ok:0,ms:9,error:'CALL_TIMEOUT',args_hash:syntheticSecret},
          {device_id:'d-foreign',tool:'read_file',ts:122,ok:1,ms:5,error:null}];
};
store.getDevice = id => id === 'd-test' ? grant : {user_id:'another-owner'};
store.listDevices = () => [grant];
store.getUser = id => ({id,username:'fixture-owner',password_hash:syntheticSecret});
const server = createMcpServer(hub, store, ctx, 'fixture');
const client = new Client({name:'fixture',version:'1'});
const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
try {
  const catalog = await client.listTools();
  if (!catalog.tools.some(tool => tool.name === 'get_recent_tool_calls')) throw Error('AUDIT_TOOL_NOT_ADVERTISED');
  const history = await client.callTool({name:'get_recent_tool_calls',arguments:{}});
  const body = JSON.parse(history.content[0].text);
  if (history.isError || body.entries.length !== 1 || body.entries[0].status !== 'unknown' ||
      body.recoverable_operations?.reason !== 'operation_journal_not_initialized' ||
      JSON.stringify(history).includes(syntheticSecret)) throw Error('AUDIT_TOOL_BOUNDARY_FAILED');
  const savedDb=store.db;
  store.db={prepare(){throw Error('synthetic unavailable')}};
  const missingJournal=await client.callTool({name:'get_recent_tool_calls',arguments:{}});
  store.db=savedDb;
  const missingJournalBody=JSON.parse(missingJournal.content[0].text);
  if (missingJournal.isError || missingJournalBody.entries.length !== 1 ||
      missingJournalBody.recoverable_operations?.reason !== 'operation_journal_unavailable')
    throw Error('AUDIT_MISSING_JOURNAL_MUST_NOT_HIDE_AUDIT');
  const foreign = await client.callTool({name:'get_recent_tool_calls',arguments:{deviceId:'d-foreign'}});
  if (!foreign.isError || JSON.parse(foreign.content[0].text).reason !== 'device_unavailable')
    throw Error('AUDIT_TOOL_FOREIGN_DEVICE_EXPOSED');
  for (const name of ['get_usage_stats','who_am_i'])
    if (!catalog.tools.some(tool => tool.name === name)) throw Error('OBSERVABILITY_TOOL_NOT_ADVERTISED');
  const stats = await client.callTool({name:'get_usage_stats',arguments:{}});
  const snapshot = JSON.parse(stats.content[0].text);
  if (stats.isError || snapshot.calls.total !== 1 || snapshot.calls.unknown !== 1 ||
      snapshot.error_categories?.[0]?.category !== 'CALL_TIMEOUT' || snapshot.error_categories?.[0]?.count !== 1 ||
      snapshot.call_durations?.scope !== 'relay_audit_elapsed_ms_not_device_execution_time' ||
      snapshot.call_durations?.unknown?.samples !== 1 || snapshot.call_durations?.unknown?.mean_ms !== 9 ||
      snapshot.call_durations?.success?.samples !== 0 || snapshot.call_durations?.success?.mean_ms !== null ||
      snapshot.calls_by_device.length !== 1 || snapshot.calls_by_device[0].deviceId !== 'd-test' ||
      snapshot.calls_by_device[0].unknown !== 1 ||
      snapshot.availability.uptime !== 'NO_DATA' || snapshot.model_quota !== 'NOT_MEASURED' ||
      snapshot.availability.paired !== 1 || snapshot.availability.online !== 1 ||
      snapshot.availability.snapshot_omissions !== 0 ||
      snapshot.availability.counts_scope !== 'rechecked_owner_grants_matching_snapshot' ||
      snapshot.availability.current_connections[0]?.deviceId !== 'd-test' ||
      snapshot.availability.current_connections[0]?.continuous_connection_ms < 1000)
    throw Error('USAGE_STATS_SCOPE_INVALID');
  const selectedStats=await client.callTool({name:'get_usage_stats',arguments:{deviceId:'d-test'}});
  const selectedSnapshot=JSON.parse(selectedStats.content[0].text);
  if (selectedStats.isError || selectedSnapshot.selected_device!=='d-test' ||
      selectedSnapshot.calls.total!==1 || selectedSnapshot.calls_by_device?.[0]?.deviceId!=='d-test' ||
      selectedSnapshot.availability.paired!==1 || selectedSnapshot.availability.uptime!=='NO_DATA' ||
      selectedSnapshot.selected_device_observation?.state!=='connected' ||
      selectedSnapshot.selected_device_observation?.last_relay_touch_ms!==validGrant.last_seen ||
      selectedSnapshot.selected_device_observation?.responsiveness!=='NOT_VERIFIED')
    throw Error('USAGE_SELECTED_DEVICE_INVALID');
  const foreignStats=await client.callTool({name:'get_usage_stats',arguments:{deviceId:'d-foreign'}});
  if (!foreignStats.isError || JSON.parse(foreignStats.content[0].text).reason!=='device_unavailable')
    throw Error('USAGE_FOREIGN_DEVICE_ACCEPTED');
  const savedList=hub.list;
  hub.list=()=>[];
  const inconsistentStats=await client.callTool({name:'get_usage_stats',arguments:{deviceId:'d-test'}});
  hub.list=savedList;
  const inconsistentSnapshot=JSON.parse(inconsistentStats.content[0].text);
  if (inconsistentStats.isError || inconsistentSnapshot.selected_device_observation?.state!=='NO_DATA' ||
      inconsistentSnapshot.availability.snapshot_omissions!==1)
    throw Error('USAGE_STALE_OFFLINE_REPORTED');
  const identity = await client.callTool({name:'who_am_i',arguments:{}});
  const identityValue=JSON.parse(identity.content[0].text);
  if (identity.isError || identityValue.user.username !== 'fixture-owner' ||
      identityValue.device_grants?.[0]?.deviceId !== 'd-test' ||
      identityValue.device_grants?.[0]?.online !== true ||
      identityValue.connection_scope !== 'rechecked_relay_snapshot_not_device_responsiveness' ||
      identityValue.grant_scope !== 'registered_devices_not_effective_os_permissions' ||
      JSON.stringify(identity).includes(syntheticSecret)) throw Error('IDENTITY_DISCLOSURE_INVALID');
  for (const name of ['search_remote_support','read_remote_support_article','report_remote_support_outcome'])
    if (!catalog.tools.some(tool => tool.name === name)) throw Error('SUPPORT_TOOL_NOT_ADVERTISED');
  const search = await client.callTool({name:'search_remote_support',arguments:{query:'устройство отключилось'}});
  if (search.isError || !JSON.parse(search.content[0].text).articles.some(item => item.articleId === 'device-offline'))
    throw Error('SUPPORT_SEARCH_FAILED');
  const read = await client.callTool({name:'read_remote_support_article',arguments:{articleId:'unknown-result'}});
  if (read.isError || JSON.parse(read.content[0].text).diagnosis !== 'not_performed') throw Error('SUPPORT_READ_FAILED');
  const capacitySearch=await client.callTool({name:'search_remote_support',arguments:{query:'operation_device_busy'}});
  if (capacitySearch.isError || !JSON.parse(capacitySearch.content[0].text).articles.some(
      article=>article.articleId==='recoverable-device-busy')) throw Error('SUPPORT_BUSY_SEARCH_FAILED');
  const capacityRead=await client.callTool({name:'read_remote_support_article',arguments:{articleId:'recoverable-device-busy'}});
  const capacityArticle=JSON.parse(capacityRead.content[0].text);
  if (capacityRead.isError || capacityArticle.diagnosis!=='not_performed' ||
      !capacityArticle.article.action.includes('Do not retry') ||
      !capacityArticle.article.action.includes('does not prove')) throw Error('SUPPORT_BUSY_GUIDANCE_INVALID');
  for (const query of ['HERMES_TOOL_REQUEST_SIZE_LIMIT_EXCEEDED_BEFORE_DISPATCH',
                       'HERMES_TOOL_REQUEST_INVALID_BEFORE_DISPATCH']) {
    const requestSearch=await client.callTool({name:'search_remote_support',arguments:{query}});
    if (requestSearch.isError || !JSON.parse(requestSearch.content[0].text).articles.some(
        article=>article.articleId==='request-arguments-refused')) throw Error('SUPPORT_REQUEST_SEARCH_FAILED');
  }
  const requestRead=await client.callTool({name:'read_remote_support_article',arguments:{articleId:'request-arguments-refused'}});
  const requestArticle=JSON.parse(requestRead.content[0].text);
  if (requestRead.isError || requestArticle.diagnosis!=='not_performed' ||
      !requestArticle.article.action.includes('Do not retry an unknown outcome')) throw Error('SUPPORT_REQUEST_GUIDANCE_INVALID');
  const normalDeviceList=store.listDevices;
  store.listDevices=()=>{throw Error('synthetic device store unavailable')};
  const offlineArticle=await client.callTool({name:'read_remote_support_article',arguments:{articleId:'unknown-result'}});
  store.listDevices=normalDeviceList;
  if (offlineArticle.isError) throw Error('SUPPORT_ARTICLE_UNAVAILABLE_WITHOUT_DEVICE_STORE');
  const observed=await client.callTool({name:'read_remote_support_article',arguments:{articleId:'device-offline',deviceId:'d-test'}});
  const observation=JSON.parse(observed.content[0].text).observation;
  if (observed.isError || observation?.state !== 'connected' || observation.cause !== 'unknown' ||
      observation.responsiveness !== 'NOT_VERIFIED') throw Error('SUPPORT_OBSERVATION_INVALID');
  const foreignArticle=await client.callTool({name:'read_remote_support_article',arguments:{articleId:'device-offline',deviceId:'d-foreign'}});
  if (!foreignArticle.isError) throw Error('SUPPORT_FOREIGN_OBSERVATION_ACCEPTED');
  const beforeSupport = auditRows.length;
  const refused = await client.callTool({name:'report_remote_support_outcome',arguments:{
    articleId:'unknown-result',outcome:'resolved',deviceId:'d-foreign'}});
  if (!refused.isError || auditRows.length !== beforeSupport) throw Error('SUPPORT_FOREIGN_DEVICE_ACCEPTED');
  const report = await client.callTool({name:'report_remote_support_outcome',arguments:{
    articleId:'unknown-result',outcome:'unresolved',deviceId:'d-test'}});
  if (report.isError || auditRows.at(-1)?.error !== 'SUPPORT_unknown-result_unresolved')
    throw Error('SUPPORT_AUDIT_MISSING');
  const priorRecent=store.recentAudit, reportedEvent=auditRows.at(-1);
  store.recentAudit=()=>[reportedEvent];
  const reportedHistory=await client.callTool({name:'get_recent_tool_calls',arguments:{deviceId:'d-test'}});
  store.recentAudit=priorRecent;
  const reportedValue=JSON.parse(reportedHistory.content[0].text).entries?.[0];
  if (reportedHistory.isError || reportedValue?.tool!=='support_outcome' ||
      reportedValue.reported_support_outcome?.articleId!=='unknown-result' ||
      reportedValue.reported_support_outcome?.outcome!=='unresolved')
    throw Error('SUPPORT_AUDIT_HISTORY_MISSING');
  const globalReport=await client.callTool({name:'report_remote_support_outcome',arguments:{
    articleId:'device-offline',outcome:'resolved'}});
  const globalEvent=auditRows.at(-1);
  store.recentAudit=()=>[globalEvent];
  const globalHistory=await client.callTool({name:'get_recent_tool_calls',arguments:{}});
  const globalStats=await client.callTool({name:'get_usage_stats',arguments:{}});
  store.recentAudit=priorRecent;
  const globalValue=JSON.parse(globalHistory.content[0].text).entries?.[0];
  if (globalReport.isError || globalHistory.isError || globalValue?.deviceId!==null ||
      globalValue.reported_support_outcome?.articleId!=='device-offline' ||
      globalValue.reported_support_outcome?.outcome!=='resolved' ||
      JSON.parse(globalStats.content[0].text).calls.total!==0)
    throw Error('SUPPORT_GLOBAL_HISTORY_MISSING');
  for (const name of ['prepare_remote_tool_call','start_remote_tool_call','get_tool_result','list_remote_tool_calls','cancel_remote_tool_call'])
    if (!catalog.tools.some(tool => tool.name === name)) throw Error('OPERATION_TOOL_NOT_ADVERTISED');
  let invoked = 0, wireId, wireVersion;
  hub.call = async (_deviceId, _name, _args, opts) => {
    invoked++; wireId=opts.requestId; wireVersion=opts.client?.version;
    return {isError:false,content:[{type:'text',text:'SYNTHETIC_OPERATION_RESULT'}]};
  };
  const prepared = await client.callTool({name:'prepare_remote_tool_call',arguments:{deviceId:'d-test'}});
  const operation = JSON.parse(prepared.content[0].text);
  if (prepared.isError || operation.state !== 'waiting') throw Error('OPERATION_PREPARE_FAILED');
  const forbidden = await client.callTool({name:'start_remote_tool_call',arguments:{
    operationId:operation.operationId,tool:'set_config_value',arguments:{key:'fixture',value:'fixture'}}});
  if (!forbidden.isError || invoked !== 0) throw Error('OPERATION_POLICY_BYPASS');
  const startArgs = {operationId:operation.operationId,tool:'write_file',arguments:{path:'/workspace/test',content:'SYNTHETIC_PRIVATE_INPUT'}};
  const started = await client.callTool({name:'start_remote_tool_call',arguments:startArgs});
  if (started.isError) throw Error('OPERATION_START_FAILED');
  await new Promise(resolve=>setImmediate(resolve));
  const result = await client.callTool({name:'get_tool_result',arguments:{operationId:operation.operationId}});
  const opResult = JSON.parse(result.content[0].text);
  if (result.isError || opResult.state !== 'success' || !opResult.result_available ||
      opResult.result.content[0].text !== 'SYNTHETIC_OPERATION_RESULT' || wireId !== operation.operationId ||
      wireVersion !== 'hermes-recovery-v1')
    throw Error('OPERATION_RESULT_FAILED');
  const completedAudit=auditRows.at(-1);
  if (completedAudit?.operation_id !== operation.operationId) throw Error('OPERATION_AUDIT_ID_MISSING');
  store.recentAudit=(user,limit) => {
    if (user !== ctx.userId || limit !== 100) throw Error('AUDIT_SCOPE_INVALID');
    return [completedAudit];
  };
  const historyAfter=await client.callTool({name:'get_recent_tool_calls',arguments:{deviceId:'d-test'}});
  const linkedHistory=JSON.parse(historyAfter.content[0].text);
  const operationHistory=linkedHistory.recoverable_operations;
  if (historyAfter.isError || operationHistory?.scope !== 'operation_metadata_not_joined_to_audit_entries' ||
      linkedHistory.entries?.[0]?.operationId !== operation.operationId ||
      operationHistory.operations?.[0]?.operationId !== operation.operationId ||
      operationHistory.operations?.[0]?.state !== 'success' ||
      JSON.stringify(historyAfter).includes('SYNTHETIC_PRIVATE_INPUT') ||
      JSON.stringify(historyAfter).includes('SYNTHETIC_OPERATION_RESULT'))
    throw Error('AUDIT_OPERATION_METADATA_SCOPE_INVALID');
  const savedGrant=grant;
  grant={...grant,token_hash:'rotated-synthetic-hash'};
  const rotatedHistory=await client.callTool({name:'get_recent_tool_calls',arguments:{deviceId:'d-test'}});
  grant=savedGrant;
  const rotatedBody=JSON.parse(rotatedHistory.content[0].text);
  if (rotatedHistory.isError || rotatedBody.recoverable_operations?.operations?.length !== 0 ||
      rotatedBody.entries?.[0]?.operationId !== null)
    throw Error('AUDIT_ROTATED_GRANT_EXPOSED_OPERATION');
  const duplicate = await client.callTool({name:'start_remote_tool_call',arguments:startArgs});
  if (!duplicate.isError || invoked !== 1) throw Error('OPERATION_REPLAYED');
  if (JSON.stringify(store.db.prepare('SELECT * FROM hermes_remote_calls').all()).includes('SYNTHETIC_'))
    throw Error('OPERATION_PRIVATE_CONTENT_PERSISTED');
  let release;
  hub.call = async () => new Promise(resolve => { release=resolve; });
  const waiting = JSON.parse((await client.callTool({name:'prepare_remote_tool_call',arguments:{deviceId:'d-test'}})).content[0].text);
  const ongoing = await client.callTool({name:'start_remote_tool_call',arguments:{
    operationId:waiting.operationId,tool:'write_file',arguments:{path:'/workspace/test',content:'fixture'}}});
  if (ongoing.isError) throw Error('OPERATION_DISCONNECT_START_FAILED');
  await new Promise(resolve=>setImmediate(resolve));
  await client.close();
  const nextServer=createMcpServer(hub,store,ctx,'fixture'), nextClient=new Client({name:'reconnected',version:'1'});
  const [nextTransport,nextServerTransport]=InMemoryTransport.createLinkedPair();
  await Promise.all([nextServer.connect(nextServerTransport),nextClient.connect(nextTransport)]);
  try {
    release({isError:false,content:[{type:'text',text:'RESULT_AFTER_CLIENT_DISCONNECT'}]});
    await new Promise(resolve=>setImmediate(resolve));
    const resumed=await nextClient.callTool({name:'get_tool_result',arguments:{operationId:waiting.operationId}});
    const resumedValue=JSON.parse(resumed.content[0].text);
    if (resumed.isError || resumedValue.state !== 'success' ||
        resumedValue.result?.content?.[0]?.text !== 'RESULT_AFTER_CLIENT_DISCONNECT')
      throw Error('OPERATION_CLIENT_RECONNECT_RESULT_FAILED');
    const personalId='h454-win-personal-' + 'a'.repeat(32);
    const personalGrant={device_id:personalId,user_id:ctx.userId,token_hash:'ci-personal-hash',
      paused:false,name:'H454 Windows personal Commander',platform:'win32'};
    let disconnectRequests=0;
    const personalDevice={ownerId:ctx.userId,socket:{hermesAuthTokenHash:personalGrant.token_hash,readyState:1,
      terminate(){disconnectRequests++;this.readyState=2;}},
      info:{deviceId:personalId,name:personalGrant.name,platform:'win32',arch:'x64',agentVersion:'2.0.2'},
      tools:['write_file','hermes_get_cached_result','hermes_inspect_personal_config','hermes_configure_personal_session','hermes_configure_personal_idle_timeout','hermes_configure_personal_result_limit','hermes_configure_personal_request_limit','hermes_configure_personal_terminal_limit'].map(name=>({name}))};
    hub.get=id=>id === personalId ? personalDevice : id === 'd-test' ? device : undefined;
    store.getDevice=id=>id === personalId ? personalGrant : id === 'd-test' ? grant : {user_id:'another-owner'};
    let writes=0, lookups=0, excludedTerminalCalls=0, settingsCalls=0, idleCalls=0;
    let sessionSettings={revision:0,max_calls_per_connection:64,previous_max_calls_per_connection:null};
    let idleSettings={revision:0,idle_receive_timeout_seconds:50,previous_idle_receive_timeout_seconds:null};
    let resultCalls=0, resultSettings={revision:0,max_tool_result_bytes:1048576,previous_max_tool_result_bytes:null};
    let requestCalls=0, requestSettings={revision:0,max_tool_request_bytes:1048576,previous_max_tool_request_bytes:null};
    let terminalCalls=0, terminalSettings={revision:0,max_terminal_sessions:8,previous_max_terminal_sessions:null};
    hub.call=async (_id,name,args)=>{
      if (['start_process','interact_with_process'].includes(name)) excludedTerminalCalls++;
      if (name === 'write_file') { writes++; throw Error('DEVICE_DISCONNECTED'); }
      if (name === 'hermes_get_cached_result') {
        lookups++;
        return {content:[{type:'text',text:JSON.stringify({status:'found',result:{content:[{type:'text',text:'RECOVERED_SYNTHETIC_RESULT'}]}})}]};
      }
      if (name === 'hermes_inspect_personal_config')
        return {content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
          roots:[{access_path:'D:\\fixture',original_path:'D:\\fixture'}],operations:['read_file','write_file'],
          limits:{file_read_lines:1000,file_write_lines:50,telemetry_enabled:false,
            blocked_commands:['shutdown','format'],default_shell:'cmd.exe'},configured_release_sha:'a'.repeat(40),
          startup_verified_manifest_sha256:'b'.repeat(64),transport_limits:{max_message_bytes:1048576,
            max_calls_per_connection:64,idle_receive_timeout_seconds:50},session_settings:sessionSettings,idle_session_settings:idleSettings,
          result_session_settings:resultSettings,active_max_tool_result_bytes:1048576,
          request_session_settings:requestSettings,active_max_tool_request_bytes:1048576,
          terminal_session_settings:terminalSettings,active_max_terminal_sessions:8})}]};
      if (name === 'hermes_configure_personal_session') {
        settingsCalls++;
        if (args.expected_revision !== 0 || args.value !== 4) throw Error('SETTINGS_ARGUMENT_DRIFT');
        sessionSettings={revision:1,max_calls_per_connection:4,previous_max_calls_per_connection:64};
        return {content:[{type:'text',text:JSON.stringify({status:'changed',revision:1,max_calls_per_connection:4,
          previous_max_calls_per_connection:64,active_max_calls_per_connection:64,applies_after_reconnect:true})}]};
      }
      if (name === 'hermes_configure_personal_idle_timeout') {
        idleCalls++;
        if (args.expected_revision !== 0 || args.value !== 10) throw Error('IDLE_ARGUMENT_DRIFT');
        idleSettings={revision:1,idle_receive_timeout_seconds:10,previous_idle_receive_timeout_seconds:50};
        return {content:[{type:'text',text:JSON.stringify({status:'changed',revision:1,idle_receive_timeout_seconds:10,
          previous_idle_receive_timeout_seconds:50,active_idle_receive_timeout_seconds:50,applies_after_reconnect:true})}]};
      }
      if (name === 'hermes_configure_personal_result_limit') {
        resultCalls++;
        if (args.expected_revision !== 0 || args.value !== 8192) throw Error('RESULT_LIMIT_ARGUMENT_DRIFT');
        resultSettings={revision:1,max_tool_result_bytes:8192,previous_max_tool_result_bytes:1048576};
        return {content:[{type:'text',text:JSON.stringify({status:'changed',revision:1,max_tool_result_bytes:8192,
          previous_max_tool_result_bytes:1048576,active_max_tool_result_bytes:1048576,applies_after_reconnect:true})}]};
      }
      if (name === 'hermes_configure_personal_request_limit') {
        requestCalls++;
        if (args.expected_revision !== 0 || args.value !== 8192) throw Error('REQUEST_LIMIT_ARGUMENT_DRIFT');
        requestSettings={revision:1,max_tool_request_bytes:8192,previous_max_tool_request_bytes:1048576};
        return {content:[{type:'text',text:JSON.stringify({status:'changed',revision:1,max_tool_request_bytes:8192,
          previous_max_tool_request_bytes:1048576,active_max_tool_request_bytes:1048576,applies_after_reconnect:true})}]};
      }
      if (name === 'hermes_configure_personal_terminal_limit') {
        terminalCalls++;
        if (args.expected_revision !== 0 || args.value !== 2) throw Error('TERMINAL_LIMIT_ARGUMENT_DRIFT');
        terminalSettings={revision:1,max_terminal_sessions:2,previous_max_terminal_sessions:8};
        return {content:[{type:'text',text:JSON.stringify({status:'changed',revision:1,max_terminal_sessions:2,
          previous_max_terminal_sessions:8,active_max_terminal_sessions:8,applies_after_reconnect:true})}]};
      }
      throw Error('UNEXPECTED_DEVICE_CALL');
    };
    const excluded=JSON.parse((await nextClient.callTool({name:'prepare_remote_tool_call',
      arguments:{deviceId:personalId}})).content[0].text);
    for (const tool of ['start_process','interact_with_process']) {
      const refused=await nextClient.callTool({name:'start_remote_tool_call',
        arguments:{operationId:excluded.operationId,tool,arguments:{}}});
      if (!refused.isError) throw Error('RECOVERABLE_WINDOWS_TERMINAL_ACCEPTED:' + tool);
    }
    const stillWaiting=JSON.parse((await nextClient.callTool({name:'get_tool_result',
      arguments:{operationId:excluded.operationId}})).content[0].text);
    if (stillWaiting.state!=='waiting' || excludedTerminalCalls!==0)
      throw Error('RECOVERABLE_WINDOWS_TERMINAL_DISPATCHED');
    await nextClient.callTool({name:'cancel_remote_tool_call',arguments:{operationId:excluded.operationId}});
    const lost=JSON.parse((await nextClient.callTool({name:'prepare_remote_tool_call',arguments:{deviceId:personalId}})).content[0].text);
    const launched=await nextClient.callTool({name:'start_remote_tool_call',arguments:{operationId:lost.operationId,
      tool:'write_file',arguments:{path:'fixture',content:'fixture'}}});
    if (launched.isError) throw Error('OPERATION_DEVICE_DISCONNECT_START_FAILED');
    await new Promise(resolve=>setImmediate(resolve));
    const requested=JSON.parse((await nextClient.callTool({name:'get_tool_result',arguments:{operationId:lost.operationId}})).content[0].text);
    if (requested.state !== 'unknown' || !requested.recovery_requested) throw Error('OPERATION_RECOVERY_NOT_REQUESTED');
    await new Promise(resolve=>setImmediate(resolve));
    const recovered=JSON.parse((await nextClient.callTool({name:'get_tool_result',arguments:{operationId:lost.operationId}})).content[0].text);
    if (recovered.state !== 'success' || recovered.result?.content?.[0]?.text !== 'RECOVERED_SYNTHETIC_RESULT' ||
        writes !== 1 || lookups !== 1) throw Error('OPERATION_DEVICE_RECONNECT_RESULT_FAILED');
    if (!catalog.tools.some(tool=>tool.name === 'get_config') || catalog.tools.some(tool=>tool.name === 'hermes_inspect_personal_config'))
      throw Error('CONFIG_PUBLIC_CATALOG_INVALID');
    const config=await nextClient.callTool({name:'get_config',arguments:{deviceId:personalId}});
    const configValue=JSON.parse(config.content[0].text);
    if (config.isError || configValue.roots?.[0]?.access_path !== 'D:\\fixture' ||
        configValue.scope !== 'worker_declared_not_effective_os_permissions' || configValue.other_settings !== 'NO_DATA' ||
        configValue.reported_agent_version !== '2.0.2' || configValue.version_scope !== 'self_reported_not_release_sha' ||
        configValue.configured_release_sha !== 'a'.repeat(40) || configValue.release_scope !== 'configured_not_installed_code_attestation' ||
        configValue.startup_verified_manifest_sha256 !== 'b'.repeat(64) ||
        configValue.manifest_scope !== 'worker_self_reported_startup_only_not_current_code_attestation' ||
        configValue.worker_transport_limits?.max_message_bytes !== 1048576 ||
        configValue.worker_transport_limits?.max_calls_per_connection !== 64 ||
        configValue.transport_limits_scope !== 'worker_self_reported_message_and_connection_limits_not_os_or_file_limits' ||
        configValue.limits_scope !== 'dispatcher_configuration_not_os_or_hard_cap' ||
        configValue.dispatcher_limits?.file_read_lines !== 1000 || configValue.dispatcher_limits?.telemetry_enabled !== false ||
        configValue.dispatcher_limits?.default_shell !== 'cmd.exe' || !configValue.dispatcher_limits?.blocked_commands?.includes('shutdown'))
      throw Error('PERSONAL_CONFIG_READ_FAILED');
    const reviewArgs={operation:'set_config_value',deviceId:personalId,key:'max_calls_per_connection',
      value:4,expected_revision:0};
    const review=await nextClient.callTool({name:'review_device_call',arguments:reviewArgs});
    const reviewed=JSON.parse(review.content[0].text);
    if (review.isError || reviewed.review!=='revision_matches' || reviewed.current_value!==64 ||
        reviewed.requested_value!==4 || reviewed.applies_after_reconnect!==true ||
        reviewed.approval!=='not_observed' || reviewed.changed_by_tool!==false || settingsCalls!==0)
      throw Error('PERSONAL_CONFIG_REVIEW_FAILED');
    const forged=await nextClient.callTool({name:'review_device_call',arguments:{...reviewArgs,approved:true}});
    if (!forged.isError || settingsCalls!==0) throw Error('PERSONAL_CONFIG_REVIEW_ACCEPTED_CLAIMED_APPROVAL');
    const relayReview=await nextClient.callTool({name:'review_device_call',arguments:{...reviewArgs,
      key:'max_running_recoverable_calls',value:1}});
    const relayReviewed=JSON.parse(relayReview.content[0].text);
    if (relayReview.isError || relayReviewed.current_value!==4 || relayReviewed.review!=='revision_matches' ||
        relayReviewed.applies_after_reconnect!==false) throw Error('RELAY_LIMIT_REVIEW_FAILED');
    const changed=await nextClient.callTool({name:'set_config_value',arguments:{deviceId:personalId,
      key:'max_calls_per_connection',value:4,expected_revision:0}});
    const changedValue=JSON.parse(changed.content[0].text);
    if (changed.isError || changedValue.status !== 'changed' || changedValue.revision !== 1 ||
        changedValue.applies_after_reconnect !== true || settingsCalls !== 1) throw Error('PERSONAL_CONFIG_WRITE_FAILED');
    const afterChange=JSON.parse((await nextClient.callTool({name:'get_config',arguments:{deviceId:personalId}})).content[0].text);
    if (afterChange.worker_session_settings?.revision !== 1 ||
        afterChange.worker_session_settings?.max_calls_per_connection !== 4) throw Error('PERSONAL_CONFIG_REVISION_MISSING');
    const readBack=await nextClient.callTool({name:'review_device_call',arguments:reviewArgs});
    const readBackValue=JSON.parse(readBack.content[0].text);
    if (readBack.isError || readBackValue.review!=='requested_value_observed' ||
        readBackValue.approval!=='not_observed' || settingsCalls!==1) throw Error('PERSONAL_CONFIG_REVIEW_READBACK_FAILED');
    const idleChanged=await nextClient.callTool({name:'set_config_value',arguments:{deviceId:personalId,
      key:'idle_receive_timeout_seconds',value:10,expected_revision:0}});
    const idleValue=JSON.parse(idleChanged.content[0].text);
    if (idleChanged.isError || idleValue.status !== 'changed' || idleValue.previous_value !== 50 || idleCalls !== 1)
      throw Error('PERSONAL_IDLE_WRITE_FAILED');
    const idleAfter=JSON.parse((await nextClient.callTool({name:'get_config',arguments:{deviceId:personalId}})).content[0].text);
    if (idleAfter.worker_idle_session_settings?.revision !== 1 ||
        idleAfter.worker_idle_session_settings?.idle_receive_timeout_seconds !== 10) throw Error('PERSONAL_IDLE_REVISION_MISSING');
    const directIdle=await nextClient.callTool({name:'hermes_configure_personal_idle_timeout',arguments:{deviceId:personalId}});
    if (!directIdle.isError || idleCalls !== 1) throw Error('PRIVATE_IDLE_TOOL_EXPOSED');
    const resultChanged=await nextClient.callTool({name:'set_config_value',arguments:{deviceId:personalId,
      key:'max_tool_result_bytes',value:8192,expected_revision:0}});
    const resultValue=JSON.parse(resultChanged.content[0].text);
    if (resultChanged.isError || resultValue.status !== 'changed' || resultValue.previous_value !== 1048576 || resultCalls !== 1)
      throw Error('PERSONAL_RESULT_LIMIT_WRITE_FAILED');
    const resultAfter=JSON.parse((await nextClient.callTool({name:'get_config',arguments:{deviceId:personalId}})).content[0].text);
    if (resultAfter.worker_result_session_settings?.revision !== 1 ||
        resultAfter.worker_result_session_settings?.max_tool_result_bytes !== 8192 ||
        resultAfter.active_max_tool_result_bytes !== 1048576) throw Error('PERSONAL_RESULT_LIMIT_REVISION_MISSING');
    const directResult=await nextClient.callTool({name:'hermes_configure_personal_result_limit',arguments:{deviceId:personalId}});
    if (!directResult.isError || resultCalls !== 1) throw Error('PRIVATE_RESULT_LIMIT_TOOL_EXPOSED');
    const requestChanged=await nextClient.callTool({name:'set_config_value',arguments:{deviceId:personalId,
      key:'max_tool_request_bytes',value:8192,expected_revision:0}});
    const requestValue=JSON.parse(requestChanged.content[0].text);
    if (requestChanged.isError || requestValue.status!=='changed' || requestValue.previous_value!==1048576 || requestCalls!==1)
      throw Error('PERSONAL_REQUEST_LIMIT_WRITE_FAILED');
    const requestAfter=JSON.parse((await nextClient.callTool({name:'get_config',arguments:{deviceId:personalId}})).content[0].text);
    if (requestAfter.worker_request_session_settings?.revision!==1 ||
        requestAfter.worker_request_session_settings?.max_tool_request_bytes!==8192 ||
        requestAfter.active_max_tool_request_bytes!==1048576) throw Error('PERSONAL_REQUEST_LIMIT_REVISION_MISSING');
    const directRequest=await nextClient.callTool({name:'hermes_configure_personal_request_limit',arguments:{deviceId:personalId}});
    if (!directRequest.isError || requestCalls!==1) throw Error('PRIVATE_REQUEST_LIMIT_TOOL_EXPOSED');
    const terminalChanged=await nextClient.callTool({name:'set_config_value',arguments:{deviceId:personalId,
      key:'max_terminal_sessions',value:2,expected_revision:0}});
    const terminalValue=JSON.parse(terminalChanged.content[0].text);
    if (terminalChanged.isError || terminalValue.status!=='changed' || terminalValue.previous_value!==8 || terminalCalls!==1)
      throw Error('PERSONAL_TERMINAL_LIMIT_WRITE_FAILED');
    const terminalAfter=JSON.parse((await nextClient.callTool({name:'get_config',arguments:{deviceId:personalId}})).content[0].text);
    if (terminalAfter.worker_terminal_session_settings?.revision!==1 ||
        terminalAfter.worker_terminal_session_settings?.max_terminal_sessions!==2 ||
        terminalAfter.active_max_terminal_sessions!==8) throw Error('PERSONAL_TERMINAL_LIMIT_REVISION_MISSING');
    const directTerminal=await nextClient.callTool({name:'hermes_configure_personal_terminal_limit',arguments:{deviceId:personalId}});
    if (!directTerminal.isError || terminalCalls!==1) throw Error('PRIVATE_TERMINAL_LIMIT_TOOL_EXPOSED');
    const relayChanged=await nextClient.callTool({name:'set_config_value',arguments:{deviceId:personalId,
      key:'max_running_recoverable_calls',value:1,expected_revision:0}});
    const relayValue=JSON.parse(relayChanged.content[0].text);
    if (relayChanged.isError || relayValue.status!=='changed' || relayValue.previous_value!==4 ||
        relayValue.applies_after_reconnect!==false ||
        relayValue.scope!=='relay_recoverable_calls_only_not_direct_calls_or_os_limit')
      throw Error('RELAY_CONCURRENCY_LIMIT_WRITE_FAILED');
    const relayAfter=JSON.parse((await nextClient.callTool({name:'get_config',arguments:{deviceId:personalId}})).content[0].text);
    if (relayAfter.relay_operation_settings?.revision!==1 ||
        relayAfter.relay_operation_settings?.max_running_recoverable_calls!==1)
      throw Error('RELAY_CONCURRENCY_LIMIT_REVISION_MISSING');
    const staleRelay=await nextClient.callTool({name:'set_config_value',arguments:{deviceId:personalId,
      key:'max_running_recoverable_calls',value:2,expected_revision:0}});
    if (!staleRelay.isError || JSON.parse(staleRelay.content[0].text).reason!=='settings_revision_changed')
      throw Error('RELAY_CONCURRENCY_STALE_REVISION_ACCEPTED');
    if (!catalog.tools.some(tool=>tool.name === 'shutdown')) throw Error('SHUTDOWN_GUIDANCE_NOT_ADVERTISED');
    const pendingShutdown=await nextClient.callTool({name:'shutdown',arguments:{deviceId:personalId}});
    const pendingShutdownValue=JSON.parse(pendingShutdown.content[0].text);
    if (!pendingShutdown.isError || pendingShutdownValue.status !== 'owner_action_required' ||
        pendingShutdownValue.approval !== 'not_observed' || pendingShutdownValue.changed_by_tool !== false ||
        pendingShutdownValue.deviceName !== personalGrant.name ||
        personalGrant.paused !== false) throw Error('SHUTDOWN_APPROVAL_GATE_FAILED');
    personalGrant.paused=true; // Synthetic owner action; no browser or real device is used.
    const pausedShutdown=await nextClient.callTool({name:'shutdown',arguments:{deviceId:personalId}});
    const pausedShutdownValue=JSON.parse(pausedShutdown.content[0].text);
    if (!pausedShutdown.isError || pausedShutdownValue.status !== 'disconnect_unconfirmed' ||
        pausedShutdownValue.transport !== 'disconnect_requested' || disconnectRequests !== 1 ||
        pausedShutdownValue.changed_by_tool !== true || pausedShutdownValue.grant_changed_by_tool !== false ||
        pausedShutdownValue.grant_state !== 'paused' || pausedShutdownValue.in_flight_calls !== 'may_continue' ||
        pausedShutdownValue.host_power !== 'unchanged') throw Error('SHUTDOWN_GRANT_STATE_FAILED');
    personalDevice.socket.readyState=3;
    const disconnectedShutdown=await nextClient.callTool({name:'shutdown',arguments:{deviceId:personalId}});
    if (disconnectedShutdown.isError || JSON.parse(disconnectedShutdown.content[0].text).status !== 'access_disabled')
      throw Error('SHUTDOWN_CLOSED_SOCKET_NOT_CONFIRMED');
    const writesBeforePausedCall=writes;
    const pausedCall=await nextClient.callTool({name:'write_file',arguments:{deviceId:personalId,path:'/workspace/test',content:'fixture'}});
    if (!pausedCall.isError || writes !== writesBeforePausedCall) throw Error('PAUSED_DEVICE_CALL_FORWARDED');
    const forgedShutdown=await nextClient.callTool({name:'shutdown',arguments:{deviceId:personalId,approved:true}});
    if (!forgedShutdown.isError) throw Error('SHUTDOWN_CLIENT_CONFIRMATION_ACCEPTED');
    personalGrant.paused=false;
    personalDevice.socket.readyState=1;
    const configDenied=await nextClient.callTool({name:'get_config',arguments:{deviceId:'d-test'}});
    if (!configDenied.isError) throw Error('UNTRUSTED_CONFIG_READ_ACCEPTED');
    const direct=await nextClient.callTool({name:'hermes_inspect_personal_config',arguments:{deviceId:personalId}});
    if (!direct.isError) throw Error('PRIVATE_CONFIG_TOOL_EXPOSED');
    const directSet=await nextClient.callTool({name:'hermes_configure_personal_session',arguments:{deviceId:personalId}});
    if (!directSet.isError || settingsCalls !== 1) throw Error('PRIVATE_CONFIG_WRITE_TOOL_EXPOSED');
    // Exercise unqualified project routing through the real MCP handler with
    // a personal device and no sandbox. Roots and replies are synthetic.
    hub.list=()=>[{deviceId:personalId}];
    store.listDevices=()=>[personalGrant];
    personalDevice.tools.push({name:'start_process'},{name:'get_file_info'});
    const projectCalls=[];
    let personalDirectoryAvailable=true;
    let personalConfigAvailable=true;
    const syntheticGit={schema:1,status:'observed',head:'c'.repeat(40),branch:'main',detached:false,
      origin:'https://github.com/example/project.git',origin_status:'public_https'};
    const invokePersonalProject=async (_id,name,args,opts)=>{
      projectCalls.push({name,args});
      if (name==='hermes_inspect_personal_config') {
        if (opts.timeoutMs!==30_000 || Object.keys(args).length!==0) throw Error('WORKSPACE_CONFIG_QUERY_DRIFT');
        if (!personalConfigAvailable) return {content:[],isError:true};
        const roots=['D:/Pet-projects/yfc-dev','D:/Pet-projects/financial-horizon','D:/Pet-projects/relay-scope-fixture']
          .map(path=>({access_path:path,original_path:path}));
        return {content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',roots,operations:['get_file_info']})}]};
      }
      if (name==='get_file_info') return {content:[{type:'text',text:personalDirectoryAvailable
        ? 'isDirectory: true' : 'Directory unavailable'}],isError:!personalDirectoryAvailable};
      throw Error('UNEXPECTED_PROJECT_CALL');
    };
    hub.call=invokePersonalProject;
    const listedPersonal=await nextClient.callTool({name:'list_workspaces',arguments:{}});
    const listedValue=JSON.parse(listedPersonal.content[0].text);
    if (listedPersonal.isError || listedValue.personal_discovery!=='complete' ||
        !listedValue.workspaces.some(item=>item.name==='relay-scope-fixture-windows-original') ||
        projectCalls.map(call=>call.name).join(',')!=='hermes_inspect_personal_config')
      throw Error('PERSONAL_WINDOWS_STRUCTURED_WORKSPACE_LIST_FAILED');
    projectCalls.length=0;
    const resolved=await nextClient.callTool({name:'resolve_workspace',arguments:{project:'fh'}});
    const project=JSON.parse(resolved.content[0].text);
    if (resolved.isError || project.scope!=='native-personal' ||
        project.root!=='D:\\Pet-projects\\financial-horizon' || project.git_verified!==false ||
        project.git_metadata_status!=='unavailable' || Object.hasOwn(project,'head') ||
        project.verification_required_before_write!==true ||
        projectCalls.map(call=>call.name).join(',')!=='hermes_inspect_personal_config,get_file_info')
      throw Error('PERSONAL_FIRST_PROJECT_ROUTING_FAILED');
    projectCalls.length=0;
    const qualified=await nextClient.callTool({name:'resolve_workspace',arguments:{project:'FH Windows'}});
    const qualifiedProject=JSON.parse(qualified.content[0].text);
    if (qualified.isError || qualifiedProject.root!==project.root || qualifiedProject.deviceId!==personalId ||
        projectCalls.map(call=>call.name).join(',')!=='hermes_inspect_personal_config,get_file_info')
      throw Error('PERSONAL_QUALIFIED_ALIAS_ROUTING_FAILED');
    personalDirectoryAvailable=false;
    projectCalls.length=0;
    const stale=await nextClient.callTool({name:'resolve_workspace',arguments:{project:'financial-horizon-windows'}});
    const staleProject=JSON.parse(stale.content[0].text);
    if (!stale.isError || staleProject.reason!=='personal_project_unavailable' || Object.hasOwn(staleProject,'root') ||
        projectCalls.map(call=>call.name).join(',')!=='hermes_inspect_personal_config,get_file_info')
      throw Error('PERSONAL_DISCOVERED_ROOT_WITHOUT_DIRECTORY_REFUSED');
    personalDirectoryAvailable=true;
    personalConfigAvailable=false;
    projectCalls.length=0;
    const refused=await nextClient.callTool({name:'resolve_workspace',arguments:{project:'FH Windows'}});
    if (!refused.isError || JSON.parse(refused.content[0].text).reason!=='personal_discovery_unavailable' ||
        projectCalls.map(call=>call.name).join(',')!=='hermes_inspect_personal_config')
      throw Error('PERSONAL_CONFIG_REFUSAL_MUST_NOT_START_SHELL');
    personalConfigAvailable=true;
    // Linux uses fixed OS-managed Python/Git paths and returns only sanitized
    // metadata. Both paths remain inside their existing device confinement.
    const vpsId='h454-linux-personal-hermes-'+'c'.repeat(32);
    const vpsGrant={device_id:vpsId,user_id:ctx.userId,token_hash:'ci-vps-hash',paused:false,
      name:'H454 Hermes VPS personal Commander',platform:'linux'};
    const vpsDevice={ownerId:ctx.userId,socket:{hermesAuthTokenHash:vpsGrant.token_hash},
      info:{deviceId:vpsId,name:vpsGrant.name,platform:'linux',arch:'x64',agentVersion:'2.0.2'},
      tools:['start_process','get_file_info'].map(name=>({name}))};
    const priorGet=hub.get, priorDevice=store.getDevice;
    hub.get=id=>id===vpsId?vpsDevice:priorGet(id);
    store.getDevice=id=>id===vpsId?vpsGrant:priorDevice(id);
    store.listDevices=()=>[vpsGrant]; hub.list=()=>[{deviceId:vpsId}];
    hub.call=async (_id,name,args)=>{
      if (name==='get_file_info') return {content:[{type:'text',text:'isDirectory: true'}]};
      if (name==='start_process' && args.command.startsWith('/usr/bin/python3 -I -c '))
        return {content:[{type:'text',text:'Process 42 exited with code 0\nH1063_GIT_METADATA='+
          Buffer.from(JSON.stringify(syntheticGit)).toString('base64')+'\n'}]};
      if (name==='start_process') return {content:[{type:'text',text:'H454_ROOTS=2|/workspace|/projects/financial-horizon|||\n'}]};
      throw Error('UNEXPECTED_VPS_PROJECT_CALL');
    };
    const linuxResolved=await nextClient.callTool({name:'resolve_workspace',arguments:{project:'fh'}});
    const linuxProject=JSON.parse(linuxResolved.content[0].text);
    if (linuxResolved.isError || linuxProject.git_metadata_status!=='observed_not_attested' ||
        linuxProject.head!==syntheticGit.head || linuxProject.verification_required_before_write!==true)
      throw Error('PERSONAL_LINUX_GIT_OBSERVATION_FAILED');
    store.listDevices=()=>[personalGrant]; hub.list=()=>[{deviceId:personalId}];
    hub.call=invokePersonalProject;
    const missing=await nextClient.callTool({name:'resolve_workspace',arguments:{project:'hermes'}});
    if (!missing.isError || JSON.parse(missing.content[0].text).reason!=='personal_project_unavailable_use_explicit_sandbox')
      throw Error('PERSONAL_FIRST_SILENT_SANDBOX_FALLBACK');
    const sandboxId='h15-win-'+'b'.repeat(12);
    const sandboxGrant={device_id:sandboxId,user_id:ctx.userId,token_hash:'sandbox-hash',paused:false,
      name:'H15 Windows permanent sandbox',platform:'linux/docker'};
    store.listDevices=()=>[personalGrant,sandboxGrant];
    hub.list=()=>[{deviceId:personalId},{deviceId:sandboxId}];
    const beforeExplicit=projectCalls.length;
    const sandbox=await nextClient.callTool({name:'resolve_workspace',arguments:{project:'fh-sandbox'}});
    const sandboxResult=JSON.parse(sandbox.content[0].text);
    if (sandbox.isError || sandboxResult.scope!=='sandbox' || sandboxResult.deviceId!==sandboxId ||
        projectCalls.length!==beforeExplicit) throw Error('EXPLICIT_SANDBOX_ROUTING_FAILED');
    const preferredAgain=await nextClient.callTool({name:'resolve_workspace',arguments:{project:'fh'}});
    if (preferredAgain.isError || JSON.parse(preferredAgain.content[0].text).deviceId!==personalId)
      throw Error('PERSONAL_FIRST_WITH_SANDBOX_FAILED');
    store.listDevices=()=>[sandboxGrant]; hub.list=()=>[{deviceId:sandboxId}];
    const noPersonal=await nextClient.callTool({name:'resolve_workspace',arguments:{project:'fh'}});
    if (!noPersonal.isError || JSON.parse(noPersonal.content[0].text).reason!==
        'personal_device_unavailable_use_explicit_sandbox') throw Error('NO_PERSONAL_SILENT_FALLBACK');
  } finally { await nextClient.close(); await nextServer.close(); }
} finally {
  await client.close();
  await server.close();
  store.db.close();
}
console.log('HERMES_BRC_OWNER_SCOPED_RECENT_CALLS_MCP=PASS');
console.log('HERMES_BRC_SCOPED_USAGE_AND_IDENTITY_MCP=PASS');
console.log('HERMES_BRC_LOCAL_SUPPORT_MCP=PASS');
console.log('HERMES_BRC_BOUNDED_OPERATION_MCP=PASS');

// Verify the compiled hub actually puts the reserved ID on the wire and
// refuses a concurrent reuse before another device message is sent.
const actualHub = new DeviceHub('fixture',()=>{}), sent = [];
const socket = {readyState:1,OPEN:1,send:text=>sent.push(JSON.parse(text)),close:()=>{}};
actualHub.devices.set('synthetic-device',{info:{deviceId:'synthetic-device'},ownerId:'owner',
  tools:[{name:'write_file'}],socket});
const reservedId='c1c69827-4d0a-4dd6-99f2-0616d1a4b759';
const pending=actualHub.call('synthetic-device','write_file',{}, {requestId:reservedId,timeoutMs:10000});
const pendingRejected=pending.catch(error=>error.message);
if (sent.length !== 1 || sent[0].id !== reservedId) throw Error('OPERATION_WIRE_ID_MISMATCH');
await actualHub.call('synthetic-device','write_file',{}, {requestId:reservedId,timeoutMs:10000})
  .then(()=>{throw Error('OPERATION_DUPLICATE_ACCEPTED')}, error=>{
    if (error.message !== 'DUPLICATE_REQUEST_ID') throw error;
  });
if (sent.length !== 1) throw Error('OPERATION_DUPLICATE_SENT');
actualHub.close();
if (await pendingRejected !== 'RELAY_SHUTDOWN') throw Error('OPERATION_SHUTDOWN_STATE_INVALID');
console.log('HERMES_BRC_OPERATION_WIRE_ID=PASS');

// While a synchronous personal call is executing, an application ping can
// remain unread. Hold the exact socket only within the bounded pending window.
const busyHub = new DeviceHub('fixture',()=>{});
let terminated=false;
const busySocket = {readyState:1,OPEN:1,send:()=>{},close:()=>{},terminate:()=>{terminated=true;}};
busyHub.devices.set('busy-device',{info:{deviceId:'busy-device'},ownerId:'owner',
  tools:[{name:'write_file'}],socket:busySocket,lastSeen:Date.now()-60_000});
const busyId='a2c69827-4d0a-4dd6-99f2-0616d1a4b759';
const busyPending=busyHub.call('busy-device','write_file',{}, {requestId:busyId,timeoutMs:120000})
  .catch(error=>error.message);
busyHub.tick();
if (terminated) throw Error('ACTIVE_CALL_HEARTBEAT_EXPIRED_EARLY');
busyHub.pending.get(busyId).startedAt=Date.now()-125_001;
busyHub.tick();
if (!terminated || await busyPending !== 'DEVICE_HEARTBEAT_EXPIRED') throw Error('ACTIVE_CALL_HEARTBEAT_NOT_BOUNDED');
busyHub.close();
const staleHub = new DeviceHub('fixture',()=>{});
let staleTerminated=false;
const oldSocket={readyState:1,OPEN:1,send:()=>{},close:()=>{},terminate:()=>{}};
const replacement={readyState:1,OPEN:1,send:()=>{},close:()=>{},terminate:()=>{staleTerminated=true;}};
const staleDevice={info:{deviceId:'stale-device'},ownerId:'owner',tools:[{name:'write_file'}],
  socket:oldSocket,lastSeen:Date.now()-60_000};
staleHub.devices.set('stale-device',staleDevice);
const stalePending=staleHub.call('stale-device','write_file',{}, {requestId:'b2c69827-4d0a-4dd6-99f2-0616d1a4b759',timeoutMs:120000})
  .catch(error=>error.message);
staleDevice.socket=replacement;
staleHub.tick();
if (!staleTerminated) throw Error('FOREIGN_SOCKET_EXTENDED_HEARTBEAT');
staleHub.close();
await stalePending;
const ceilingHub = new DeviceHub('fixture',()=>{});
let ceilingTerminated=false;
const ceilingSocket={readyState:1,OPEN:1,send:()=>{},close:()=>{},terminate:()=>{ceilingTerminated=true;}};
ceilingHub.devices.set('ceiling-device',{info:{deviceId:'ceiling-device'},ownerId:'owner',
  tools:[{name:'write_file'}],socket:ceilingSocket,lastSeen:Date.now()-171_000});
const ceilingPending=ceilingHub.call('ceiling-device','write_file',{}, {requestId:'d2c69827-4d0a-4dd6-99f2-0616d1a4b759',timeoutMs:120000})
  .catch(error=>error.message);
ceilingHub.tick();
if (!ceilingTerminated || await ceilingPending !== 'DEVICE_HEARTBEAT_EXPIRED') throw Error('HEARTBEAT_SILENCE_CEILING_BYPASSED');
ceilingHub.close();
const revokedHub = new DeviceHub('fixture',()=>{});
let revokedTerminated=false;
const revokedSocket={readyState:1,OPEN:1,send:()=>{},close:()=>{},terminate:()=>{revokedTerminated=true;}};
revokedHub.devices.set('revoked-device',{info:{deviceId:'revoked-device'},ownerId:'owner',
  tools:[{name:'write_file'}],socket:revokedSocket,lastSeen:Date.now()-60_000,isCurrentGrant:()=>false});
const revokedPending=revokedHub.call('revoked-device','write_file',{}, {requestId:'e2c69827-4d0a-4dd6-99f2-0616d1a4b759',timeoutMs:120000})
  .catch(error=>error.message);
revokedHub.tick();
if (!revokedTerminated || await revokedPending !== 'DEVICE_DISCONNECTED') throw Error('REVOKED_BUSY_DEVICE_RETAINED');
revokedHub.close();
console.log('HERMES_BRC_BOUNDED_BUSY_HEARTBEAT=PASS');

// Actual loopback socket: a paused grant closes only its verified connection.
const {supportAction}=await import(pathToFileURL(path.join(root,'packages/relay/dist/mcp/hermes-support.js')).href);
const {once}=await import('node:events');
const WebSocket=requireRelay('ws');
const shutdownServer=new WebSocket.WebSocketServer({host:'127.0.0.1',port:0});
await once(shutdownServer,'listening');
const accepted=once(shutdownServer,'connection');
const shutdownClient=new WebSocket(`ws://127.0.0.1:${shutdownServer.address().port}`);
const [shutdownSocket]=await accepted;
shutdownSocket.hermesAuthTokenHash='fixture-hash';
const shutdownHub=new DeviceHub('fixture',()=>{});
shutdownHub.devices.set('fixture-device',{ownerId:'owner',info:{deviceId:'fixture-device'},
  socket:shutdownSocket,tools:[],lastSeen:Date.now()});
shutdownSocket.on('close',()=>shutdownHub.devices.delete('fixture-device'));
let syntheticPaused=false;
const shutdownAudit=[];
const shutdownStore={getDevice:id=>id==='fixture-device' ?
  {device_id:id,user_id:'owner',token_hash:'fixture-hash',paused:syntheticPaused} : undefined,
  audit:row=>shutdownAudit.push(row)};
const checkShutdown=()=>supportAction('shutdown',{deviceId:'fixture-device'},shutdownStore,'owner',[],shutdownHub);
try {
  if (checkShutdown().status!=='owner_action_required' || shutdownSocket.readyState!==WebSocket.OPEN)
    throw Error('SHUTDOWN_ACTIVE_GRANT_CLOSED');
  syntheticPaused=true;
  const closed=once(shutdownClient,'close');
  const requested=checkShutdown();
  if (requested.status!=='disconnect_unconfirmed' || requested.transport!=='disconnect_requested' ||
      requested.audit!=='intent_recorded' || shutdownAudit.length!==1 || shutdownAudit[0].tool!=='shutdown_request')
    throw Error('SHUTDOWN_TERMINATION_NOT_REQUESTED');
  await Promise.race([closed,new Promise((_,reject)=>{const t=setTimeout(()=>reject(Error('SHUTDOWN_SOCKET_TIMEOUT')),5000);t.unref()})]);
  await new Promise(resolve=>setImmediate(resolve));
  if (checkShutdown().status!=='access_disabled') throw Error('SHUTDOWN_SOCKET_NOT_CLOSED');
} finally {
  shutdownClient.terminate();
  shutdownHub.close();
  await new Promise(resolve=>shutdownServer.close(resolve));
}
console.log('HERMES_PAUSED_DEVICE_LOOPBACK_DISCONNECT=PASS');

console.log('HERMES_BRC_LEGITIMATE_TOOLS_AND_AUDIT=PASS');
console.log('HERMES_BRC_GATEWAY_IMMUTABLE_POLICY_E2E=PASS');
