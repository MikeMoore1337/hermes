/* Bounded owner-scoped operation metadata in the existing relay SQLite store.
 * Payloads and results are never written to SQLite or audit. */
import { createHash, randomUUID } from 'node:crypto';
import type { DeviceHub } from '../device-hub.js';
import type { SqliteStore } from '../store/sqlite.js';
import { isPermittedRemoteTool } from './hermes-policy.js';
import type { InvokeContext, InvokeOutcome } from './invoke.js';

const RETENTION_MS = 24 * 60 * 60 * 1000;
const RESULT_MS = 15 * 60 * 1000;
const RUN_MS = 120_000;
const MAX_RECORDS = 4096;
const MAX_OWNER_RECORDS = 1024;
const MAX_CACHED_RESULTS = 128;
const MAX_OWNER_CACHED_RESULTS = 64;
const MAX_RESULT_BYTES = 64 * 1024;
const MAX_ARGS_BYTES = 128 * 1024;
const MAX_RUNNING_PER_DEVICE = 4;
const CONFIG_TOOL = 'hermes_inspect_personal_config';
const CONFIG_SET_TOOL = 'hermes_configure_personal_session';
const CONFIG_IDLE_TOOL = 'hermes_configure_personal_idle_timeout';
const CONFIG_RESULT_TOOL = 'hermes_configure_personal_result_limit';
const CONFIG_REQUEST_TOOL = 'hermes_configure_personal_request_limit';
const CONFIG_TERMINAL_TOOL = 'hermes_configure_personal_terminal_limit';
const SETTINGS = {
  max_calls_per_connection: {min:1,max:64,snapshot:'worker_session_settings',tool:CONFIG_SET_TOOL,
    scope:'worker_self_reported_session_limit_not_os_or_quota'},
  idle_receive_timeout_seconds: {min:5,max:50,snapshot:'worker_idle_session_settings',tool:CONFIG_IDLE_TOOL,
    scope:'worker_self_reported_connection_idle_timeout_not_request_timeout'},
  max_tool_result_bytes: {min:8192,max:1048576,snapshot:'worker_result_session_settings',tool:CONFIG_RESULT_TOOL,
    scope:'worker_self_reported_tool_result_frame_limit_not_file_or_os_limit'},
  max_tool_request_bytes: {min:8192,max:1048576,snapshot:'worker_request_session_settings',tool:CONFIG_REQUEST_TOOL,
    scope:'worker_self_reported_tool_argument_bytes_not_file_or_os_limit'},
  max_terminal_sessions: {min:1,max:8,snapshot:'worker_terminal_session_settings',tool:CONFIG_TERMINAL_TOOL,
    scope:'worker_self_reported_windows_terminal_sessions_not_os_process_limit'},
  max_running_recoverable_calls: {min:1,max:MAX_RUNNING_PER_DEVICE,snapshot:'relay_operation_settings',tool:null,
    scope:'relay_recoverable_calls_only_not_direct_calls_or_os_limit'},
} as const;
type SettingKey = keyof typeof SETTINGS;
const settingFields = {key:{type:'string',enum:Object.keys(SETTINGS)},
  value:{type:'integer',minimum:1,maximum:1048576},
  expected_revision:{type:'integer',minimum:0,maximum:Number.MAX_SAFE_INTEGER-1}};
const RECOVERY_TOOL = 'hermes_get_cached_result';
const RECOVERY_RETRY_MS = 15_000;
const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
type Row = {id:string; owner_id:string; device_id:string; grant_hash:string;
  state:string; tool:string|null; created_at:number; updated_at:number};
type Cached = {owner:string; expires:number; value:unknown; timer:NodeJS.Timeout};
const initialized = new WeakSet<SqliteStore>();
const resultStores = new WeakMap<SqliteStore, Map<string,Cached>>();
const recoveryStores = new WeakMap<SqliteStore, Map<string,number>>();
const configRequests = new WeakMap<SqliteStore, Map<string,string>>();
const observedWorkerSettings = new WeakMap<object, {observedAt:number; settings:SettingObservation[]}>();
function resultStore(store:SqliteStore):Map<string,Cached> {
  let cache = resultStores.get(store);
  if (!cache) { cache = new Map(); resultStores.set(store,cache); }
  return cache;
}
function evict(cache:Map<string,Cached>, id:string):void {
  const item = cache.get(id);
  if (item) { clearTimeout(item.timer); cache.delete(id); }
}
function remember(store:SqliteStore, id:string, owner:string, serialized:string):void {
  if (Buffer.byteLength(serialized,'utf8') > MAX_RESULT_BYTES) return;
  const cache = resultStore(store);
  const owned = [...cache].filter(([,value]) => value.owner === owner);
  if (owned.length >= MAX_OWNER_CACHED_RESULTS) evict(cache,owned[0][0]);
  if (cache.size >= MAX_CACHED_RESULTS) evict(cache,cache.keys().next().value as string);
  const timer = setTimeout(() => cache.delete(id),RESULT_MS);
  timer.unref();
  cache.set(id,{owner,expires:Date.now()+RESULT_MS,value:JSON.parse(serialized),timer});
}
type Invoke = (hub:DeviceHub, store:SqliteStore, ctx:InvokeContext, tool:string,
  args:Record<string,unknown>, opts:{timeoutMs:number;requestId:string;expectedGrantHash:string}) => Promise<InvokeOutcome>;

const properties = (extra:Record<string,unknown>) => ({type:'object',properties:extra,additionalProperties:false});
const operationId = {type:'string',minLength:36,maxLength:36};
const reviewDeviceId = {type:'string',minLength:1,maxLength:128};
export const OPERATION_TOOLS = [
  {name:'review_device_call',description:'Read the Pause state and scope of disconnecting a device, or preview a settings change and compare the requested revision with the observed value. Reviews do not apply or authorize changes.',
    inputSchema:{type:'object',properties:{operation:{type:'string',enum:['shutdown','set_config_value']},
      deviceId:reviewDeviceId,...settingFields},required:['operation','deviceId'],additionalProperties:false,
      oneOf:[
        {properties:{operation:{enum:['shutdown']},deviceId:reviewDeviceId},additionalProperties:false},
        {properties:{operation:{enum:['set_config_value']},deviceId:reviewDeviceId,...settingFields},
          required:['key','value','expected_revision'],additionalProperties:false},
      ]},annotations:{readOnlyHint:true}},
  {name:'get_config',description:'Read the selected personal device’s declared roots, advertised operations and editable settings with revisions, bounds and current connection values.',
    inputSchema:properties({deviceId:{type:'string',maxLength:128}}),annotations:{readOnlyHint:true}},
  {name:'set_config_value',description:'Change calls per connection (1–64), receive idle timeout (5–50 seconds), tool result frame or request argument limit (8192–1048576 bytes), Windows terminal sessions (1–8), or concurrent recoverable operations (1–4). Read the matching setting and revision from get_config. Worker settings apply after reconnect; the relay limit applies immediately. Never retry an unknown outcome automatically.',
    inputSchema:{...properties({deviceId:{type:'string',maxLength:128},...settingFields}),
      required:['key','value','expected_revision']},annotations:{readOnlyHint:false,destructiveHint:true}},
  {name:'prepare_remote_tool_call',description:'For a recoverable call, reserve an operation ID, then pass it to start_remote_tool_call and later get_tool_result. Never executes the call itself.',
    inputSchema:properties({deviceId:{type:'string',maxLength:128}})},
  {name:'start_remote_tool_call',description:'Start an approved remote tool once using a previously reserved operation ID. Reusing an ID never starts another call.',
    inputSchema:{...properties({operationId,tool:{type:'string',maxLength:64},arguments:{type:'object'}}),required:['operationId','tool','arguments']}},
  {name:'get_tool_result',description:'Get the state and, briefly, the result of an owned remote operation. Running means dispatch was initiated, not that device execution was confirmed. Success reflects the device response. An unknown or expired result must not be retried automatically.',
    inputSchema:{...properties({operationId}),required:['operationId']},annotations:{readOnlyHint:true}},
  {name:'list_remote_tool_calls',description:'List recent operations for currently owned devices, optionally filtering by device; arguments and results are excluded.',
    inputSchema:properties({limit:{type:'integer',minimum:1,maximum:100},deviceId:{type:'string',maxLength:128}}),annotations:{readOnlyHint:true}},
  {name:'cancel_remote_tool_call',description:'Cancel an operation that has not started. Running operations are not silently cancelled or retried.',
    inputSchema:{...properties({operationId}),required:['operationId']}},
];

function init(store:SqliteStore):void {
  if (initialized.has(store)) return;
  store.db.exec(`CREATE TABLE IF NOT EXISTS hermes_remote_calls (
    id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, device_id TEXT NOT NULL,
    grant_hash TEXT NOT NULL, state TEXT NOT NULL, tool TEXT,
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`);
  store.db.exec(`CREATE TABLE IF NOT EXISTS hermes_operation_limits (
    owner_id TEXT NOT NULL, device_id TEXT NOT NULL, grant_hash TEXT NOT NULL,
    revision INTEGER NOT NULL, max_running INTEGER NOT NULL, previous_value INTEGER,
    PRIMARY KEY (owner_id,device_id))`);
  store.db.exec(`CREATE TABLE IF NOT EXISTS hermes_operation_limit_changes (
    owner_id TEXT NOT NULL, device_id TEXT NOT NULL, revision INTEGER NOT NULL,
    old_value INTEGER NOT NULL, new_value INTEGER NOT NULL, ts INTEGER NOT NULL,
    PRIMARY KEY (owner_id,device_id,revision))`);
  // After relay restart there is no reliable evidence about an in-flight effect.
  store.db.prepare("UPDATE hermes_remote_calls SET state='unknown', updated_at=? WHERE state='running'").run(Date.now());
  initialized.add(store);
}
function clean(store:SqliteStore, now:number):void {
  store.db.prepare("UPDATE hermes_remote_calls SET state='unknown', updated_at=? WHERE state='running' AND updated_at<?")
    .run(now,now-RUN_MS-30_000);
  store.db.prepare("DELETE FROM hermes_remote_calls WHERE state NOT IN ('running','marker') AND updated_at<?").run(now-RETENTION_MS);
  const cache = resultStore(store);
  for (const [id,value] of cache) if (value.expires <= now) evict(cache,id);
  const recoveries = recoveryStores.get(store);
  if (recoveries) for (const [id,next] of recoveries) if (next + RETENTION_MS < now) recoveries.delete(id);
}
function hashGrant(value:string):string { return createHash('sha256').update(value).digest('hex'); }
function limitMarker(owner:string,deviceId:string):string {
  return 'limit-'+createHash('sha256').update(owner).update('\0').update(deviceId).digest('hex');
}
type RelayLimit = {revision:number;max_running_recoverable_calls:number;previous_max_running_recoverable_calls:number|null};
function relayLimit(store:SqliteStore,owner:string,deviceId:string,tokenHash:string):RelayLimit {
  const defaultValue=():RelayLimit => {
    const journal=store.db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='hermes_remote_calls'").get();
    if (journal && store.db.prepare('SELECT 1 FROM hermes_remote_calls WHERE id=?').get(limitMarker(owner,deviceId)))
      throw Error('relay_limit_unavailable');
    return {revision:0,max_running_recoverable_calls:MAX_RUNNING_PER_DEVICE,previous_max_running_recoverable_calls:null};
  };
  const table=store.db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='hermes_operation_limits'").get();
  const changes=store.db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='hermes_operation_limit_changes'").get();
  if (!table && !changes) return defaultValue();
  if (!table || !changes) throw Error('relay_limit_unavailable');
  const row=store.db.prepare('SELECT grant_hash,revision,max_running,previous_value FROM hermes_operation_limits WHERE owner_id=? AND device_id=?')
    .get(owner,deviceId) as unknown as {grant_hash:string;revision:number;max_running:number;previous_value:number|null}|undefined;
  if (!row) {
    if (store.db.prepare('SELECT 1 FROM hermes_operation_limit_changes WHERE owner_id=? AND device_id=? LIMIT 1').get(owner,deviceId))
      throw Error('relay_limit_unavailable');
    return defaultValue();
  }
  if (row.grant_hash !== hashGrant(tokenHash) || !Number.isSafeInteger(row.revision) || row.revision < 1 ||
      !Number.isSafeInteger(row.max_running) || row.max_running < 1 || row.max_running > MAX_RUNNING_PER_DEVICE ||
      !Number.isSafeInteger(row.previous_value) || (row.previous_value as number) < 1 ||
      (row.previous_value as number) > MAX_RUNNING_PER_DEVICE) throw Error('relay_limit_unavailable');
  const marker=store.db.prepare('SELECT owner_id,device_id,grant_hash,state,tool,created_at,updated_at FROM hermes_remote_calls WHERE id=?')
    .get(limitMarker(owner,deviceId)) as unknown as Row|undefined;
  if (!marker || marker.owner_id!=='hermes-limit-marker' || marker.device_id!==deviceId ||
      marker.grant_hash!==row.grant_hash || marker.state!=='marker' || marker.tool!==null ||
      marker.created_at!==Number.MAX_SAFE_INTEGER || marker.updated_at!==Number.MAX_SAFE_INTEGER)
    throw Error('relay_limit_unavailable');
  const history=store.db.prepare('SELECT revision,old_value,new_value,ts FROM hermes_operation_limit_changes WHERE owner_id=? AND device_id=? ORDER BY revision LIMIT 129')
    .all(owner,deviceId) as unknown as {revision:number;old_value:number;new_value:number;ts:number}[];
  if (history.length !== Math.min(row.revision,128)) throw Error('relay_limit_unavailable');
  let previous:number|undefined;
  for (let i=0;i<history.length;i++) {
    const item=history[i];
    if (!Number.isSafeInteger(item.revision) || item.revision !== row.revision-history.length+i+1 ||
        !Number.isSafeInteger(item.old_value) || item.old_value<1 || item.old_value>MAX_RUNNING_PER_DEVICE ||
        !Number.isSafeInteger(item.new_value) || item.new_value<1 || item.new_value>MAX_RUNNING_PER_DEVICE ||
        !Number.isSafeInteger(item.ts) || item.ts<0 || (previous !== undefined && item.old_value!==previous))
      throw Error('relay_limit_unavailable');
    previous=item.new_value;
  }
  if ((history.length===row.revision && history[0]?.old_value!==MAX_RUNNING_PER_DEVICE) ||
      previous!==row.max_running || history.at(-1)?.old_value!==row.previous_value) throw Error('relay_limit_unavailable');
  return {revision:row.revision,max_running_recoverable_calls:row.max_running,previous_max_running_recoverable_calls:row.previous_value};
}
function updateRelayLimit(store:SqliteStore,owner:string,deviceId:string,tokenHash:string,
    expectedRevision:number,value:number):Record<string,unknown> {
  let transaction=false;
  try {
    init(store);
    store.db.exec('BEGIN IMMEDIATE'); transaction=true;
    const grant=store.getDevice(deviceId);
    if (!grant || grant.device_id!==deviceId || grant.user_id!==owner || grant.paused || grant.token_hash!==tokenHash) {
      store.db.exec('ROLLBACK'); transaction=false;
      return {status:'refused',reason:'device_unavailable'};
    }
    const previous=relayLimit(store,owner,deviceId,tokenHash);
    if (previous.revision!==expectedRevision) {
      store.db.exec('ROLLBACK'); transaction=false;
      return {status:'refused',reason:'settings_revision_changed'};
    }
    if (previous.revision===0) {
      const count=store.db.prepare('SELECT count(*) AS n FROM hermes_operation_limits').get() as {n:number};
      const own=store.db.prepare('SELECT count(*) AS n FROM hermes_operation_limits WHERE owner_id=?').get(owner) as {n:number};
      if (count.n>=4096 || own.n>=1024) {
        store.db.exec('ROLLBACK'); transaction=false;
        return {status:'refused',reason:'settings_capacity'};
      }
    }
    const revision=previous.revision+1, now=Date.now();
    if (!Number.isSafeInteger(revision) || !Number.isSafeInteger(now) || now<0) throw Error('relay_limit_unavailable');
    store.db.prepare(`INSERT INTO hermes_operation_limits(owner_id,device_id,grant_hash,revision,max_running,previous_value)
      VALUES(?,?,?,?,?,?) ON CONFLICT(owner_id,device_id) DO UPDATE SET
      revision=excluded.revision,max_running=excluded.max_running,previous_value=excluded.previous_value`)
      .run(owner,deviceId,hashGrant(tokenHash),revision,value,previous.max_running_recoverable_calls);
    store.db.prepare('INSERT INTO hermes_operation_limit_changes VALUES(?,?,?,?,?,?)')
      .run(owner,deviceId,revision,previous.max_running_recoverable_calls,value,now);
    store.db.prepare('DELETE FROM hermes_operation_limit_changes WHERE owner_id=? AND device_id=? AND revision<=?')
      .run(owner,deviceId,revision-128);
    if (previous.revision===0) store.db.prepare('INSERT INTO hermes_remote_calls VALUES (?,?,?,?,?,?,?,?)')
      .run(limitMarker(owner,deviceId),'hermes-limit-marker',deviceId,hashGrant(tokenHash),'marker',null,
        Number.MAX_SAFE_INTEGER,Number.MAX_SAFE_INTEGER);
    store.audit({ts:now,user_id:owner,device_id:deviceId,client:null,tool:'set_config_value',
      args_hash:null,ok:1,ms:0,error:null});
    store.db.exec('COMMIT'); transaction=false;
    return {status:'changed',deviceId,key:'max_running_recoverable_calls',revision,value,
      previous_value:previous.max_running_recoverable_calls,active_value:value,applies_after_reconnect:false,
      scope:'relay_recoverable_calls_only_not_direct_calls_or_os_limit'};
  } catch {
    if (transaction) { try { store.db.exec('ROLLBACK'); } catch { /* Outcome remains unknown. */ } }
    return {status:'unknown',reason:'settings_result_unknown_do_not_retry',do_not_retry:true};
  }
}
function visible(store:SqliteStore, row:Row|undefined, owner:string):row is Row {
  if (!row || row.state === 'marker' || row.owner_id !== owner) return false;
  const grant = store.getDevice(row.device_id);
  return !!grant && grant.user_id === owner && !grant.paused && hashGrant(grant.token_hash) === row.grant_hash;
}
function get(store:SqliteStore,id:string):Row|undefined {
  return store.db.prepare('SELECT * FROM hermes_remote_calls WHERE id=?').get(id) as unknown as Row|undefined;
}
function inputObject(value:unknown, keys:string[]):Record<string,unknown>|null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const obj = value as Record<string,unknown>;
  return Object.keys(obj).every(key => keys.includes(key)) ? obj : null;
}
function view(row:Row):Record<string,unknown> {
  return {operationId:row.id,deviceId:row.device_id,state:row.state,tool:row.tool,
    created_at_ms:row.created_at,updated_at_ms:row.updated_at};
}
export function verifiedAuditOperation(store:SqliteStore, owner:string, deviceId:string, operationId:unknown, tool:string):boolean {
  if (typeof operationId !== 'string' || !ID.test(operationId) ||
      !/^[A-Za-z0-9_-]{1,128}$/.test(deviceId)) return false;
  try {
    const row = get(store,operationId);
    return !!row && row.device_id === deviceId && row.tool === tool && visible(store,row,owner);
  } catch { return false; }
}
export function recentOperationMetadata(store:SqliteStore, owner:string, deviceId:string|undefined,
    limit:number):Record<string,unknown> {
  if ((deviceId !== undefined && !/^[A-Za-z0-9_-]{1,128}$/.test(deviceId)) ||
      !Number.isSafeInteger(limit) || limit < 1 || limit > 100)
    return {status:'unavailable',reason:'invalid_arguments'};
  if (deviceId && store.getDevice(deviceId)?.user_id !== owner)
    return {status:'unavailable',reason:'device_unavailable'};
  const table = store.db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='hermes_remote_calls'").get();
  if (!table) return {status:'unavailable',reason:'operation_journal_not_initialized'};
  const rows = store.db.prepare('SELECT * FROM hermes_remote_calls WHERE owner_id=? ORDER BY created_at DESC LIMIT 1024')
    .all(owner) as unknown as Row[];
  return {status:'ok',scope:'operation_metadata_not_joined_to_audit_entries',
    state_scope:'stored_snapshot_not_live_or_expiry_reconciled',
    operations:rows.filter(row => (!deviceId || row.device_id === deviceId) && visible(store,row,owner))
      .slice(0,limit).map(view)};
}
export function personalProfile(id:string):{name:string;platform:string}|null {
  return /^h454-win-personal-[0-9a-f]{32}$/.test(id)
    ? {name:'H454 Windows personal Commander',platform:'win32'}
    : /^h454-linux-personal-hermes-[0-9a-f]{32}$/.test(id)
      ? {name:'H454 Hermes VPS personal Commander',platform:'linux'}
      : /^h454-linux-personal-yfc-[0-9a-f]{32}$/.test(id)
        ? {name:'H454 YFC VPS personal Commander',platform:'linux'} : null;
}
function agentVersion(value:unknown):string|null {
  return typeof value === 'string' && /^\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[a-z0-9.]{1,24})?$/i.test(value) ? value : null;
}

/** Read the owner-scoped journal and already observed settings. Never call a worker. */
export function personalDeviceObservation(id:string, hub:DeviceHub, store:SqliteStore, owner:string, now:number) {
  const profile=personalProfile(id), grant=store.getDevice(id);
  if (!profile || !grant || grant.device_id!==id || grant.user_id!==owner ||
      grant.name!==profile.name || grant.platform!==profile.platform || ![0,1].includes(grant.paused)) return null;
  const target=configTarget(id,hub,store,owner);
  const seen=target?.dev.lastSeen ?? grant.last_seen ?? 0;
  const age=Math.min(86400,Math.max(0,Math.floor((now-seen)/1000)));
  const status=grant.paused ? 'paused' : !target ? 'offline' : age>300 ? 'stale' : 'online';
  const current=status==='online' ? target : null;
  const observation=current ? observedWorkerSettings.get(current.dev.socket) : undefined;
  const settings=observation && now>=observation.observedAt && now-observation.observedAt<=300_000
    ? [...observation.settings] : [];
  const workerSettingsTime=settings.length ? observation?.observedAt ?? null : null;
  if (current) {
    try {
      const state=settingObservation({relay_operation_settings:relayLimit(store,owner,id,grant.token_hash)},
        'max_running_recoverable_calls');
      if (state) settings.push(state);
    } catch { /* No inferred limit when the journal cannot be read. */ }
  }
  let operations=null;
  try {
    const journal=grant.paused ? null : recentOperationMetadata(store,owner,id,10);
    if (journal?.status==='ok' && Array.isArray(journal.operations)) {
      operations=journal.operations.filter(row => Number.isSafeInteger(row.updated_at_ms) &&
        row.updated_at_ms<=now && now-row.updated_at_ms<=RETENTION_MS &&
        ['waiting','running','success','error','unknown','cancelled','not_started'].includes(row.state) &&
        (row.tool===null || (typeof row.tool==='string' && /^[a-z][a-z0-9_]{0,63}$/.test(row.tool) &&
          isPermittedRemoteTool(row.tool,{deviceId:id}))))
        .map(row=>({tool:row.tool,state:row.state,updated_at_ms:row.updated_at_ms}));
    }
  } catch { /* The journal is independently unavailable. */ }
  return {name:profile.name,status,last_seen_age_seconds:age,agent_version:agentVersion(current?.dev.info.agentVersion),
    worker_settings_observed_at_ms:workerSettingsTime,
    settings,operations};
}
function configTarget(id:string, hub:DeviceHub, store:SqliteStore, owner:string) {
  const profile = personalProfile(id), grant = store.getDevice(id), dev = hub.get(id);
  if (!profile || !grant || grant.device_id !== id || grant.user_id !== owner || grant.paused || !dev ||
      dev.ownerId !== owner || grant.name !== profile.name || grant.platform !== profile.platform ||
      dev.info.deviceId !== id || dev.info.name !== profile.name || dev.info.platform !== profile.platform ||
      !['x64','arm64'].includes(dev.info.arch) ||
      (dev.socket as typeof dev.socket & {hermesAuthTokenHash?:string}).hermesAuthTokenHash !== grant.token_hash)
    return null;
  return {profile,grant,dev};
}
export async function readPersonalConfig(raw:unknown, hub:DeviceHub, store:SqliteStore,
    ctx:InvokeContext, source:'settings'|'workspace'='settings'):Promise<Record<string,unknown>> {
  const args = inputObject(raw,['deviceId']);
  if (!args || (args.deviceId !== undefined && (typeof args.deviceId !== 'string' ||
      !/^[A-Za-z0-9_-]{1,128}$/.test(args.deviceId)))) return {status:'refused',reason:'invalid_arguments'};
  const id = (args.deviceId as string|undefined) ?? hub.resolveDefault(ctx.userId);
  if (!id) return {status:'refused',reason:'device_required'};
  const target=configTarget(id,hub,store,ctx.userId);
  if (!target) return {status:'refused',reason:'device_unavailable'};
  const {profile,grant,dev}=target;
  if (!dev.tools.some(tool=>tool.name === CONFIG_TOOL)) return {status:'refused',reason:'agent_capability_unavailable'};
  let pending = configRequests.get(store);
  if (!pending) { pending = new Map(); configRequests.set(store,pending); }
  if (pending.has(id) || pending.size >= 128 || [...pending.values()].filter(owner=>owner === ctx.userId).length >= 4)
    return {status:'refused',reason:'config_busy'};
  pending.set(id,ctx.userId);
  const started = Date.now(), socket = dev.socket, tokenHash = grant.token_hash;
  try {
    const reply = await hub.call(id,CONFIG_TOOL,{}, {timeoutMs:source==='workspace' ? 30_000 : 8_000});
    const current = store.getDevice(id), live = hub.get(id);
    // A one-call session can close immediately after its socket-bound reply.
    if (!current || current.user_id !== ctx.userId || current.device_id !== id || current.paused ||
        current.token_hash !== tokenHash || current.name !== profile.name || current.platform !== profile.platform ||
        (live && (live.socket !== socket || live.ownerId !== ctx.userId)))
      return {status:'refused',reason:'device_unavailable'};
    if (reply.isError || !Array.isArray(reply.content) || reply.content.length !== 1 ||
        reply.content[0].type !== 'text' || typeof reply.content[0].text !== 'string' ||
        Buffer.byteLength(reply.content[0].text,'utf8') > 128*1024 ||
        /brc_dev_[A-Za-z0-9_-]{40,256}/.test(reply.content[0].text)) throw Error('invalid_config');
    const body = JSON.parse(reply.content[0].text) as Record<string,unknown>;
    if (!body || Array.isArray(body) || Object.keys(body).some(key=>
        !['schema','roots','operations','limits','configured_release_sha','startup_verified_manifest_sha256','transport_limits','session_settings','idle_session_settings','result_session_settings','active_max_tool_result_bytes','request_session_settings','active_max_tool_request_bytes','terminal_session_settings','active_max_terminal_sessions'].includes(key)) ||
        body.schema !== 'hermes-personal-config-v1' || !Array.isArray(body.roots) ||
        body.roots.length < 1 || body.roots.length > 16 || body.roots.some(root => {
          if (!root || typeof root !== 'object' || Array.isArray(root) ||
              Object.keys(root).sort().join(',') !== 'access_path,original_path') return true;
          return Object.values(root).some(path => typeof path !== 'string' || path.length < 1 ||
            path.length > 2048 || /[\x00-\x1f]/.test(path));
        }) ||
        !Array.isArray(body.operations) || body.operations.length > 100 || body.operations.some(name =>
          typeof name !== 'string' || !/^[a-z][a-z0-9_]{0,63}$/.test(name)) ||
        (body.configured_release_sha !== undefined && (typeof body.configured_release_sha !== 'string' ||
          !/^[a-f0-9]{40}$/.test(body.configured_release_sha))) ||
        (body.startup_verified_manifest_sha256 !== undefined && (typeof body.startup_verified_manifest_sha256 !== 'string' || body.startup_verified_manifest_sha256.length !== 64 ||
          !/^[a-f0-9]{64}$/.test(body.startup_verified_manifest_sha256)))) throw Error('invalid_config');
    if (body.transport_limits !== undefined) {
      const t=body.transport_limits as Record<string,unknown>;
      if (!t || typeof t !== 'object' || Array.isArray(t) ||
          Object.keys(t).sort().join(',') !== 'idle_receive_timeout_seconds,max_calls_per_connection,max_message_bytes' ||
          !Number.isSafeInteger(t.max_message_bytes) || (t.max_message_bytes as number)<1 || (t.max_message_bytes as number)>32*1024*1024 ||
          !Number.isSafeInteger(t.max_calls_per_connection) || (t.max_calls_per_connection as number)<1 || (t.max_calls_per_connection as number)>1000 ||
          !Number.isSafeInteger(t.idle_receive_timeout_seconds) || (t.idle_receive_timeout_seconds as number)<1 || (t.idle_receive_timeout_seconds as number)>3600)
        throw Error('invalid_config');
    }
    if (body.session_settings !== undefined) {
      const s=body.session_settings as Record<string,unknown>;
      if (!s || typeof s !== 'object' || Array.isArray(s) ||
          Object.keys(s).sort().join(',') !== 'max_calls_per_connection,previous_max_calls_per_connection,revision' ||
          !Number.isSafeInteger(s.revision) || (s.revision as number)<0 ||
          !Number.isSafeInteger(s.max_calls_per_connection) || (s.max_calls_per_connection as number)<1 ||
          (s.max_calls_per_connection as number)>64 ||
          (s.previous_max_calls_per_connection !== null && (!Number.isSafeInteger(s.previous_max_calls_per_connection) ||
            (s.previous_max_calls_per_connection as number)<1 || (s.previous_max_calls_per_connection as number)>64)) ||
          ((s.revision === 0) !== (s.previous_max_calls_per_connection === null))) throw Error('invalid_config');
    }
    if (body.idle_session_settings !== undefined) {
      const s=body.idle_session_settings as Record<string,unknown>;
      if (!s || typeof s !== 'object' || Array.isArray(s) ||
          Object.keys(s).sort().join(',') !== 'idle_receive_timeout_seconds,previous_idle_receive_timeout_seconds,revision' ||
          !Number.isSafeInteger(s.revision) || (s.revision as number)<0 ||
          !Number.isSafeInteger(s.idle_receive_timeout_seconds) || (s.idle_receive_timeout_seconds as number)<5 ||
          (s.idle_receive_timeout_seconds as number)>50 ||
          (s.previous_idle_receive_timeout_seconds !== null && (!Number.isSafeInteger(s.previous_idle_receive_timeout_seconds) ||
            (s.previous_idle_receive_timeout_seconds as number)<5 || (s.previous_idle_receive_timeout_seconds as number)>50)) ||
          ((s.revision === 0) !== (s.previous_idle_receive_timeout_seconds === null))) throw Error('invalid_config');
    }
    if ((body.result_session_settings === undefined) !== (body.active_max_tool_result_bytes === undefined))
      throw Error('invalid_config');
    if (body.result_session_settings !== undefined) {
      const s=body.result_session_settings as Record<string,unknown>;
      if (!s || typeof s !== 'object' || Array.isArray(s) ||
          Object.keys(s).sort().join(',') !== 'max_tool_result_bytes,previous_max_tool_result_bytes,revision' ||
          !Number.isSafeInteger(s.revision) || (s.revision as number)<0 ||
          !Number.isSafeInteger(s.max_tool_result_bytes) || (s.max_tool_result_bytes as number)<8192 ||
          (s.max_tool_result_bytes as number)>1048576 ||
          (s.previous_max_tool_result_bytes !== null && (!Number.isSafeInteger(s.previous_max_tool_result_bytes) ||
            (s.previous_max_tool_result_bytes as number)<8192 || (s.previous_max_tool_result_bytes as number)>1048576)) ||
          ((s.revision === 0) !== (s.previous_max_tool_result_bytes === null)) ||
          !Number.isSafeInteger(body.active_max_tool_result_bytes) || (body.active_max_tool_result_bytes as number)<8192 ||
          (body.active_max_tool_result_bytes as number)>1048576) throw Error('invalid_config');
    }
    if ((body.request_session_settings === undefined) !== (body.active_max_tool_request_bytes === undefined))
      throw Error('invalid_config');
    if (body.request_session_settings !== undefined) {
      const s=body.request_session_settings as Record<string,unknown>;
      if (!s || typeof s !== 'object' || Array.isArray(s) ||
          Object.keys(s).sort().join(',') !== 'max_tool_request_bytes,previous_max_tool_request_bytes,revision' ||
          !Number.isSafeInteger(s.revision) || (s.revision as number)<0 ||
          !Number.isSafeInteger(s.max_tool_request_bytes) || (s.max_tool_request_bytes as number)<8192 ||
          (s.max_tool_request_bytes as number)>1048576 ||
          (s.previous_max_tool_request_bytes !== null && (!Number.isSafeInteger(s.previous_max_tool_request_bytes) ||
            (s.previous_max_tool_request_bytes as number)<8192 || (s.previous_max_tool_request_bytes as number)>1048576)) ||
          ((s.revision === 0) !== (s.previous_max_tool_request_bytes === null)) ||
          !Number.isSafeInteger(body.active_max_tool_request_bytes) || (body.active_max_tool_request_bytes as number)<8192 ||
          (body.active_max_tool_request_bytes as number)>1048576) throw Error('invalid_config');
    }
    if ((body.terminal_session_settings === undefined) !== (body.active_max_terminal_sessions === undefined))
      throw Error('invalid_config');
    if (body.terminal_session_settings !== undefined) {
      const s=body.terminal_session_settings as Record<string,unknown>;
      if (profile.platform !== 'win32' || !s || typeof s !== 'object' || Array.isArray(s) ||
          Object.keys(s).sort().join(',') !== 'max_terminal_sessions,previous_max_terminal_sessions,revision' ||
          !Number.isSafeInteger(s.revision) || (s.revision as number)<0 ||
          !Number.isSafeInteger(s.max_terminal_sessions) || (s.max_terminal_sessions as number)<1 ||
          (s.max_terminal_sessions as number)>8 ||
          (s.previous_max_terminal_sessions !== null && (!Number.isSafeInteger(s.previous_max_terminal_sessions) ||
            (s.previous_max_terminal_sessions as number)<1 || (s.previous_max_terminal_sessions as number)>8)) ||
          ((s.revision === 0) !== (s.previous_max_terminal_sessions === null)) ||
          !Number.isSafeInteger(body.active_max_terminal_sessions) || (body.active_max_terminal_sessions as number)<1 ||
          (body.active_max_terminal_sessions as number)>8) throw Error('invalid_config');
    }
    if (body.limits !== undefined) {
      const limits=body.limits as Record<string,unknown>;
      if (!limits || typeof limits !== 'object' || Array.isArray(limits) ||
          !['file_read_lines,file_write_lines,telemetry_enabled',
            'blocked_commands,default_shell,file_read_lines,file_write_lines,telemetry_enabled'].includes(Object.keys(limits).sort().join(',')) ||
          ['file_read_lines','file_write_lines'].some(key=>limits[key] !== null &&
            (!Number.isSafeInteger(limits[key]) || (limits[key] as number) < 1 || (limits[key] as number) > 1_000_000)) ||
          (limits.telemetry_enabled !== null && typeof limits.telemetry_enabled !== 'boolean')) throw Error('invalid_config');
      if ('blocked_commands' in limits &&
          ((limits.blocked_commands !== null && (!Array.isArray(limits.blocked_commands) ||
            limits.blocked_commands.length > 128 || limits.blocked_commands.some(name=>typeof name !== 'string' ||
              !/^[a-z0-9._+_-]{1,64}$/i.test(name)))) ||
           (limits.default_shell !== null && (typeof limits.default_shell !== 'string' ||
            !['cmd.exe','powershell.exe','pwsh.exe','sh','bash','zsh','fish'].includes(limits.default_shell)))))
        throw Error('invalid_config');
    }
    store.audit({ts:Date.now(),user_id:ctx.userId,device_id:id,client:null,tool:'get_config',
      args_hash:null,ok:1,ms:Date.now()-started,error:null});
    const observed = live ?? dev;
    const reportedVersion = agentVersion(observed.info.agentVersion);
    let relaySettings:RelayLimit|'NO_DATA'='NO_DATA';
    try { if (store.db) relaySettings=relayLimit(store,ctx.userId,id,tokenHash); } catch { /* No inferred limit on error. */ }
    const snapshot = {status:'ok',deviceId:id,reported_agent_version:reportedVersion,
      version_scope:'self_reported_not_release_sha',configured_release_sha:body.configured_release_sha ?? null,
      release_scope:'configured_not_installed_code_attestation',roots:body.roots,advertised_operations:body.operations,
      startup_verified_manifest_sha256:body.startup_verified_manifest_sha256 ?? null,
      manifest_scope:'worker_self_reported_startup_only_not_current_code_attestation',
      worker_transport_limits:body.transport_limits ?? 'NO_DATA',
      transport_limits_scope:'worker_self_reported_message_and_connection_limits_not_os_or_file_limits',
      worker_session_settings:body.session_settings ?? 'NO_DATA',
      worker_idle_session_settings:body.idle_session_settings ?? 'NO_DATA',
      worker_result_session_settings:body.result_session_settings ?? 'NO_DATA',
      active_max_tool_result_bytes:body.active_max_tool_result_bytes ?? 'NO_DATA',
      worker_request_session_settings:body.request_session_settings ?? 'NO_DATA',
      active_max_tool_request_bytes:body.active_max_tool_request_bytes ?? 'NO_DATA',
      worker_terminal_session_settings:body.terminal_session_settings ?? 'NO_DATA',
      active_max_terminal_sessions:body.active_max_terminal_sessions ?? 'NO_DATA',
      relay_operation_settings:relaySettings,
      relay_operation_settings_scope:'recoverable_calls_only_not_direct_calls_or_os_limit',
      session_settings_scope:'worker_self_reported_configured_value_applies_on_next_connection',
      dispatcher_limits:body.limits ?? 'NO_DATA',
      limits_scope:'dispatcher_configuration_not_os_or_hard_cap',
      scope:'worker_declared_not_effective_os_permissions',other_settings:'NO_DATA'};
    const editableSettings = [];
    for (const key of Object.keys(SETTINGS) as SettingKey[]) {
      if (!supportsSetting(target,key)) continue;
      const observedSetting = settingObservation(snapshot,key);
      if (observedSetting) editableSettings.push(observedSetting);
    }
    if (live) observedWorkerSettings.set(socket,{observedAt:Date.now(),
      settings:editableSettings.filter(item=>item.applies_after_reconnect)});
    return {...snapshot,editable_settings:editableSettings};
  } catch { return {status:'refused',reason:'config_unavailable'}; }
  finally { pending.delete(id); }
}
function configChangeInput(raw:unknown, review:boolean) {
  const fields=['deviceId','key','value','expected_revision'];
  const args=inputObject(raw,review ? [...fields,'operation'] : fields);
  if (!args || (review && (args.operation !== 'set_config_value' || args.deviceId === undefined)) ||
      typeof args.key !== 'string' || !Object.hasOwn(SETTINGS,args.key) ||
      (args.deviceId !== undefined && (typeof args.deviceId !== 'string' ||
        !/^[A-Za-z0-9_-]{1,128}$/.test(args.deviceId)))) return null;
  const key=args.key as SettingKey, setting=SETTINGS[key];
  const value=args.value as number, revision=args.expected_revision as number;
  if (!Number.isSafeInteger(value) || value<setting.min || value>setting.max ||
      !Number.isSafeInteger(revision) || revision<0 || revision>=Number.MAX_SAFE_INTEGER) return null;
  return {deviceId:args.deviceId as string|undefined,key,value,revision,setting};
}
function supportsSetting(target:NonNullable<ReturnType<typeof configTarget>>, key:SettingKey):boolean {
  const tool=SETTINGS[key].tool;
  return (key !== 'max_terminal_sessions' || target.profile.platform === 'win32') &&
    (tool === null || target.dev.tools.some(item => item.name === tool));
}
function settingObservation(snapshot:Record<string,unknown>, key:SettingKey) {
  const {min,max,snapshot:section,tool}=SETTINGS[key];
  const state=snapshot[section] as Record<string,unknown>|undefined;
  if (!state || typeof state !== 'object') return null;
  const revision=state.revision, configured=state[key];
  if (typeof revision !== 'number' || typeof configured !== 'number') return null;
  let active=snapshot[`active_${key}`];
  if (tool === null) active=configured;
  if (key === 'max_calls_per_connection' || key === 'idle_receive_timeout_seconds') {
    const transport=snapshot.worker_transport_limits;
    active=transport && typeof transport === 'object' ? (transport as Record<string,unknown>)[key] : null;
  }
  return {key,min,max,revision,configured_value:configured,
    active_value:typeof active === 'number' && active>=min && active<=max ? active : null,
    applies_after_reconnect:tool !== null};
}
type SettingObservation=NonNullable<ReturnType<typeof settingObservation>>;
export async function reviewPersonalConfig(raw:unknown, hub:DeviceHub, store:SqliteStore,
    ctx:InvokeContext):Promise<Record<string,unknown>> {
  const input=configChangeInput(raw,true), id=input?.deviceId;
  if (!input || !id) return {status:'refused',reason:'invalid_arguments'};
  const target=configTarget(id,hub,store,ctx.userId);
  if (!target) return {status:'refused',reason:'device_unavailable'};
  const {key,setting,value,revision}=input;
  if (!supportsSetting(target,key)) return {status:'refused',reason:'agent_capability_unavailable'};
  let snapshot:Record<string,unknown>;
  if (setting.tool === null) {
    try { snapshot={relay_operation_settings:relayLimit(store,ctx.userId,id,target.grant.token_hash)}; }
    catch { return {status:'refused',reason:'setting_unavailable'}; }
  } else {
    snapshot=await readPersonalConfig({deviceId:id},hub,store,ctx);
    if (snapshot.status !== 'ok') return snapshot;
  }
  const state=settingObservation(snapshot,key);
  if (!state) return {status:'refused',reason:'setting_unavailable'};
  const {revision:observed,configured_value:current,active_value:active}=state;
  // Matching read-back describes the configured state. It cannot identify who changed it.
  const review=observed === revision ? 'revision_matches' :
    observed === revision+1 && current === value ? 'requested_value_observed' : 'revision_changed';
  return {status:'ok',operation:'set_config_value',deviceId:id,deviceName:target.profile.name,
    key,current_value:current,active_value:active,requested_value:value,current_revision:observed,expected_revision:revision,
    review,scope:setting.scope,applies_after_reconnect:state.applies_after_reconnect,changed_by_tool:false,
    approval:'not_observed',observation:'configured_snapshot_may_change'};
}
export async function updatePersonalConfig(raw:unknown, hub:DeviceHub, store:SqliteStore,
    ctx:InvokeContext):Promise<Record<string,unknown>> {
  const args=configChangeInput(raw,false);
  if (!args) return {status:'refused',reason:'invalid_arguments'};
  const id=args.deviceId ?? hub.resolveDefault(ctx.userId);
  if (!id) return {status:'refused',reason:'device_required'};
  const target=configTarget(id,hub,store,ctx.userId);
  if (!target) return {status:'refused',reason:'device_unavailable'};
  const {profile,grant,dev}=target;
  const {key:valueKey,setting,value,revision}=args;
  if (!supportsSetting(target,valueKey)) return {status:'refused',reason:'agent_capability_unavailable'};
  if (setting.tool === null) return updateRelayLimit(store,ctx.userId,id,grant.token_hash,revision,value);
  let pending=configRequests.get(store);
  if (!pending) { pending=new Map(); configRequests.set(store,pending); }
  if (pending.has(id) || pending.size >= 128 || [...pending.values()].filter(owner=>owner === ctx.userId).length >= 4)
    return {status:'refused',reason:'config_busy'};
  pending.set(id,ctx.userId);
  observedWorkerSettings.delete(dev.socket);
  const started=Date.now(), socket=dev.socket, tokenHash=grant.token_hash;
  const unknown=(reportedReason?:string):Record<string,unknown> => {
    try { store.audit({ts:Date.now(),user_id:ctx.userId,device_id:id,client:null,tool:'set_config_value',
      args_hash:null,ok:0,ms:Date.now()-started,error:'RESULT_UNKNOWN_DO_NOT_RETRY'}); } catch { /* No secret or payload in audit. */ }
    return {status:'unknown',reason:'settings_result_unknown_do_not_retry',do_not_retry:true,
      ...(reportedReason ? {device_reported_reason:reportedReason} : {})};
  };
  try {
    // One dispatch only. A lost response is ambiguous even if the grant changes.
    const reply=await hub.call(id,setting.tool,{expected_revision:revision,value},{timeoutMs:8000});
    const current=store.getDevice(id), live=hub.get(id);
    // DeviceHub binds each reply to its original socket; the worker can close
    // that socket immediately after replying to apply the new session limit.
    if (!current || current.device_id !== id || current.user_id !== ctx.userId || current.paused ||
        current.token_hash !== tokenHash || current.name !== profile.name || current.platform !== profile.platform ||
        (live && (live.socket !== socket || live.ownerId !== ctx.userId))) return unknown();
    if ((reply.isError !== undefined && typeof reply.isError !== 'boolean') ||
        !Array.isArray(reply.content) || reply.content.length !== 1 || reply.content[0].type !== 'text' ||
        typeof reply.content[0].text !== 'string' || Buffer.byteLength(reply.content[0].text,'utf8') > 4096)
      return unknown();
    const body=JSON.parse(reply.content[0].text) as Record<string,unknown>;
    if (!body || typeof body !== 'object' || Array.isArray(body) ||
        JSON.stringify(body) !== reply.content[0].text) return unknown();
    if (reply.isError === true && Object.keys(body).sort().join(',') === 'reason,status' &&
        body.status === 'conflict' && body.reason === 'settings_revision_changed') {
      // A device response is not independent proof that no effect occurred.
      return unknown('settings_revision_changed');
    }
    const previousKey=`previous_${valueKey}`, activeKey=`active_${valueKey}`;
    const expectedKeys=[activeKey,'applies_after_reconnect',valueKey,previousKey,'revision','status'].sort().join(',');
    const {min:minimum,max:maximum}=setting;
    if (reply.isError === true || Object.keys(body).sort().join(',') !== expectedKeys ||
        body.status !== 'changed' || body.applies_after_reconnect !== true ||
        body.revision !== revision+1 || body[valueKey] !== value ||
        !Number.isSafeInteger(body[previousKey]) || (body[previousKey] as number)<minimum ||
        (body[previousKey] as number)>maximum || !Number.isSafeInteger(body[activeKey]) ||
        (body[activeKey] as number)<minimum || (body[activeKey] as number)>maximum) return unknown();
    store.audit({ts:Date.now(),user_id:ctx.userId,device_id:id,client:null,tool:'set_config_value',
      args_hash:null,ok:1,ms:Date.now()-started,error:null});
    return {status:'changed',deviceId:id,key:valueKey,revision:body.revision,
      value:body[valueKey],previous_value:body[previousKey],active_value:body[activeKey],applies_after_reconnect:true,
      scope:setting.scope};
  } catch { return unknown(); }
  finally { pending.delete(id); }
}
function recover(row:Row, hub:DeviceHub, store:SqliteStore, ctx:InvokeContext, now:number):boolean {
  const owner = ctx.userId;
  const grant = store.getDevice(row.device_id), dev = hub.get(row.device_id);
  const profile = personalProfile(row.device_id);
  if (!profile || !visible(store,row,owner) || !grant || !dev || dev.ownerId !== owner ||
      grant.name !== profile.name || grant.platform !== profile.platform || dev.info.deviceId !== row.device_id ||
      dev.info.name !== profile.name || dev.info.platform !== profile.platform ||
      !['x64','arm64'].includes(dev.info.arch) ||
      (dev.socket as typeof dev.socket & {hermesAuthTokenHash?:string}).hermesAuthTokenHash !== grant.token_hash ||
      !dev.tools.some(tool=>tool.name === RECOVERY_TOOL)) return false;
  let pending = recoveryStores.get(store);
  if (!pending) { pending = new Map(); recoveryStores.set(store,pending); }
  if ((pending.get(row.id) ?? 0) > now) return false;
  // The read-only lookup gets its own device claim and never repeats the effect.
  pending.set(row.id,now + RECOVERY_RETRY_MS);
  const socket = dev.socket, tokenHash = grant.token_hash;
  void hub.call(row.device_id,RECOVERY_TOOL,{operationId:row.id},{timeoutMs:8000}).then(reply => {
    if (reply.isError || !Array.isArray(reply.content) || reply.content.length !== 1 ||
        reply.content[0].type !== 'text' || typeof reply.content[0].text !== 'string' ||
        Buffer.byteLength(reply.content[0].text,'utf8') > MAX_RESULT_BYTES * 8) return;
    const body = JSON.parse(reply.content[0].text) as Record<string,unknown>;
    if (!body || body.status !== 'found' || !body.result || typeof body.result !== 'object' || Array.isArray(body.result)) return;
    const result = body.result as {content?:unknown;isError?:unknown};
    if (!Array.isArray(result.content) || (result.isError !== undefined && typeof result.isError !== 'boolean')) return;
    const serialized = JSON.stringify(result);
    const currentGrant = store.getDevice(row.device_id), live = hub.get(row.device_id);
    if (Buffer.byteLength(serialized,'utf8') > MAX_RESULT_BYTES || !visible(store,get(store,row.id),owner) ||
        !currentGrant || currentGrant.token_hash !== tokenHash || currentGrant.name !== profile.name ||
        currentGrant.platform !== profile.platform || !live || live.socket !== socket || live.ownerId !== owner ||
        live.info.deviceId !== row.device_id || live.info.name !== profile.name || live.info.platform !== profile.platform ||
        !['x64','arm64'].includes(live.info.arch) ||
        (live.socket as typeof live.socket & {hermesAuthTokenHash?:string}).hermesAuthTokenHash !== tokenHash) return;
    const unknown = result.isError === true && result.content.some(item => item && typeof item === 'object' &&
      (item as Record<string,unknown>).type === 'text' &&
      (item as Record<string,unknown>).text === 'H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY');
    const state = unknown ? 'unknown' : result.isError === true ? 'error' : 'success';
    const saved = store.db.prepare("UPDATE hermes_remote_calls SET state=?,updated_at=? WHERE id=? AND owner_id=? AND state='unknown'")
      .run(state,Date.now(),row.id,owner);
    if (saved.changes === 1) remember(store,row.id,owner,serialized);
  }).catch(() => { /* Missing or untrusted results stay unknown. */ });
  return true;
}
export function operationAction(name:string, raw:unknown, hub:DeviceHub, store:SqliteStore,
    ctx:InvokeContext, invoke:Invoke):Record<string,unknown> {
  init(store);
  const now = Date.now();
  clean(store,now);
  if (name === 'prepare_remote_tool_call') {
    const args = inputObject(raw,['deviceId']);
    if (!args || (args.deviceId !== undefined && (typeof args.deviceId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(args.deviceId))))
      return {status:'refused',reason:'invalid_arguments'};
    const deviceId = (args.deviceId as string|undefined) ?? hub.resolveDefault(ctx.userId);
    if (!deviceId) return {status:'refused',reason:'device_required'};
    const grant = store.getDevice(deviceId), dev = hub.get(deviceId);
    if (!grant || grant.user_id !== ctx.userId || grant.paused || !dev || dev.ownerId !== ctx.userId ||
        (dev.socket as typeof dev.socket & {hermesAuthTokenHash?:string}).hermesAuthTokenHash !== grant.token_hash)
      return {status:'refused',reason:'device_unavailable'};
    store.db.exec('BEGIN IMMEDIATE');
    try {
      const count = store.db.prepare("SELECT count(*) AS n FROM hermes_remote_calls WHERE state!='marker'").get() as {n:number};
      if (count.n >= MAX_RECORDS) { store.db.exec('ROLLBACK'); return {status:'refused',reason:'operation_capacity'}; }
      const ownerCount = store.db.prepare("SELECT count(*) AS n FROM hermes_remote_calls WHERE owner_id=? AND state!='marker'")
        .get(ctx.userId) as {n:number};
      if (ownerCount.n >= MAX_OWNER_RECORDS) { store.db.exec('ROLLBACK'); return {status:'refused',reason:'operation_owner_capacity'}; }
      const id = randomUUID();
      store.db.prepare('INSERT INTO hermes_remote_calls VALUES (?,?,?,?,?,?,?,?)')
        .run(id,ctx.userId,deviceId,hashGrant(grant.token_hash),'waiting',null,now,now);
      store.db.exec('COMMIT');
      return {status:'ok',operationId:id,deviceId,state:'waiting'};
    } catch { store.db.exec('ROLLBACK'); throw Error('operation_store_unavailable'); }
  }
  if (name === 'list_remote_tool_calls') {
    const args = inputObject(raw,['limit','deviceId']);
    if (!args || (args.limit !== undefined && (!Number.isSafeInteger(args.limit) || (args.limit as number)<1 || (args.limit as number)>100)) ||
        (args.deviceId !== undefined && (typeof args.deviceId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(args.deviceId))))
      return {status:'refused',reason:'invalid_arguments'};
    if (typeof args.deviceId === 'string' && store.getDevice(args.deviceId)?.user_id !== ctx.userId)
      return {status:'refused',reason:'device_unavailable'};
    const rows = store.db.prepare('SELECT * FROM hermes_remote_calls WHERE owner_id=? ORDER BY created_at DESC LIMIT 1024')
      .all(ctx.userId) as unknown as Row[];
    return {status:'ok',operations:rows.filter(row => (!args.deviceId || row.device_id === args.deviceId) &&
      visible(store,row,ctx.userId)).slice(0,(args.limit as number|undefined) ?? 25).map(view)};
  }
  const args = inputObject(raw,name === 'start_remote_tool_call' ? ['operationId','tool','arguments'] : ['operationId']);
  if (!args || typeof args.operationId !== 'string' || !ID.test(args.operationId)) return {status:'refused',reason:'invalid_arguments'};
  const id = args.operationId;
  const row = get(store,id);
  if (!visible(store,row,ctx.userId)) return {status:'refused',reason:'operation_unavailable_do_not_retry'};
  if (name === 'get_tool_result') {
    const cached = resultStore(store).get(id);
    const available = !!cached && cached.owner === ctx.userId && cached.expires > now;
    const recoveryRequested = row.state === 'unknown' && !available && recover(row,hub,store,ctx,now);
    return {status:'ok',...view(row),result_available:available,do_not_retry:row.state !== 'waiting',
      ...(row.state === 'not_started' ? {reason:'operation_grant_changed_before_dispatch'} : {}),
      ...(row.state === 'unknown' && !available ? {recovery_requested:recoveryRequested} : {}),
      ...(available ? {result:cached.value} : {}),
      ...(!available && (row.state === 'success' || row.state === 'error')
        ? {result_unavailable_reason:'expired_oversize_evicted_or_relay_restart_do_not_retry'} : {})};
  }
  if (name === 'cancel_remote_tool_call') {
    const changed = store.db.prepare("UPDATE hermes_remote_calls SET state='cancelled',updated_at=? WHERE id=? AND owner_id=? AND state='waiting'")
      .run(now,id,ctx.userId);
    return changed.changes === 1 ? {status:'ok',operationId:id,state:'cancelled'} :
      {status:'refused',reason:'operation_already_started_or_finished_do_not_retry'};
  }
  if (name !== 'start_remote_tool_call' || typeof args.tool !== 'string' ||
      !/^[a-z][a-z0-9_]{0,63}$/.test(args.tool) || !args.arguments ||
      typeof args.arguments !== 'object' || Array.isArray(args.arguments)) return {status:'refused',reason:'invalid_arguments'};
  let callArgs:Record<string,unknown>;
  try {
    const serialized = JSON.stringify(args.arguments);
    if (Buffer.byteLength(serialized,'utf8') > MAX_ARGS_BYTES) return {status:'refused',reason:'invalid_arguments'};
    callArgs = JSON.parse(serialized) as Record<string,unknown>;
  } catch { return {status:'refused',reason:'invalid_arguments'}; }
  if (!callArgs || typeof callArgs !== 'object' || Array.isArray(callArgs) || Object.hasOwn(callArgs,'deviceId') ||
      !isPermittedRemoteTool(args.tool,{...callArgs,deviceId:row.device_id})) return {status:'refused',reason:'invalid_arguments'};
  store.db.exec('BEGIN IMMEDIATE');
  try {
    const current = get(store,id);
    if (!visible(store,current,ctx.userId) || current.state !== 'waiting') {
      store.db.exec('ROLLBACK');
      return {status:'refused',reason:'operation_already_started_or_finished_do_not_retry'};
    }
    // Unknown can still be executing after a lost response or relay restart.
    // Keep its slot until recovery or bounded journal expiry, not merely until timeout.
    const running = store.db.prepare("SELECT count(*) AS n FROM hermes_remote_calls WHERE device_id=? AND state IN ('running','unknown')")
      .get(row.device_id) as {n:number};
    const currentGrant=store.getDevice(row.device_id);
    if (!currentGrant || currentGrant.user_id!==ctx.userId || currentGrant.paused) throw Error('relay_limit_unavailable');
    const limit=relayLimit(store,ctx.userId,row.device_id,currentGrant.token_hash);
    if (running.n >= limit.max_running_recoverable_calls) { store.db.exec('ROLLBACK'); return {status:'refused',reason:'operation_device_busy'}; }
    const changed = store.db.prepare("UPDATE hermes_remote_calls SET state='running',tool=?,updated_at=? WHERE id=? AND owner_id=? AND state='waiting'")
      .run(args.tool,now,id,ctx.userId);
    if (changed.changes !== 1) { store.db.exec('ROLLBACK'); return {status:'refused',reason:'operation_already_started_or_finished_do_not_retry'}; }
    store.db.exec('COMMIT');
  } catch { store.db.exec('ROLLBACK'); throw Error('operation_store_unavailable'); }
  const tool = args.tool;
  const principal = {userId:ctx.userId,clientId:ctx.clientId};
  void Promise.resolve().then(() => invoke(hub,store,principal,tool,{...callArgs,deviceId:row.device_id},
    {timeoutMs:RUN_MS,requestId:id,expectedGrantHash:row.grant_hash})).then(out => {
      let state = 'unknown';
      let serialized:string|undefined;
      if (out.ok) {
        const unknown = out.result.isError && out.result.content.some(item =>
          item.type === 'text' && item.text === 'H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY');
        state = unknown ? 'unknown' : out.result.isError ? 'error' : 'success';
        serialized = JSON.stringify(out.result);
      } else if (out.message === 'HERMES_OPERATION_GRANT_CHANGED_BEFORE_DISPATCH') state = 'not_started';
      const saved = store.db.prepare("UPDATE hermes_remote_calls SET state=?,updated_at=? WHERE id=? AND owner_id=? AND state='running'")
        .run(state,Date.now(),id,principal.userId);
      if (saved.changes === 1 && serialized !== undefined && Buffer.byteLength(serialized,'utf8') <= MAX_RESULT_BYTES) {
        remember(store,id,principal.userId,serialized);
      }
    }).catch(() => {
      try { store.db.prepare("UPDATE hermes_remote_calls SET state='unknown',updated_at=? WHERE id=? AND owner_id=? AND state='running'")
        .run(Date.now(),id,principal.userId); } catch { /* No reliable outcome can be asserted. */ }
    });
  return {status:'ok',operationId:id,deviceId:row.device_id,state:'running'};
}
