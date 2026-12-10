/* Hermes #454: relay-native, owner-scoped read-only workspace catalog. */
type Workspace = { name: string; aliases: string[]; root: string; origin: string; branch: string };
type Device = { name?: unknown; deviceId?: unknown; platform?: unknown; online?: unknown; paused?: unknown; lastSeen?: unknown };
const DEVICE_NAME = __HERMES_DEVICE_NAME__;
const PERSONAL_NAME = 'H454 Windows personal Commander';
const PERSONAL_ID = /^h454-win-personal-[a-f0-9]{32}$/;
const PERSONAL_ALIASES = ['yfc-dev', 'yfc dev', 'your-fitness-coach dev'];
const PERSONAL_ROOT = 'D:\\Pet-projects\\yfc-dev';
const WINDOWS_ORIGINALS = [
  {name:'hermes-windows-original', aliases:['hermes-windows-original', 'hermes-windows', 'hermes windows'], root:'D:\\Pet-projects\\hermes'},
  {name:'yfc-windows-original', aliases:['yfc-windows-original', 'yfc-windows', 'yfc windows', 'your-fitness-coach-windows'], root:'D:\\Pet-projects\\your-fitness-coach'},
];
const PERSONAL_ORIGIN = 'https://github.com/MikeMoore1337/your-fitness-coach.git';
const PERSONAL_VPS_WORKSPACES = [
  { name:'reminder-bot-vps-original', aliases:['reminder-bot-vps-original','reminder bot vps','reminder-bot'],
    deviceName:'H454 Hermes VPS personal Commander', deviceId:/^h454-linux-personal-hermes-[a-f0-9]{32}$/ },
  { name:'fit-mini-app-vps-original', aliases:['fit-mini-app-vps-original','fit mini app vps','fit-mini-app'],
    deviceName:'H454 YFC VPS personal Commander', deviceId:/^h454-linux-personal-yfc-[a-f0-9]{32}$/ },
];
const VPS_WORKSPACES = [
  { name:'hermes-vps-dev', aliases:['hermes-vps-dev','hermes vps dev'],
    root:'/workspace/projects/hermes-vps-dev', origin:'https://github.com/MikeMoore1337/hermes.git',
    branch:'main', deviceName:'H15 Hermes VPS sandbox', deviceId:/^h15-hermes-[a-f0-9]{12}$/,
    sparse:false },
  { name:'yfc-vps-dev', aliases:['yfc-vps-dev','yfc vps dev'],
    root:'/workspace/projects/yfc-vps-dev', origin:'https://github.com/MikeMoore1337/your-fitness-coach.git',
    branch:'dev', deviceName:'H15 YFC VPS sandbox', deviceId:/^h15-yfc-[a-f0-9]{12}$/,
    sparse:true },
];
const WORKSPACES: Workspace[] = __HERMES_CATALOG__;
const SANDBOX_HELPER = __HERMES_SANDBOX_HELPER__;
const PERSONAL_GIT_HELPER = __HERMES_PERSONAL_GIT_HELPER__;
const WINDOWS_GIT_HELPER = __HERMES_WINDOWS_GIT_HELPER__;
const ID = /^[A-Za-z0-9_-]{8,128}$/;
const PROJECT_NAME = /^[a-z][a-z0-9-]{1,79}$/;
export const RECENT_CALLS_TOOL = {
  name: 'get_recent_tool_calls',
  description: 'Read up to 100 recent relay audit entries for your currently owned devices and device-independent support outcomes, plus recoverable operation metadata. New recoverable calls can include a verified operation ID; older audit entries have none. A shutdown_request records intent; a support outcome is user-reported, not independently verified. Call arguments and device-returned results are excluded.',
  inputSchema: { type: 'object', properties: {
    deviceId: { type: 'string', minLength: 1, maxLength: 128 },
    limit: { type: 'integer', minimum: 1, maximum: 100 },
  }, additionalProperties: false },
  annotations: { title: 'Recent Hermes calls', readOnlyHint: true },
};

type AuditEntry = { ts: number; device_id: string | null; tool: string; ok: number; operation_id?: unknown;
  ms: number | null; error: string | null };
type AuditReader = { recentAudit(userId: string, limit?: number): AuditEntry[];
  getDevice(id: string): { user_id: string; paused?: number | boolean; token_hash?: string } | undefined };
const AUDIT_TOOLS = new Set(['get_config', 'set_config_value', 'shutdown_request', 'support_outcome', 'start_process', 'read_process_output', 'interact_with_process',
  'force_terminate', 'list_sessions', 'list_processes', 'kill_process', 'read_file',
  'read_multiple_files', 'write_file', 'write_pdf', 'create_directory', 'list_directory',
  'move_file', 'get_file_info', 'edit_block', 'start_search', 'get_more_search_results',
  'stop_search', 'list_searches', 'import_public_project', 'connect_original_vps_project',
  'connect_original_windows_project', 'native_file_read', 'native_file_list', 'native_file_stat',
  'native_file_search']);
const AUDIT_ERRORS = new Set(['UNKNOWN_TOOL', 'CALL_TIMEOUT', 'DEVICE_REPLACED',
  'DEVICE_DISCONNECTED', 'DEVICE_HEARTBEAT_EXPIRED', 'RELAY_SHUTDOWN', 'REMOTE_TOOL_FAILED',
  'RESULT_UNKNOWN_DO_NOT_RETRY']);
const SUPPORT_IDS = new Set<string>(__HERMES_SUPPORT_IDS__);
function supportOutcome(row:AuditEntry):{articleId:string;outcome:string}|null {
  if (row.tool!=='support_outcome' || row.ok!==1 || typeof row.error!=='string') return null;
  const match=/^SUPPORT_([a-z][a-z0-9-]{0,63})_(resolved|unresolved|not_attempted)$/.exec(row.error);
  return match && SUPPORT_IDS.has(match[1]) ? {articleId:match[1],outcome:match[2]} : null;
}
// The same audit code can also come from a device result after dispatch.
// Even UNKNOWN_TOOL therefore does not establish that no side effect occurred.

export function recentToolCalls(args: unknown, store: AuditReader, userId: string,
    verifyOperation?:(deviceId:string,operationId:unknown,tool:string)=>boolean): Record<string, unknown> {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return {status:'refused', reason:'invalid_arguments'};
  const input = args as Record<string, unknown>;
  if (Object.keys(input).some(key => !['deviceId', 'limit'].includes(key)) ||
      (input.limit !== undefined && (!Number.isSafeInteger(input.limit) || (input.limit as number) < 1 || (input.limit as number) > 100)) ||
      (input.deviceId !== undefined && (typeof input.deviceId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(input.deviceId))))
    return {status:'refused', reason:'invalid_arguments'};
  const deviceId = input.deviceId as string | undefined;
  if (deviceId && store.getDevice(deviceId)?.user_id !== userId)
    return {status:'refused', reason:'device_unavailable'};
  const limit = (input.limit as number | undefined) ?? 25;
  const entries = store.recentAudit(userId, 100).filter(row =>
    (typeof row.device_id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(row.device_id) &&
      (!deviceId || row.device_id === deviceId) && store.getDevice(row.device_id)?.user_id === userId) ||
    (!deviceId && row.device_id === null && supportOutcome(row) !== null))
    .slice(0, limit).map(row => ({
      deviceId: row.device_id,
      tool: AUDIT_TOOLS.has(row.tool) ? row.tool : 'other',
      timestamp_ms: Number.isSafeInteger(row.ts) && row.ts >= 0 ? row.ts : null,
      duration_ms: Number.isSafeInteger(row.ms) && (row.ms as number) >= 0 ? row.ms : null,
      status: row.ok === 1 ? 'success' : AUDIT_ERRORS.has(row.error ?? '') ? 'unknown' : 'error',
      error_category: row.ok === 1 ? null : AUDIT_ERRORS.has(row.error ?? '') ? row.error : 'OTHER',
      ...(row.tool === 'support_outcome' ? {reported_support_outcome:supportOutcome(row)} : {}),
      operationId: typeof row.device_id === 'string' && verifyOperation?.(row.device_id,row.operation_id,row.tool) === true
        ? row.operation_id : null,
    }));
  return {status:'ok', entries, scope:'latest_100_owner_audit_entries', operation_result_available:false};
}
export const OBSERVABILITY_TOOLS = [
  {name:'get_usage_stats', description:'Summarize up to 100 recent owner audit entries and the current device snapshot, optionally for one owned device. This is not a ChatGPT or Codex quota.',
    inputSchema:{type:'object',properties:{deviceId:{type:'string',minLength:1,maxLength:128}},additionalProperties:false},annotations:{readOnlyHint:true}},
  {name:'who_am_i', description:'Show the currently authenticated relay identity and the limits of permission discovery.',
    inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:{readOnlyHint:true}},
];
export function usageSnapshot(args:unknown, store:AuditReader, userId:string, devices:Device[],
    hub?:{get(id:string):{ownerId:string;connectedAt:number;socket:object}|undefined}):Record<string,unknown> {
  if (!args || typeof args !== 'object' || Array.isArray(args))
    return {status:'refused',reason:'invalid_arguments'};
  const input=args as Record<string,unknown>;
  if (Object.keys(input).some(key=>key!=='deviceId') ||
      (input.deviceId!==undefined && (typeof input.deviceId!=='string' || !/^[A-Za-z0-9_-]{1,128}$/.test(input.deviceId))))
    return {status:'refused',reason:'invalid_arguments'};
  const deviceId=input.deviceId as string|undefined;
  const recent = recentToolCalls(deviceId ? {limit:100,deviceId} : {limit:100},store,userId);
  if (recent.status!=='ok') return recent;
  const entries = (recent.entries as {deviceId:string|null;status:string;error_category:string|null;duration_ms:number|null}[])
    .filter((entry):entry is {deviceId:string;status:string;error_category:string|null;duration_ms:number|null} => typeof entry.deviceId === 'string');
  const byDevice = new Map<string,{deviceId:string;total:number;success:number;error:number;unknown:number}>();
  const byCategory = new Map<string,number>();
  const durations = {success:[] as number[],error:[] as number[],unknown:[] as number[]};
  for (const entry of entries) {
    let counts = byDevice.get(entry.deviceId);
    if (!counts) {
      counts = {deviceId:entry.deviceId,total:0,success:0,error:0,unknown:0};
      byDevice.set(entry.deviceId,counts);
    }
    counts.total++;
    if (entry.status === 'success') counts.success++;
    else if (entry.status === 'error') counts.error++;
    else counts.unknown++;
    if (entry.error_category) byCategory.set(entry.error_category,(byCategory.get(entry.error_category) ?? 0)+1);
    if (entry.duration_ms !== null && (entry.status === 'success' || entry.status === 'error' || entry.status === 'unknown'))
      durations[entry.status].push(entry.duration_ms);
  }
  const durationSummary = (values:number[]) => values.length ? {
    samples:values.length,min_ms:Math.min(...values),max_ms:Math.max(...values),
    mean_ms:Number(values.reduce((sum,value)=>sum+BigInt(value),0n)/BigInt(values.length)),
  } : {samples:0,min_ms:null,max_ms:null,mean_ms:null};
  const observedAt = Date.now();
  const seen = new Set<string>();
  const snapshots=deviceId ? devices.filter(d=>d.deviceId===deviceId) : devices;
  // A duplicated selected-device snapshot is ambiguous, including its counts.
  const candidates=deviceId && snapshots.length!==1 ? [] : snapshots;
  const owned = candidates.filter(d => {
    if (typeof d.deviceId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(d.deviceId) ||
        typeof d.online !== 'boolean' || typeof d.paused !== 'boolean' || seen.has(d.deviceId)) return false;
    const grant = store.getDevice(d.deviceId);
    if (!grant || grant.user_id !== userId ||
        (grant.paused !== 0 && grant.paused !== 1 && grant.paused !== false && grant.paused !== true) ||
        !!grant.paused !== d.paused) return false;
    if (hub) {
      const live=hub.get(d.deviceId);
      if (d.online) {
        const socket=live?.socket as {hermesAuthTokenHash?:string}|undefined;
        if (!live || live.ownerId !== userId || typeof grant.token_hash !== 'string' ||
            !socket || socket.hermesAuthTokenHash !== grant.token_hash) return false;
      } else if (live) return false;
    }
    seen.add(d.deviceId);
    return true;
  });
  const sessions = owned.filter(d => d.online === true && d.paused !== true && typeof d.deviceId === 'string')
    .slice(0,100).flatMap(d => {
      const id = d.deviceId as string, live = hub?.get(id), grant = store.getDevice(id);
      if (!live || live.ownerId !== userId || !grant || grant.user_id !== userId || grant.paused ||
          typeof grant.token_hash !== 'string' ||
          (live.socket as {hermesAuthTokenHash?:string}|undefined)?.hermesAuthTokenHash !== grant.token_hash ||
          !Number.isSafeInteger(live.connectedAt) || live.connectedAt < 0 || live.connectedAt > observedAt) return [];
      return [{deviceId:id,connected_since_ms:live.connectedAt,continuous_connection_ms:observedAt-live.connectedAt}];
    });
  const selectedObservation=deviceId ? {
    state:snapshots.length===1 && owned.length===1
      ? owned[0].paused ? 'paused' : owned[0].online ? 'connected' : 'offline'
      : 'NO_DATA',
    last_relay_touch_ms:snapshots.length===1 && owned.length===1 &&
      Number.isSafeInteger(owned[0].lastSeen) && (owned[0].lastSeen as number)>=0 &&
      (owned[0].lastSeen as number)<=observedAt ? owned[0].lastSeen : null,
    observed_at_ms:observedAt,responsiveness:'NOT_VERIFIED',
  } : undefined;
  return {status:'ok',...(deviceId ? {selected_device:deviceId,selected_device_observation:selectedObservation} : {}),
    audit_scope:'current_device_entries_from_latest_100_owner_audit_entries',
    calls:{total:entries.length,success:entries.filter(e=>e.status==='success').length,
      error:entries.filter(e=>e.status==='error').length,unknown:entries.filter(e=>e.status==='unknown').length},
    calls_by_device:[...byDevice.values()],
    call_durations:{scope:'relay_audit_elapsed_ms_not_device_execution_time',
      success:durationSummary(durations.success),error:durationSummary(durations.error),
      unknown:durationSummary(durations.unknown)},
    error_categories:[...byCategory].map(([category,count])=>({category,count}))
      .sort((a,b)=>b.count-a.count || a.category.localeCompare(b.category)),
    availability:{observed_at_ms:observedAt,paired:owned.length,
      online:owned.filter(d=>d.online===true && d.paused!==true).length,
      paused:owned.filter(d=>d.paused===true).length,uptime:'NO_DATA',
      counts_scope:'rechecked_owner_grants_matching_snapshot',snapshot_omissions:snapshots.length-owned.length,
      current_connections:sessions,current_connections_limit:100},
    model_quota:'NOT_MEASURED'};
}
export function viewerIdentity(args:unknown, store:{getUser(id:string):{id:string;username:string}|undefined;
    getDevice(id:string):{user_id:string;paused?:number|boolean;token_hash?:string}|undefined}, userId:string,
    devices:Device[] = [], hub?:{get(id:string):{ownerId:string;socket:object}|undefined}):Record<string,unknown> {
  if (!args || typeof args !== 'object' || Array.isArray(args) || Object.keys(args).length)
    return {status:'refused',reason:'invalid_arguments'};
  const user = store.getUser(userId);
  if (!user || user.id !== userId || typeof user.username !== 'string' || user.username.length > 200)
    return {status:'refused',reason:'identity_unavailable'};
  const grants:{deviceId:string;name:string;online:boolean|null;paused:boolean}[]=[];
  const seen=new Set<string>();
  for (const device of devices) {
    if (typeof device.deviceId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(device.deviceId) ||
        typeof device.name !== 'string' || device.name.length > 128 || /[\x00-\x1f]/.test(device.name) ||
        typeof device.online !== 'boolean' || typeof device.paused !== 'boolean' || seen.has(device.deviceId)) continue;
    const grant=store.getDevice(device.deviceId);
    if (!grant || grant.user_id !== userId ||
        (grant.paused !== 0 && grant.paused !== 1 && grant.paused !== false && grant.paused !== true) ||
        !!grant.paused !== device.paused) continue;
    const live=hub?.get(device.deviceId);
    const socket=live?.socket as {hermesAuthTokenHash?:unknown}|undefined;
    const verified=!!live && live.ownerId===userId && typeof grant.token_hash==='string' &&
      !!socket && socket.hermesAuthTokenHash===grant.token_hash;
    const online=hub ? device.online ? verified ? true : null : live ? null : false : null;
    seen.add(device.deviceId);
    grants.push({deviceId:device.deviceId,name:device.name,online,paused:device.paused});
    if (grants.length > 100) break;
  }
  return {status:'ok',user:{id:user.id,username:user.username},
    permissions:'Device grants, relay policy and OS permissions are checked separately per call; effective OS permissions are not verified here.',
    device_grants:grants.slice(0,100),device_grants_truncated:grants.length>100,
    grant_scope:'registered_devices_not_effective_os_permissions',
    connection_scope:'rechecked_relay_snapshot_not_device_responsiveness'};
}
export const LIST_WORKSPACES_TOOL = {
  name: 'list_workspaces',
  description: 'List approved workspaces and actual device connectivity. Discovery runs short read-only terminal commands. Does not verify Git.',
  inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  annotations: { title: 'List Hermes workspaces', readOnlyHint: true },
};
export const RESOLVE_WORKSPACE_TOOL = {
  name: 'resolve_workspace',
  description: 'Find an approved project by name. A unique discovered personal original is preferred; use <project>-sandbox for an explicit sandbox copy, or <project>-windows, <project>-hermes-vps, or <project>-yfc-vps to select a device. Where available, personal Git origin, branch and HEAD are a read-only snapshot; check Git again before writing.',
  inputSchema: { type: 'object', properties: {
    project: { type: 'string', minLength: 1, maxLength: 100 } },
    required: ['project'], additionalProperties: false },
  annotations: { title: 'Resolve Hermes workspace', readOnlyHint: true },
};
export const CONNECT_SANDBOX_TOOL = {
  name: 'connect_sandbox_project',
  description: 'Connect an existing named GitHub repository already present in the Windows sandbox. Does not clone, modify the repository, or grant native host access.',
  inputSchema: { type: 'object', properties: {
    project: { type: 'string', minLength: 2, maxLength: 80 } },
    required: ['project'], additionalProperties: false },
  annotations: { title: 'Connect an existing sandbox project', readOnlyHint: true },
};
export const IMPORT_PUBLIC_TOOL = {
  name: 'import_public_project',
  description: 'Start or check a public GitHub repository import into the Windows sandbox. Existing projects are never overwritten.',
  inputSchema: { type:'object', properties:{
    action:{type:'string',enum:['start','status']}, repository:{type:'string',maxLength:140},
    workspace:{type:'string',maxLength:80}, job_id:{type:'string',maxLength:32},
  }, required:['action'], additionalProperties:false },
  annotations: { title:'Import public sandbox project', readOnlyHint:false },
};
export const CONNECT_ORIGINAL_VPS_TOOL = {
  name:'connect_original_vps_project',
  description:'Plan or connect one existing original folder on an owner VPS using the already configured owner host. An execute result must be verified with resolve_workspace; interrupted calls must not be repeated automatically.',
  inputSchema:{type:'object',properties:{
    target:{type:'string',enum:['hermes-vps','yfc-vps']},
    name:{type:'string',minLength:1,maxLength:64}, path:{type:'string',minLength:1,maxLength:2048},
    mode:{type:'string',enum:['plan','execute']},
  },required:['target','name','path','mode'],additionalProperties:false},
  annotations:{title:'Connect an original VPS project',readOnlyHint:false},
};
export const CONNECT_ORIGINAL_WINDOWS_TOOL = {
  name:'connect_original_windows_project',
  description:'Plan or register an existing original Windows project folder. Execution reconnects the personal device and must be verified afterwards; interrupted calls must not be repeated automatically.',
  inputSchema:{type:'object',properties:{path:{type:'string',minLength:1,maxLength:2048},
    mode:{type:'string',enum:['plan','execute']}},required:['path','mode'],additionalProperties:false},
  annotations:{title:'Connect an original Windows project',readOnlyHint:false},
};
function ownerDevice(devices: unknown): Device | null {
  if (!Array.isArray(devices) || devices.length > 25) return null;
  const matches = devices.filter(d => d && typeof d === 'object' && d.name === DEVICE_NAME);
  if (matches.length !== 1) return null;
  const d: Device = matches[0];
  return typeof d.deviceId === 'string' && ID.test(d.deviceId) ? d : null;
}
function personalDevice(devices: unknown): Device | null {
  if (!Array.isArray(devices) || devices.length > 25) return null;
  const matches = devices.filter(d => d && typeof d === 'object' && d.name === PERSONAL_NAME);
  if (matches.length !== 1) return null;
  const d: Device = matches[0];
  return d.platform === 'win32' && typeof d.deviceId === 'string' && PERSONAL_ID.test(d.deviceId) ? d : null;
}
function vpsDevice(devices: unknown, name: string, id: RegExp): Device | null {
  if (!Array.isArray(devices) || devices.length > 25) return null;
  const matches = devices.filter(d => d && typeof d === 'object' && d.name === name);
  if (matches.length !== 1) return null;
  const d: Device = matches[0];
  return d.platform === 'linux/docker' && typeof d.deviceId === 'string' && id.test(d.deviceId) ? d : null;
}
function personalVpsDevice(devices: unknown, name: string, id: RegExp): Device | null {
  if (!Array.isArray(devices) || devices.length > 25) return null;
  const matches = devices.filter(d => d && typeof d === 'object' && d.name === name);
  if (matches.length !== 1) return null;
  const d: Device = matches[0];
  return d.platform === 'linux' && typeof d.deviceId === 'string' && id.test(d.deviceId) ? d : null;
}
function isReady(d: Device | null): boolean {
  return !!d && d.online === true && d.paused === false;
}
export async function connectOriginalWindowsProject(args:unknown,devices:unknown,
  invoke:(tool:string,input:Record<string,unknown>)=>Promise<unknown>):Promise<Record<string,unknown>> {
  if (!args || typeof args!=='object' || Array.isArray(args)) return {schema:1,status:'refused',reason:'invalid_arguments'};
  const data=args as Record<string,unknown>;
  const path=typeof data.path==='string' ? windowsOriginalRoot(data.path.replace(/\\/g,'/')) : null;
  if (Object.keys(data).sort().join(',')!=='mode,path' || typeof data.path!=='string'
      || !path || (data.mode!=='plan' && data.mode!=='execute'))
    return {schema:1,status:'refused',reason:'invalid_arguments'};
  const device=personalDevice(devices);
  if (!isReady(device)) return {schema:1,status:'refused',reason:'personal_device_unavailable'};
  try {
    const response=await invoke('connect_original_windows_project',{...data,path,deviceId:device!.deviceId});
    const outer=response as {ok?:unknown;result?:{content?:unknown}};
    if (!outer || outer.ok!==true || !outer.result || !Array.isArray(outer.result.content) || outer.result.content.length!==1) throw Error();
    const first=outer.result.content[0] as {type?:unknown;text?:unknown};
    if (!first || first.type!=='text' || typeof first.text!=='string' || first.text.length>4096) throw Error();
    const result=JSON.parse(first.text) as Record<string,unknown>;
    if (!result || typeof result!=='object' || Array.isArray(result)) throw Error();
    if (result.status==='plan_pass' && data.mode==='plan') return {schema:1,status:'plan_pass'};
    if (result.status==='already_configured') return {schema:1,status:'already_configured',verification_required:true};
    if (result.status==='applied' && data.mode==='execute' && typeof result.backup==='string'
        && /^project-registration-[a-f0-9]{32}$/.test(result.backup))
      return {schema:1,status:'applied',backup:result.backup,device_reconnecting:true,verification_required:true};
    if (result.status==='unknown') return {schema:1,status:'unknown',reason:'operation_unconfirmed_do_not_retry'};
    if (result.status==='refused') return {schema:1,status:'refused',
      reason:result.reason==='active_sessions' ? 'active_sessions' : 'registration_denied'};
    throw Error();
  } catch { return {schema:1,status:'unknown',reason:'operation_unconfirmed_do_not_retry'}; }
}
export async function connectOriginalVpsProject(args:unknown,devices:unknown,
  invoke:(tool:string,input:Record<string,unknown>)=>Promise<unknown>):Promise<Record<string,unknown>> {
  if (!args || typeof args!=='object' || Array.isArray(args)) return {schema:1,status:'refused',reason:'invalid_arguments'};
  const data=args as Record<string,unknown>;
  if (Object.keys(data).sort().join(',')!=='mode,name,path,target'
      || (data.target!=='hermes-vps' && data.target!=='yfc-vps')
      || typeof data.name!=='string' || !/^[a-z][a-z0-9-]{0,63}$/.test(data.name)
      || typeof data.path!=='string' || data.path.length<1 || data.path.length>2048
      || !data.path.startsWith('/') || /[\x00-\x1f\x7f]/.test(data.path)
      || (data.mode!=='plan' && data.mode!=='execute'))
    return {schema:1,status:'refused',reason:'invalid_arguments'};
  const device=personalDevice(devices);
  if (!isReady(device)) return {schema:1,status:'refused',reason:'personal_device_unavailable'};
  try {
    const response=await invoke('connect_original_vps_project',{...data,deviceId:device!.deviceId});
    const outer=response as {ok?:unknown;result?:{content?:unknown}};
    if (!outer || outer.ok!==true || !outer.result || !Array.isArray(outer.result.content) || outer.result.content.length!==1) throw Error();
    const first=outer.result.content[0] as {type?:unknown;text?:unknown};
    if (!first || first.type!=='text' || typeof first.text!=='string' || first.text.length>4096) throw Error();
    const result=JSON.parse(first.text) as Record<string,unknown>;
    if (!result || typeof result!=='object' || Array.isArray(result)) throw Error();
    if (result.status==='plan_pass' && data.mode==='plan') return {schema:1,status:'plan_pass'};
    if (result.status==='already_configured') return {schema:1,status:'already_configured',verification_required:true};
    if (result.status==='applied' && data.mode==='execute' && typeof result.backup==='string'
        && /^project-registration-[a-f0-9]{32}$/.test(result.backup))
      return {schema:1,status:'applied',workspace:data.name+'-'+data.target+'-original',backup:result.backup,verification_required:true};
    if (result.status==='unknown') return {schema:1,status:'unknown',reason:'operation_unconfirmed_do_not_retry'};
    if (result.status==='failed' && result.reason==='rollback_failed') return {schema:1,status:'failed',reason:'rollback_failed'};
    if (result.status==='failed' || result.status==='refused') return {schema:1,status:result.status,reason:'registration_denied'};
    throw Error();
  } catch { return {schema:1,status:'unknown',reason:'operation_unconfirmed_do_not_retry'}; }
}
export async function importPublicProject(args: unknown, devices: unknown,
  invoke: (tool:string, input:Record<string, unknown>) => Promise<unknown>
): Promise<Record<string, unknown>> {
  if (!args || typeof args !== 'object' || Array.isArray(args))
    return {schema:1,status:'refused',reason:'invalid_arguments'};
  const data = args as Record<string, unknown>, keys = Object.keys(data);
  if (data.action === 'start') {
    if (!keys.every(k => ['action','repository','workspace'].includes(k))
        || typeof data.repository !== 'string' || data.repository.length > 140
        || (data.workspace !== undefined && (typeof data.workspace !== 'string' || !PROJECT_NAME.test(data.workspace))))
      return {schema:1,status:'refused',reason:'invalid_arguments'};
  } else if (data.action === 'status') {
    if (keys.length !== 2 || typeof data.job_id !== 'string' || !/^[a-f0-9]{32}$/.test(data.job_id))
      return {schema:1,status:'refused',reason:'invalid_arguments'};
  } else return {schema:1,status:'refused',reason:'invalid_arguments'};
  const d = personalDevice(devices);
  if (!isReady(d)) return {schema:1,status:'refused',reason:'personal_device_unavailable'};
  try {
    const response = await invoke('import_public_project', { ...data, deviceId:d!.deviceId });
    const outer = response as {ok?:unknown; result?:{isError?:unknown; content?:unknown}};
    if (!outer || outer.ok !== true || !outer.result || !Array.isArray(outer.result.content)) throw Error();
    const first = outer.result.content[0] as {type?:unknown; text?:unknown};
    if (!first || first.type !== 'text' || typeof first.text !== 'string' || first.text.length > 4096) throw Error();
    const result = JSON.parse(first.text) as Record<string, unknown>;
    if (!result || typeof result !== 'object' || Array.isArray(result)) throw Error();
    if (result.status === 'busy' || result.status === 'refused') return {schema:1,status:result.status};
    if (typeof result.job_id !== 'string' || !/^[a-f0-9]{32}$/.test(result.job_id)) throw Error();
    if (result.status === 'running' || result.status === 'failed')
      return {schema:1,status:result.status,job_id:result.job_id};
    if ((result.status !== 'started' && result.status !== 'installed')
        || typeof result.workspace !== 'string' || !PROJECT_NAME.test(result.workspace)) throw Error();
    if (result.status === 'started') return {schema:1,status:'started',job_id:result.job_id,workspace:result.workspace};
    if (typeof result.head !== 'string' || !/^[a-f0-9]{40}$/.test(result.head)
        || typeof result.branch !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$/.test(result.branch)
        || result.branch.includes('..') || /[\r\n]/.test(result.branch)) throw Error();
    return {schema:1,status:'installed',job_id:result.job_id,workspace:result.workspace,head:result.head,branch:result.branch};
  } catch { return {schema:1,status:'refused',reason:'import_call_failed'}; }
}
function norm(s: string): string {
  return s.trim().toLowerCase().replace(/_/g, ' ').replace(/\s+/g, ' ');
}
function qualifiedPersonalAlias(value:string):string {
  return norm(value).replace(/[ -](windows|hermes[ -]vps|yfc[ -]vps)([ -]original)?$/,
    (_match, kind:string, original:string|undefined) => '-' + kind.replace(' ','-') + (original ? '-original' : ''));
}
type WorkspaceInvoke = (tool:string,input:Record<string,unknown>)=>Promise<unknown>;
type PersonalConfigReader = (id:string)=>Promise<Record<string,unknown>>;
async function observePersonalDirectory(deviceId:unknown, path:unknown, invoke:WorkspaceInvoke):Promise<boolean> {
  if (typeof deviceId!=='string' || typeof path!=='string') return false;
  try {
    const reply = await invoke('get_file_info', {path, deviceId});
    const outer=reply as {ok?:unknown;result?:{isError?:unknown;content?:unknown}};
    if (!outer || outer.ok!==true || !outer.result || outer.result.isError===true ||
        !Array.isArray(outer.result.content) || outer.result.content.length!==1) return false;
    const content=outer.result.content[0] as {type?:unknown;text?:unknown};
    return !!content && content.type==='text' && typeof content.text==='string' &&
      content.text.length<=4096 && /(?:^|\n)isDirectory: true(?:\r?\n|$)/.test(content.text);
  } catch { return false; }
}
function validGitBranch(row: Record<string, unknown>): boolean {
  return (typeof row.branch === 'string' && row.branch.length > 0 && row.branch.length <= 255
          && (row.detached === undefined || row.detached === false))
    || (row.branch === null && row.detached === true);
}
function validGitHubOrigin(origin: unknown, repository: unknown): boolean {
  if (typeof origin !== 'string' || typeof repository !== 'string') return false;
  const match = /^https:\/\/github\.com\/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)\/([A-Za-z0-9_][A-Za-z0-9._-]{0,99})\.git$/.exec(origin);
  return !!match && match[0] === origin && !match[1].includes('--') && !match[2].includes('..') && match[2] === repository;
}
export function listApprovedWorkspaces(devices: unknown) {
  const d = ownerDevice(devices);
  const personal = personalDevice(devices);
  const vps = VPS_WORKSPACES.map(w => ({workspace:w, device:vpsDevice(devices, w.deviceName, w.deviceId)}));
  const originalVps = PERSONAL_VPS_WORKSPACES.map(w => ({workspace:w, device:personalVpsDevice(devices, w.deviceName, w.deviceId)}));
  if (!d && !personal && !vps.some(v => v.device) && !originalVps.some(v => v.device))
    return { schema: 1, status: 'not_connected', workspaces: [] };
  const state = isReady(d) ? 'online' : d?.paused === true ? 'paused' : 'offline';
  const workspaces: Record<string, unknown>[] = d ? WORKSPACES.map(w => ({
    name: w.name, aliases: [...w.aliases, w.name + '-sandbox'], root: w.root, origin: w.origin,
    branch: w.branch, scope: 'sandbox', device_status: state, git_verified: false,
    // Online indicates a control-plane heartbeat, not a successful remote exec.
    process_execution_verified: false,
    ...(state === 'online' ? { deviceId: d.deviceId } : {})
  })) : [];
  if (personal) {
    const personalState = isReady(personal) ? 'online' : personal.paused === true ? 'paused' : 'offline';
    workspaces.push({name:'yfc-dev', aliases:[...PERSONAL_ALIASES], root:PERSONAL_ROOT,
      origin:PERSONAL_ORIGIN, branch:null, scope:'native-personal',
      device_status:personalState, git_verified:false, process_execution_verified:false,
      ...(personalState === 'online' ? {deviceId:personal.deviceId} : {})});
  }
  for (const {workspace:w, device} of vps) {
    if (!device) continue;
    const vpsState = isReady(device) ? 'online' : device.paused === true ? 'paused' : 'offline';
    workspaces.push({name:w.name, aliases:[...w.aliases], root:w.root, origin:w.origin,
      branch:w.branch, scope:'sandbox', sparse:w.sparse, device_status:vpsState,
      git_verified:false, process_execution_verified:false,
      ...(vpsState === 'online' ? {deviceId:device.deviceId} : {})});
  }
  for (const {workspace:w, device} of originalVps) {
    if (!device) continue;
    const deviceState = isReady(device) ? 'online' : device.paused === true ? 'paused' : 'offline';
    workspaces.push({name:w.name, aliases:[...w.aliases], root:'/workspace', origin:null,
      branch:null, scope:'native-personal', device_status:deviceState,
      git_verified:false, process_execution_verified:false,
      ...(deviceState === 'online' ? {deviceId:device.deviceId} : {})});
  }
  return { schema: 1, status: 'catalog', workspaces };
}
export function resolveApprovedWorkspace(args: unknown, devices: unknown) {
  if (!args || typeof args !== 'object' || Array.isArray(args))
    return { schema: 1, status: 'refused', reason: 'invalid_arguments' };
  const keys = Object.keys(args);
  const project = (args as Record<string, unknown>).project;
  if (keys.length !== 1 || keys[0] !== 'project' || typeof project !== 'string'
      || project.length < 1 || project.length > 100)
    return { schema: 1, status: 'refused', reason: 'invalid_arguments' };
  if (PERSONAL_ALIASES.some(alias => norm(alias) === norm(project))) {
    const d = personalDevice(devices);
    if (!isReady(d)) return { schema: 1, status: 'refused', reason: 'personal_device_unavailable' };
    return { schema: 1, status:'resolved', workspace:'yfc-dev', root:PERSONAL_ROOT,
      branch:null, origin:PERSONAL_ORIGIN, scope:'native-personal', deviceId:d!.deviceId,
      device_status:'online', git_verified:false, process_execution_verified:false,
      verification_required_before_write:true };
  }
  const originalVps = PERSONAL_VPS_WORKSPACES.filter(w => w.aliases.some(alias => norm(alias) === norm(project)));
  if (originalVps.length === 1) {
    const w = originalVps[0];
    const device = personalVpsDevice(devices, w.deviceName, w.deviceId);
    if (!isReady(device)) return {schema:1, status:'refused', reason:'personal_vps_device_unavailable'};
    return {schema:1, status:'resolved', workspace:w.name, root:'/workspace', origin:null, branch:null,
      scope:'native-personal', deviceId:device!.deviceId, device_status:'online',
      git_verified:false, process_execution_verified:false, verification_required_before_write:true};
  }
  const vps = VPS_WORKSPACES.filter(w => w.aliases.some(alias => norm(alias) === norm(project)));
  if (vps.length === 1) {
    const w = vps[0];
    const device = vpsDevice(devices, w.deviceName, w.deviceId);
    if (!isReady(device)) return { schema:1, status:'refused', reason:'vps_device_unavailable' };
    return { schema:1, status:'resolved', workspace:w.name, root:w.root, origin:w.origin,
      branch:w.branch, scope:'sandbox', sparse:w.sparse, deviceId:device!.deviceId,
      device_status:'online', git_verified:false, process_execution_verified:false,
      verification_required_before_write:true };
  }
  const sandboxQuery = norm(project).endsWith('-sandbox') ? norm(project).slice(0,-'-sandbox'.length) : norm(project);
  const found = WORKSPACES.filter(w => w.aliases.some(a => norm(a) === sandboxQuery) || norm(w.name) === sandboxQuery);
  if (found.length !== 1)
    return { schema: 1, status: 'refused', reason: 'unknown_workspace' };
  const d = ownerDevice(devices);
  if (!isReady(d))
    return { schema: 1, status: 'refused', reason: 'owner_device_unavailable' };
  const w = found[0];
  return { schema: 1, status: 'resolved', workspace: w.name,
    root: w.root, branch: w.branch, origin: w.origin, scope: 'sandbox',
    deviceId: d!.deviceId, device_status: 'online', git_verified: false,
    process_execution_verified: false, verification_required_before_write: true };
}

// A static name is not a grant: confirm the live device can access the
// directory before advertising it, including after a configuration rollback.
export async function personalWindowsProjectAction(args: unknown, devices: unknown,
  invoke: (tool:string, input:Record<string, unknown>) => Promise<unknown>
): Promise<Record<string, unknown>> {
  if (!args || typeof args !== 'object' || Array.isArray(args))
    return {schema:1,status:'refused',reason:'invalid_arguments'};
  const row = args as Record<string, unknown>;
  if (Object.keys(row).length !== 1 || typeof row.project !== 'string' || row.project.length > 100)
    return {schema:1,status:'refused',reason:'invalid_arguments'};
  const query = qualifiedPersonalAlias(row.project);
  const matches = WINDOWS_ORIGINALS.filter(w => w.aliases.some(alias => qualifiedPersonalAlias(alias) === query));
  if (matches.length !== 1) return {schema:1,status:'refused',reason:'unknown_workspace'};
  const device = personalDevice(devices);
  if (!isReady(device)) return {schema:1,status:'refused',reason:'personal_device_unavailable'};
  const workspace = matches[0];
  if (!await observePersonalDirectory(device!.deviceId, workspace.root, invoke))
    return {schema:1,status:'refused',reason:'personal_project_unavailable'};
  return {schema:1,status:'resolved',workspace:workspace.name,root:workspace.root,
    branch:null,origin:null,scope:'native-personal',deviceId:device!.deviceId,
    device_status:'online',git_verified:false,process_execution_verified:false,
    verification_required_before_write:true};
}

// Advertise a personal project only after the same live check used by resolve.
// A sandbox discovery failure must not hide these independent projects.
export async function addPersonalWindowsWorkspaces(catalog: Record<string, unknown>,
  devices: unknown, invoke: (tool:string, input:Record<string, unknown>) => Promise<unknown>
): Promise<Record<string, unknown>> {
  if (!Array.isArray(catalog.workspaces) || !isReady(personalDevice(devices))) return catalog;
  const checked = await Promise.all(WINDOWS_ORIGINALS.map(w =>
    personalWindowsProjectAction({project:w.name}, devices, invoke)));
  const entries = [...catalog.workspaces];
  const known = new Set(entries.map((entry:unknown) => (entry as {name?:unknown})?.name));
  for (let i=0; i<checked.length; i++) {
    const result = checked[i], workspace = WINDOWS_ORIGINALS[i];
    if (result.status !== 'resolved' || known.has(workspace.name)) continue;
    entries.push({name:workspace.name, aliases:[...workspace.aliases], root:result.root,
      branch:null, origin:null, scope:'native-personal', deviceId:result.deviceId,
      device_status:'online', git_verified:false, process_execution_verified:false});
    known.add(workspace.name);
  }
  return {...catalog, workspaces:entries};
}

// The confined terminal is started with its verified allowed roots in the
// GIT_CONFIG_VALUE_n environment. Query only those fixed variables; never
// derive access from arbitrary project files or a caller-provided path.
const WINDOWS_ROOTS_COMMAND = 'set GIT_CONFIG';
const LINUX_ROOTS_COMMAND = `printf 'H454_ROOTS=%s|%s|%s|%s|%s|%s\\n' "$GIT_CONFIG_COUNT" "$GIT_CONFIG_VALUE_0" "$GIT_CONFIG_VALUE_1" "$GIT_CONFIG_VALUE_2" "$GIT_CONFIG_VALUE_3" "$GIT_CONFIG_VALUE_4"`;
type PersonalTarget = { device:Device; kind:'windows'|'hermes-vps'|'yfc-vps' };
function personalTargets(devices:unknown): PersonalTarget[] {
  const output:PersonalTarget[] = [], win=personalDevice(devices);
  if (isReady(win)) output.push({device:win!,kind:'windows'});
  for (const [index, kind] of [[0,'hermes-vps'],[1,'yfc-vps']] as const) {
    const spec=PERSONAL_VPS_WORKSPACES[index];
    const device=personalVpsDevice(devices,spec.deviceName,spec.deviceId);
    if (isReady(device)) output.push({device:device!,kind});
  }
  return output;
}

// Metadata only: this never grants write permission or proves the working tree
// remains unchanged. Only a selected, currently owned personal root is probed.
export async function addPersonalGitObservation(result:Record<string,unknown>, devices:unknown,
  invoke:(tool:string,input:Record<string,unknown>)=>Promise<unknown>):Promise<Record<string,unknown>> {
  const unavailable = {...result,git_metadata_status:'unavailable'};
  try {
    if (result.status !== 'resolved' || result.scope !== 'native-personal' ||
        typeof result.root !== 'string' || typeof result.deviceId !== 'string') return unavailable;
    const target=personalTargets(devices).find(item=>item.device.deviceId===result.deviceId);
    if (!target) return unavailable;
    const root=result.root;
    if (/[\x00-\x1f\x7f]/.test(root)) return unavailable;
    if (target.kind==='windows') {
      if (windowsOriginalRoot(root.replace(/\\/g,'/'))?.toLowerCase() !== root.toLowerCase()) return unavailable;
    } else if (root !== '/workspace' && !/^\/projects\/[a-z][a-z0-9-]{0,63}$/.test(root)) return unavailable;
    const encoded=btoa(String.fromCharCode(...new TextEncoder().encode(root)));
    if (encoded.length>6000) return unavailable;
    const source=`import base64,zlib;exec(compile(zlib.decompress(base64.b64decode('${PERSONAL_GIT_HELPER}')),'h1063','exec'))`;
    const windowsSource=`$b=[Convert]::FromBase64String('${WINDOWS_GIT_HELPER}');$m=New-Object IO.MemoryStream(,$b);`+
      `$g=New-Object IO.Compression.GZipStream($m,[IO.Compression.CompressionMode]::Decompress);`+
      `$r=New-Object IO.StreamReader($g,[Text.Encoding]::UTF8);& ([ScriptBlock]::Create($r.ReadToEnd())) '${encoded}'`;
    const command=target.kind==='windows'
      ? `"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoLogo -NoProfile -NonInteractive -Command "${windowsSource}"`
      : `/usr/bin/python3 -I -c "${source}" ${encoded}`;
    if (command.length>4096) return unavailable;
    const reply=await invoke('start_process',{deviceId:result.deviceId,command,timeout_ms:20000});
    const outer=reply as {ok?:unknown;result?:{isError?:unknown;content?:unknown}};
    if (!outer || outer.ok!==true || !outer.result || outer.result.isError===true ||
        !Array.isArray(outer.result.content) || outer.result.content.length!==1) return unavailable;
    const content=outer.result.content[0] as {type?:unknown;text?:unknown};
    if (!content || content.type!=='text' || typeof content.text!=='string' || content.text.length>8192) return unavailable;
    const matches=[...content.text.matchAll(/^H1063_GIT_METADATA=([A-Za-z0-9+/=]{1,4096})\r?$/gm)];
    if (matches.length!==1) return unavailable;
    const decoded=atob(matches[0][1]);
    if (btoa(decoded)!==matches[0][1] || decoded.length>3072) return unavailable;
    const data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(
      Uint8Array.from(decoded,char=>char.charCodeAt(0)))) as Record<string,unknown>;
    const branch=typeof data?.branch==='string' ? data.branch : '';
    const safeBranch=/^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/.test(branch) &&
      !/[\x00-\x1f\x7f]/.test(branch) &&
      !branch.includes('..') && !branch.includes('//') && !/[/.]$/.test(branch) &&
      branch.split('/').every(part=>!part.startsWith('.') && !part.endsWith('.lock'));
    if (!data || typeof data!=='object' || Array.isArray(data) ||
        Object.keys(data).sort().join(',')!=='branch,detached,head,origin,origin_status,schema,status' ||
        data.schema!==1 || data.status!=='observed' || typeof data.head!=='string' || data.head.length!==40 || !/^[a-f0-9]{40}$/.test(data.head) ||
        typeof data.detached!=='boolean' || (data.detached ? data.branch!==null : !safeBranch) ||
        (data.origin_status==='public_https' ? typeof data.origin!=='string' || /[\x00-\x1f\x7f]/.test(data.origin) ||
          !/^https:\/\/github\.com\/[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}(?:\.git)?$/.test(data.origin)
          : data.origin_status!=='redacted_or_absent' || data.origin!==null)) return unavailable;
    return {...result,head:data.head,branch:data.branch,origin:data.origin,detached:data.detached,
      origin_status:data.origin_status,origin_semantics:'local_config_not_effective_url',git_metadata_status:'observed_not_attested',
      git_verified:false,process_execution_verified:true,verification_required_before_write:true};
  } catch { return unavailable; }
}
function windowsOriginalRoot(value: string): string | null {
  const match=/^D:\/Pet-projects\/(.+)$/i.exec(value);
  if (!match || value.length>2048) return null;
  const parts=match[1].split('/');
  if (parts.some(p => !p || p==='.' || p==='..' || /[\\:*?"<>|\x00-\x1f]/.test(p)
      || /[ .]$/.test(p) || /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$/i.test(p)
      || /second-brain|vault/i.test(p) || /^(?:\.ssh|\.aws|\.gnupg|\.kube|\.artifacts|\.codex|\.agents|secrets|credentials)$/i.test(p))) return null;
  return value.replace(/\//g,'\\');
}
function verifiedPersonalRoots(target:PersonalTarget, values:unknown[]):string[] | null {
  if (!values.every((value):value is string => typeof value==='string')) return null;
  if (target.kind==='windows') {
    if (values.length<1 || values.length>16) return null;
    const roots:string[]=[];
    for (const value of values) {
      const root=windowsOriginalRoot(value);
      if (!root) return null;
      roots.push(root);
    }
    const lower=roots.map(root=>root.toLowerCase());
    return lower[0]===PERSONAL_ROOT.toLowerCase() &&
      !lower.some((root,i)=>lower.some((other,j)=>i!==j && (root===other || root.startsWith(other+'\\')))) ? roots : null;
  }
  return values.length>=1 && values.length<=5 && values[0]==='/workspace' &&
    values.slice(1).every(root=>/^\/projects\/[a-z][a-z0-9-]{0,63}$/.exec(root)?.[0]===root) &&
    new Set(values).size===values.length ? values : null;
}
function rootsFromConfig(target:PersonalTarget, config:Record<string,unknown>):string[] | null {
  if (!Array.isArray(config.roots)) return null;
  const values=[];
  for (const root of config.roots) {
    if (!root || typeof root.access_path!=='string' || typeof root.original_path!=='string') return null;
    if (target.kind==='windows' && root.access_path.toLowerCase()!==root.original_path.toLowerCase()) return null;
    values.push(target.kind==='windows' ? root.access_path.replace(/\\/g,'/') : root.access_path);
  }
  return verifiedPersonalRoots(target,values);
}
function rootsFromTerminal(target:PersonalTarget, reply:unknown): string[] | null {
  try {
    const outer=reply as {ok?:unknown;result?:{isError?:unknown;content?:unknown}};
    if (!outer || outer.ok!==true || !outer.result || outer.result.isError===true ||
        !Array.isArray(outer.result.content) || outer.result.content.length!==1) throw Error();
    const content=outer.result.content[0] as {type?:unknown;text?:unknown};
    if (!content || content.type!=='text' || typeof content.text!=='string' || content.text.length>16384) throw Error();
    let values:string[]=[];
    if (target.kind==='windows') {
      const fields:Record<string,string>={};
      for (const line of content.text.split(/\r?\n/)) {
        const match=/^GIT_CONFIG_(COUNT|KEY_(?:[0-9]|1[0-5])|VALUE_(?:[0-9]|1[0-5]))=(.*)$/.exec(line);
        if (!match) continue;
        if (Object.prototype.hasOwnProperty.call(fields,match[1])) throw Error();
        fields[match[1]]=match[2];
      }
      if (!/^(?:[1-9]|1[0-6])$/.test(fields.COUNT ?? '')) throw Error();
      for (let i=0;i<Number(fields.COUNT);i++) {
        if (fields['KEY_'+i]!=='safe.directory') throw Error();
        values.push(fields['VALUE_'+i] ?? '');
      }
    } else {
      const matches=[...content.text.matchAll(/^H454_ROOTS=([^\r\n]*)\r?$/gm)];
      if (matches.length!==1) throw Error();
      const fields=matches[0][1].split('|');
      if (fields.length!==6 || !/^[1-5]$/.test(fields[0])) throw Error();
      const count=Number(fields[0]); values=fields.slice(1,count+1);
      if (fields.slice(count+1).some(Boolean)) throw Error();
    }
    return verifiedPersonalRoots(target,values);
  } catch { return null; }
}
async function discoveredPersonal(target:PersonalTarget,
  invoke:WorkspaceInvoke, readConfig?:PersonalConfigReader): Promise<Record<string,unknown>[] | null> {
  try {
    const id=target.device.deviceId;
    if (typeof id!=='string') return null;
    const config=readConfig ? await readConfig(id) : {status:'refused',reason:'agent_capability_unavailable'};
    let roots:string[] | null;
    if (config.status==='ok') roots=rootsFromConfig(target,config);
    else if (config.status==='refused' && config.reason==='agent_capability_unavailable') {
      const response=await invoke('start_process',{deviceId:id,
        command:target.kind==='windows' ? WINDOWS_ROOTS_COMMAND : LINUX_ROOTS_COMMAND, timeout_ms:5000});
      roots=rootsFromTerminal(target,response);
    } else return null;
    if (!roots) return null;
    const candidates:Record<string,unknown>[]=[];
    for (const root of roots.slice(1)) {
      let stem:string, name:string, aliases:string[];
      if (target.kind==='windows') {
        stem=root.split('\\').pop()!.toLowerCase();
        const fixed=WINDOWS_ORIGINALS.find(w=>w.root.toLowerCase()===root.toLowerCase());
        if (fixed) { name=fixed.name; aliases=[...fixed.aliases]; }
        else {
          if (!/^[a-z][a-z0-9-]{0,63}$/.test(stem)) continue;
          name=stem+'-windows-original'; aliases=[name,stem+'-windows'];
        }
      } else {
        stem=root.slice('/projects/'.length);
        name=stem+'-'+target.kind+'-original'; aliases=[name,stem+'-'+target.kind];
      }
      const registered=WORKSPACES.find(workspace=>workspace.name===stem);
      if (registered) aliases=[...new Set([...aliases,
        ...registered.aliases.flatMap(alias=>[norm(alias)+'-'+target.kind, norm(alias)+'-'+target.kind+'-original'])])];
      candidates.push({name,aliases,root,origin:null,branch:null,scope:'native-personal',
        device_status:'online',deviceId:target.device.deviceId,git_verified:false,process_execution_verified:false});
    }
    return candidates;
  } catch { return null; }
}

// Resolve an unqualified project to its unique live personal root before a
// sandbox result is used. Unknown or ambiguous discovery never guesses.
export async function preferPersonalWorkspace(args:unknown, devices:unknown,
  invoke:WorkspaceInvoke, readConfig?:PersonalConfigReader):Promise<Record<string,unknown>|null> {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return null;
  const input=args as Record<string,unknown>;
  if (Object.keys(input).length !== 1 || typeof input.project !== 'string' ||
      input.project.length < 1 || input.project.length > 100) return null;
  const query=norm(input.project);
  if (/(?:-sandbox|-vps-dev|-windows|-windows-original|-hermes-vps|-hermes-vps-original|-yfc-vps|-yfc-vps-original)$/.test(qualifiedPersonalAlias(query))) return null;
  const aliases=WORKSPACES.filter(w=>w.aliases.some(alias=>norm(alias)===query) || norm(w.name)===query);
  if (aliases.length > 1) return {schema:1,status:'refused',reason:'ambiguous_workspace'};
  const canonical=aliases.length === 1 ? aliases[0].name : query;
  if (!/^[a-z][a-z0-9-]{0,79}$/.test(canonical)) return null;
  if (!Array.isArray(devices) || devices.length>25) return {schema:1,status:'refused',reason:'personal_discovery_unavailable'};
  for (const [name, matched] of [
    [PERSONAL_NAME,personalDevice(devices)],
    ...PERSONAL_VPS_WORKSPACES.map(w=>[w.deviceName,personalVpsDevice(devices,w.deviceName,w.deviceId)]),
  ] as [string,Device|null][]) {
    const count=devices.filter(d=>d && typeof d==='object' && d.name===name).length;
    if (count>1 || (count===1 && !matched)) return {schema:1,status:'refused',reason:'personal_discovery_unavailable'};
  }
  const targets=personalTargets(devices);
  if (!targets.length) return {schema:1,status:'refused',reason:'personal_device_unavailable_use_explicit_sandbox'};
  const groups=await Promise.all(targets.map(target=>discoveredPersonal(target,invoke,readConfig)));
  if (groups.some(group=>group===null)) return {schema:1,status:'refused',reason:'personal_discovery_unavailable'};
  const rows=groups.flatMap(group=>group ?? []).filter(item=>Array.isArray(item.aliases) &&
    item.aliases.some(alias=>typeof alias==='string' &&
      norm(alias).replace(/-(?:windows|hermes-vps|yfc-vps)(?:-original)?$/,'')===canonical));
  if (rows.length>1) return {schema:1,status:'refused',reason:'ambiguous_personal_workspace',
    candidates:rows.map(item=>item.name)};
  if (rows.length===0) return {schema:1,status:'refused',reason:'personal_project_unavailable_use_explicit_sandbox'};
  const item=rows[0];
  if (!await observePersonalDirectory(item.deviceId, item.root, invoke))
    return {schema:1,status:'refused',reason:'personal_project_unavailable'};
  return {schema:1,status:'resolved',workspace:item.name,root:item.root,origin:null,branch:null,
    scope:'native-personal',deviceId:item.deviceId,device_status:'online',git_verified:false,
    process_execution_verified:false,verification_required_before_write:true};
}
export async function addDiscoveredPersonalWorkspaces(catalog:Record<string,unknown>, devices:unknown,
  invoke:WorkspaceInvoke, readConfig?:PersonalConfigReader): Promise<Record<string,unknown>> {
  if (!Array.isArray(catalog.workspaces)) return catalog;
  const targets=personalTargets(devices), results=await Promise.all(targets.map(t=>discoveredPersonal(t,invoke,readConfig)));
  let result=catalog;
  const winIndex=targets.findIndex(t=>t.kind==='windows');
  if (winIndex>=0 && results[winIndex]===null) result=await addPersonalWindowsWorkspaces(result,devices,invoke);
  const entries=[...(result.workspaces as unknown[])];
  const known=new Set(entries.map((entry:unknown)=>(entry as {name?:unknown})?.name));
  for (const rows of results) if (rows) for (const row of rows) {
    // Never advertise an alias that could select more than one root.
    if (rows.filter(other=>other.name===row.name).length===1 && !known.has(row.name)) {
      entries.push(row); known.add(row.name);
    }
  }
  const configured=[personalDevice(devices),...PERSONAL_VPS_WORKSPACES.map(w=>personalVpsDevice(devices,w.deviceName,w.deviceId))].filter(Boolean);
  const state=targets.length===0?'unavailable':(configured.length!==targets.length || results.some(r=>r===null))?'incomplete':'complete';
  return {...result,workspaces:entries,personal_discovery:state};
}
export async function discoveredPersonalWorkspaceAction(args:unknown,devices:unknown,
  invoke:WorkspaceInvoke, readConfig?:PersonalConfigReader):Promise<Record<string,unknown>> {
  if (!args || typeof args!=='object' || Array.isArray(args)) return {schema:1,status:'refused',reason:'invalid_arguments'};
  const row=args as Record<string,unknown>;
  if (Object.keys(row).length!==1 || typeof row.project!=='string' || row.project.length>100)
    return {schema:1,status:'refused',reason:'invalid_arguments'};
  const query=qualifiedPersonalAlias(row.project);
  const kinds=['windows','hermes-vps','yfc-vps'] as const;
  const requested=kinds.filter(k=>query.endsWith('-'+k) || query.endsWith('-'+k+'-original'));
  if (requested.length!==1) return {schema:1,status:'refused',reason:'unknown_workspace'};
  const target=personalTargets(devices).find(t=>t.kind===requested[0]);
  if (!target) return {schema:1,status:'refused',reason:'personal_device_unavailable'};
  const results=await discoveredPersonal(target,invoke,readConfig);
  if (!results) return {schema:1,status:'refused',reason:'personal_discovery_unavailable'};
  const found=results.filter(item=>Array.isArray(item.aliases) && item.aliases.some(a=>typeof a==='string' && qualifiedPersonalAlias(a)===query));
  if (found.length!==1) return {schema:1,status:'refused',reason:found.length>1?'ambiguous_workspace':'personal_project_unavailable'};
  const item=found[0];
  if (!await observePersonalDirectory(item.deviceId, item.root, invoke))
    return {schema:1,status:'refused',reason:'personal_project_unavailable'};
  return {schema:1,status:'resolved',workspace:item.name,root:item.root,origin:null,branch:null,
    scope:item.scope,deviceId:item.deviceId,device_status:'online',git_verified:false,
    process_execution_verified:false,verification_required_before_write:true};
}

// Keep the built-in catalog available even if the sandbox is offline or slow.
export async function addDiscoveredWorkspaces(catalog: Record<string, unknown>,
  devices: unknown, invoke: (tool: string, input: Record<string, unknown>) => Promise<unknown>
): Promise<Record<string, unknown>> {
  const d = ownerDevice(devices);
  const fallback = (reason: string) => ({ ...catalog, discovery_status: reason });
  if (!isReady(d) || !Array.isArray(catalog.workspaces)) return fallback('unavailable');
  const command = `python3 -c 'import base64;exec(compile(base64.b64decode("${SANDBOX_HELPER}"),"sandbox_projects","exec"))' list`;
  let response: unknown;
  try { response = await invoke('start_process', { deviceId: d!.deviceId, command, timeout_ms: 5000 }); }
  catch { return fallback('unavailable'); }
  const outer = response as { ok?: unknown; result?: { isError?: unknown; content?: unknown } };
  if (!outer || outer.ok !== true || !outer.result || outer.result.isError === true || !Array.isArray(outer.result.content))
    return fallback('unavailable');
  const first = outer.result.content[0] as { type?: unknown; text?: unknown } | undefined;
  if (!first || first.type !== 'text' || typeof first.text !== 'string' || first.text.length > 65536)
    return fallback('unavailable');
  const marker = first.text.includes('Initial output:\n') ? 'Initial output:\n' : 'Output:\n';
  const offset = first.text.indexOf(marker);
  let data: Record<string, unknown> | undefined;
  if (offset >= 0) {
    try { data = JSON.parse(first.text.slice(offset + marker.length).trim()); } catch { /* still running */ }
  }
  if (!data) return fallback(/^Process started with PID \d+\b/.test(first.text) ? 'pending' : 'unavailable');
  if (data.status !== 'catalog' || !Array.isArray(data.projects) || data.projects.length > 32 || typeof data.incomplete !== 'boolean')
    return fallback('unavailable');
  const entries = [...catalog.workspaces];
  const known = new Set(entries.map((value: unknown) => (value as { name?: unknown }).name));
  let incomplete = data.incomplete;
  for (const value of data.projects) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) { incomplete = true; continue; }
    const row = value as Record<string, unknown>;
    const name = row.workspace;
    const repository = row.repository ?? name;
    if (typeof name !== 'string' || !PROJECT_NAME.test(name) || row.status !== 'verified'
        || !validGitHubOrigin(row.origin, repository)
        || row.root !== `/workspace/projects/${name}`
        || !validGitBranch(row)
        || typeof row.head !== 'string' || !/^[a-f0-9]{40}$/.test(row.head)) {
      incomplete = true; continue;
    }
    if (known.has(name)) continue;
    known.add(name);
    entries.push({ name, aliases: [name], root: row.root, origin: row.origin, branch: row.branch,
      head: row.head, detached: row.detached === true, scope: 'sandbox', deviceId: d!.deviceId, device_status: 'online',
      git_verified: true, process_execution_verified: true, verification_required_before_write: true });
  }
  return { ...catalog, workspaces: entries, discovery_status: incomplete ? 'incomplete' : 'complete' };
}

// A sandbox project lives on the existing sandbox volume, so discovery is
// checked against the actual Git repository on every resolution and does not
// depend on relay process memory or an unverified guessed path.
export async function sandboxProjectAction(args: unknown,
  devices: unknown, invoke: (tool: string, input: Record<string, unknown>) => Promise<unknown>
): Promise<Record<string, unknown>> {
  if (!args || typeof args !== 'object' || Array.isArray(args)
      || Object.keys(args).length !== 1 || typeof (args as Record<string, unknown>).project !== 'string')
    return { schema: 1, status: 'refused', reason: 'invalid_arguments' };
  const name = (args as { project: string }).project;
  if (!PROJECT_NAME.test(name)) return { schema: 1, status: 'refused', reason: 'invalid_project_name' };
  const d = ownerDevice(devices);
  if (!isReady(d)) return { schema: 1, status: 'refused', reason: 'owner_device_unavailable' };
  const command = `python3 -c 'import base64;exec(compile(base64.b64decode("${SANDBOX_HELPER}"),"sandbox_projects","exec"))' inspect ${name}`;
  let response: unknown;
  try { response = await invoke('start_process', { deviceId: d!.deviceId, command, timeout_ms: 5000 }); }
  catch { return { schema: 1, status: 'refused', reason: 'sandbox_call_failed' }; }
  const outer = response as { ok?: unknown; result?: { isError?: unknown; content?: unknown } };
  if (!outer || outer.ok !== true || !outer.result || !Array.isArray(outer.result.content))
    return { schema: 1, status: 'refused', reason: 'sandbox_call_failed' };
  const first = outer.result.content[0] as { type?: unknown; text?: unknown } | undefined;
  if (!first || first.type !== 'text' || typeof first.text !== 'string' || first.text.length > 8192)
    return { schema: 1, status: 'refused', reason: 'sandbox_response_invalid' };
  const marker = first.text.includes('Initial output:\n') ? 'Initial output:\n' : 'Output:\n';
  const offset = first.text.indexOf(marker);
  let data: Record<string, unknown> | undefined;
  if (offset >= 0) {
    try { data = JSON.parse(first.text.slice(offset + marker.length).trim()); } catch { /* still running */ }
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    if (outer.result.isError === true) return { schema: 1, status: 'refused', reason: 'sandbox_call_failed' };
    const pid = /^Process started with PID (\d+)\b/.exec(first.text)?.[1];
    return pid
      ? { schema: 1, status: 'pending', reason: 'sandbox_process_running',
          process_id: Number(pid), deviceId: d!.deviceId }
      : { schema: 1, status: 'refused', reason: 'sandbox_response_invalid' };
  }
  if (data.status !== 'verified') {
    const reasons = ['invalid_name', 'project_not_found', 'invalid_project', 'origin_mismatch',
      'git_unavailable', 'git_failed', 'invalid_git_state', 'operation_failed'];
    const reason = typeof data.reason === 'string' && reasons.includes(data.reason) ? data.reason : 'project_not_verified';
    return { schema: 1, status: 'refused', reason };
  }
  if (outer.result.isError === true) return { schema: 1, status: 'refused', reason: 'sandbox_call_failed' };
  const repository = data.repository ?? name;
  if (data.workspace !== name || data.root !== `/workspace/projects/${name}`
      || !validGitHubOrigin(data.origin, repository)
      || !validGitBranch(data) || typeof data.head !== 'string' || !/^[a-f0-9]{40}$/.test(data.head))
    return { schema: 1, status: 'refused', reason: 'sandbox_response_invalid' };
  return { schema: 1, ...data, status: 'resolved', deviceId: d!.deviceId,
    device_status: 'online', git_verified: true, process_execution_verified: true };
}
