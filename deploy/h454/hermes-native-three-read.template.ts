/* H454 Stage 2A: three original-host READ endpoints in existing OAuth MCP.
 * No new server, no native shell, no arbitrary deviceId supplied by caller.
 * Pinned real BRC store + authenticated hub socket and exact owner are
 * authorization; agent self-reported hello is NEVER sufficient by itself.
 * Source only until an authorized paired BRC/WSS cutover.
 */
import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';
import type { DeviceHub } from '../device-hub.js';
import type { SqliteStore } from '../store/sqlite.js';
import type { InvokeContext } from './invoke.js';

type Host = 'windows' | 'windows-scm' | 'hermes-vps' | 'yfc-vps';
type Tool = 'native_file_stat' | 'native_file_read' |
            'native_file_list' | 'native_file_search';
type SafeArgs = { project: string; relative: string; cursor?:string } |
                { project: string; query: string; mode: string; relative_root: string; cursor?:string };
const READ: Tool[] = ['native_file_stat','native_file_read','native_file_list'];
const ALL: Tool[] = [...READ,'native_file_search'];
const PROJECTS = ['hermes','your-fitness-coach','ai-development-toolkit',
                  'financial-horizon','second-brain'];
const HOSTS: Record<Host, {name:string; platform:string; id:RegExp; tools:Tool[]}> = {
  windows: {name:'H454 Windows native read-only', platform:'win32',
    id:/^h454-win-native-[a-f0-9]{32}$/, tools:ALL},
  // Match the exact worker HELLO. The permitted MCP methods are narrower.
  'windows-scm': {name:'H454 Windows SCM read-only', platform:'win32',
    id:/^h454-win-scm-[a-f0-9]{32}$/, tools:ALL},
  'hermes-vps': {name:'H454 Hermes VPS native read-only', platform:'linux',
    id:/^h454-linux-hermes-[a-f0-9]{32}$/, tools:ALL},
  'yfc-vps': {name:'H454 YFC VPS native read-only', platform:'linux',
    id:/^h454-linux-yfc-[a-f0-9]{32}$/, tools:ALL},
};
const DENY = {content:[{type:'text' as const,
  text:'{"status":"refused","reason":"native_host_read_denied"}'}], isError:true};
const HEX = /^[a-f0-9]{64}$/;
const READ_EXT = /\.(?:py|js|jsx|ts|tsx|mjs|cjs|md|mdx|txt|json|toml|yaml|yml|html|css|scss|sql|sh|ps1|go|rs|c|h|cpp|cs|xml)$/i;
const FORBIDDEN = new Set(['.git','.hg','.svn','.ssh','.aws','.gnupg',
  'vault','.vault','private-vault','secrets','.secrets','credentials',
  'node_modules','__pycache__','.terraform','.next','.cache']);
const SECRET = /(?:^|[._-])(?:secret|credential|token|password|private[-_]?key|api[-_]?key)(?:[._-]|$)/i;

function isWindows(host:Host):boolean {
  return HOSTS[host].platform==='win32';
}
function serviceRead(name:Tool):boolean {
  return name==='native_file_stat'||name==='native_file_read';
}
function schema(name:Tool) {
  const search = name === 'native_file_search';
  const host = {type:'string',enum:Object.keys(HOSTS).filter(h=>h!=='windows-scm'||serviceRead(name)),
    ...(serviceRead(name)?{description:'windows-scm requires the paired Windows service and project financial-horizon.'}:{})};
  const project = {type:'string',enum:PROJECTS};
  const fields:Record<string,object> = search
    ? {host,project,query:{type:'string',minLength:1,maxLength:96},
        mode:{type:'string',enum:['names','content']},
        relative_root:{type:'string',maxLength:1024,
          description:'Project-relative directory; use an empty string or . for the project root.'}}
    : {host,project,relative:{type:'string',maxLength:1024,
        description:name==='native_file_read'?'Project-relative file path.':
          'Project-relative path; use an empty string or . for the project root.'}};
  if(name==='native_file_list')fields.cursor={type:'string',maxLength:70,
    description:'Set to empty string for first page, then pass next_cursor until empty. Directory changes require restarting; scans are bounded by size and time.'};
  if(search)fields.cursor={type:'string',maxLength:2048,
    description:'Set to empty string for first page, then pass next_cursor until empty. incomplete means some content was omitted.'};
  return {name,description:'Original Windows or Linux host source READ only; owner-paired native device required',
    inputSchema:{type:'object',properties:fields,required:Object.keys(fields).filter(x=>x!=='cursor'),
                 additionalProperties:false},
    annotations:{title:name,readOnlyHint:true,destructiveHint:false,openWorldHint:false}};
}
export const NATIVE_THREE_TOOLS = ALL.map(schema);

function safePath(path:string, host:Host, root:boolean):boolean {
  if (typeof path!=='string' || path.length>1024 || (!root && !path)
      || path.startsWith('/') || path.startsWith('\\')
      || path.includes(':') || path.includes('\0') ||
      [...path].some(c=>c.charCodeAt(0)<32)) return false;
  if (root && !path) return true;
  const sep = isWindows(host)?'\\':'/';
  const foreign = isWindows(host)?'/':'\\';
  if (path.includes(foreign))return false;
  const parts=path.split(sep);
  return parts.every(part=>part && part!=='.' && part!=='..'
    && !part.endsWith('.') && !part.endsWith(' ')
    && !FORBIDDEN.has(part.toLowerCase())
    && !part.toLowerCase().startsWith('.env')
    && !SECRET.test(part)
    && !/(?:\.pem|\.key|\.p12|\.pfx|\.kdbx|\.sqlite3?|\.db)$/i.test(part)
    && (!isWindows(host) || !/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$/i.test(part)));
}
function cursorParts(value:unknown):{offset:number;hash:string}|null {
  if(value==='')return {offset:0,hash:''};
  if(typeof value!=='string')return null;
  const match=/^([1-9][0-9]{0,4}):([a-f0-9]{64})$/.exec(value);
  if(!match||match[0]!==value)return null;
  const offset=Number(match[1]);
  return offset%64===0&&offset<16384?{offset,hash:match[2]}:null;
}
function searchCursor(value:unknown):boolean {
  return typeof value==='string' && value.length<=2048 && (value===''||/^[A-Za-z0-9_-]+$/.test(value));
}
function safeArgs(method:Tool, raw:unknown):{host:Host;args:SafeArgs}|null {
  if (!raw || typeof raw!=='object'||Array.isArray(raw))return null;
  const o=raw as Record<string,unknown>;
  const host=o.host;
  if (typeof host!=='string'||!Object.hasOwn(HOSTS,host))return null;
  const target=host as Host;
  if(target==='windows-scm' && (!serviceRead(method)||o.project!=='financial-horizon'))return null;
  if (!HOSTS[target].tools.includes(method)||typeof o.project!=='string'
      || !PROJECTS.includes(o.project))return null;
  if (method==='native_file_search') {
    const paged=Object.hasOwn(o,'cursor');
    const relativeRoot=o.relative_root==='.'?'':o.relative_root;
    if (Object.keys(o).sort().join(',')!==(paged?'cursor,host,mode,project,query,relative_root':'host,mode,project,query,relative_root')
        || (paged&&!searchCursor(o.cursor))
        || typeof o.query!=='string'||o.query.length<1||o.query.length>96
        || typeof o.mode!=='string'||!['names','content'].includes(o.mode)
        || typeof relativeRoot!=='string'||!safePath(relativeRoot,target,true)
        || [...o.query].some(c=>c.charCodeAt(0)<32))return null;
    const args={project:o.project,query:o.query,mode:o.mode,relative_root:relativeRoot};
    return {host:target,args:paged?{...args,cursor:o.cursor as string}:args};
  }
  const paged=method==='native_file_list' && Object.hasOwn(o,'cursor');
  const relative=method!=='native_file_read' && o.relative==='.'?'':o.relative;
  if (Object.keys(o).sort().join(',')!==(paged?'cursor,host,project,relative':'host,project,relative')
      || typeof relative!=='string'
      || (paged&&!cursorParts(o.cursor))
      || !safePath(relative,target,method!=='native_file_read')
      || (method==='native_file_read'&&!READ_EXT.test(relative)))return null;
  return {host:target,args:paged?{project:o.project,relative,cursor:o.cursor as string}
                              :{project:o.project,relative}};
}

function ownerRecord(store:SqliteStore, owner:string, host:Host):{id:string;tokenHash:string}|null {
  try {
    const p=HOSTS[host], rows=store.listDevices(owner).filter(d=>
      d.name===p.name || (typeof d.device_id==='string' && p.id.test(d.device_id)));
    if (rows.length!==1)return null;
    const d=rows[0];
    if (!p.id.test(d.device_id)||d.name!==p.name||d.platform!==p.platform||d.paused
        ||typeof d.token_hash!=='string'||!HEX.test(d.token_hash))return null;
    return {id:d.device_id,tokenHash:d.token_hash};
  }catch{return null;}
}
function ownerDevice(hub:DeviceHub, store:SqliteStore, owner:string, host:Host):string|null {
  try {
    const p=HOSTS[host], record=ownerRecord(store,owner,host);
    if(!record)return null;
    const live=hub.get(record.id);
    const socket=live?.socket as {hermesAuthTokenHash?:string}|undefined;
    if (!live||!socket||socket.hermesAuthTokenHash!==record.tokenHash
        ||live.ownerId!==owner||live.info.deviceId!==record.id
        ||live.info.name!==p.name||live.info.platform!==p.platform
        ||!Array.isArray(live.tools)||live.tools.length!==p.tools.length
        ||new Set(live.tools.map(t=>t.name)).size!==p.tools.length
        ||live.tools.some(t=>!p.tools.includes(t.name as Tool)))return null;
    return record.id;
  }catch{return null;}
}

// Only defer before dispatch, never retry a call with an uncertain outcome.
// Bounds prevent a disconnected device from consuming unbounded relay memory.
const MAX_WAITING = 16, MAX_WAITING_PER_OWNER = 4;
// Hermes can take about ten seconds to rebuild its admitted read snapshot.
// Allow bounded headroom for either Linux reader to reconnect before dispatch.
const WAIT_INTERVAL_MS = 200, WAIT_DEADLINE_MS = 20000;
// Both pinned Linux readers retire a connection after 16 dispatched calls.
// Count per socket, not per device: every fresh connection gets a new budget.
const LINUX_SESSION_CALLS = 16;
const socketCalls = new WeakMap<object,number>();
let waiting = 0;
const waitingByOwner = new Map<string,number>();
type OwnerRecord = {id:string;tokenHash:string};
type Reservation = {identity:OwnerRecord;socket:object|null};
function stillAuthorized(hub:DeviceHub,store:SqliteStore,owner:string,host:Host,expected:OwnerRecord):boolean {
  const current=ownerRecord(store,owner,host);
  return !!current && current.id===expected.id && current.tokenHash===expected.tokenHash
    && ownerDevice(hub,store,owner,host)===expected.id;
}
function reserveReady(hub:DeviceHub,store:SqliteStore,owner:string,host:Host,record:OwnerRecord):Reservation|null {
  try {
    if(!stillAuthorized(hub,store,owner,host,record))return null;
    if(host==='windows')return {identity:record,socket:null};
    const socket=hub.get(record.id)?.socket;
    if(host==='windows-scm')return socket?{identity:record,socket}:null;
    if(!socket || (socketCalls.get(socket)??0)>=LINUX_SESSION_CALLS)return null;
    socketCalls.set(socket,(socketCalls.get(socket)??0)+1);
    return {identity:record,socket};
  }catch{return null;}
}
function releaseReservation(reservation:Reservation):void {
  if(!reservation.socket||!socketCalls.has(reservation.socket))return;
  const count=socketCalls.get(reservation.socket)??0;
  if(count>1)socketCalls.set(reservation.socket,count-1);else socketCalls.delete(reservation.socket);
}
async function resolveOwnerDevice(hub:DeviceHub,store:SqliteStore,owner:string,host:Host):Promise<Reservation|null> {
  const ready=ownerDevice(hub,store,owner,host);
  if(ready){
    const record=ownerRecord(store,owner,host);
    if(!record || record.id!==ready || !stillAuthorized(hub,store,owner,host,record))return null;
    const slot=reserveReady(hub,store,owner,host,record);
    if(slot)return slot;
  }
  if(isWindows(host))return null;
  const record=ownerRecord(store,owner,host);
  if(!record)return null;
  try { if(hub.get(record.id) && !stillAuthorized(hub,store,owner,host,record))return null; }
  catch { return null; }
  const count=waitingByOwner.get(owner)??0;
  if(waiting>=MAX_WAITING || count>=MAX_WAITING_PER_OWNER)return null;
  waiting++; waitingByOwner.set(owner,count+1);
  try {
    const deadline=performance.now()+WAIT_DEADLINE_MS;
    while(performance.now()<deadline){
      await delay(Math.min(WAIT_INTERVAL_MS,Math.max(1,deadline-performance.now())));
      if(performance.now()>=deadline)return null;
      const current=ownerRecord(store,owner,host);
      if(!current || current.id!==record.id || current.tokenHash!==record.tokenHash)return null;
      if(hub.get(record.id)){
        if(!stillAuthorized(hub,store,owner,host,record))return null;
        const slot=reserveReady(hub,store,owner,host,record);
        if(slot)return slot;
      }
    }
    return null;
  }catch{return null;}
  finally {
    waiting--;
    const remaining=(waitingByOwner.get(owner)??1)-1;
    if(remaining)waitingByOwner.set(owner,remaining);else waitingByOwner.delete(owner);
  }
}
function exactKeys(value:Record<string,unknown>,names:string[]):boolean {
  return Object.keys(value).sort().join(',')===names.slice().sort().join(',');
}
function validResult(value:unknown, method:Tool, args:SafeArgs, host:Host):boolean {
  if(!value||typeof value!=='object'||Array.isArray(value))return false;
  const v=value as Record<string,unknown>;
  if(v.status!=='ok'||v.project!==args.project)return false;
  const common=['status','project'];
  if(method==='native_file_search'&&!exactKeys(v,[
    ...common,'relative_root','mode','matches','truncated',
    'entries_scanned','bytes_scanned',...('cursor' in args?['next_cursor','incomplete']:[])]))return false;
  if(method==='native_file_list'&&!exactKeys(v,[
    ...common,'relative','action','kind','entries','truncated',
    ...('cursor' in args?['next_cursor']:[])]))return false;
  if(method==='native_file_stat'&&!exactKeys(v,[
    ...common,'relative','action','kind','size_bytes']))return false;
  if(method==='native_file_read'&&!exactKeys(v,[
    ...common,'relative','action','kind','size_bytes',
    'encoding','sha256','data']))return false;
  if(method==='native_file_search'){
    const a=args as {relative_root:string;mode:string};
    if(v.relative_root!==a.relative_root||v.mode!==a.mode
        ||typeof v.truncated!=='boolean'||!Number.isInteger(v.entries_scanned)
        ||(v.entries_scanned as number)>512||(v.entries_scanned as number)<0
        ||!Number.isInteger(v.bytes_scanned)||(v.bytes_scanned as number)>2097152
        ||(v.bytes_scanned as number)<0
        ||!Array.isArray(v.matches)||v.matches.length>64)return false;
    if('cursor' in args&&(!searchCursor(v.next_cursor)||typeof v.incomplete!=='boolean'||
        v.truncated!==Boolean(v.next_cursor)))return false;
    return v.matches.every((m:unknown)=>{
      if(!m||typeof m!=='object'||Array.isArray(m))return false;
      const row=m as Record<string,unknown>;
      if(typeof row.path!=='string'||!safePath(row.path,host,false))return false;
      const prefix=a.relative_root+(isWindows(host)?'\\':'/');
      if(a.relative_root&&!(isWindows(host)
        ? row.path.toLowerCase().startsWith(prefix.toLowerCase())
        : row.path.startsWith(prefix)))return false;
      return a.mode==='names' ? Object.keys(row).sort().join(',')==='kind,path'
        && ['file','directory'].includes(row.kind as string)
        : Object.keys(row).sort().join(',')==='line,path'
          && Number.isSafeInteger(row.line)&&(row.line as number)>0;
    });
  }
  const a=args as {relative:string};
  if(v.relative!==a.relative||v.action!==method.slice('native_file_'.length))return false;
  if(method==='native_file_list') {
    if(v.kind!=='directory'||typeof v.truncated!=='boolean'
      ||!Array.isArray(v.entries)||v.entries.length>64)return false;
    if('cursor' in args){
      const before=cursorParts(args.cursor),after=cursorParts(v.next_cursor);
      if(!before||!after||v.truncated!==Boolean(v.next_cursor))return false;
      if(v.next_cursor && (after.offset!==before.offset+64||v.entries.length!==64
          ||(before.hash!==''&&before.hash!==after.hash)))return false;
    }
    const seen=new Set<string>();
    for(const item of v.entries){
      if(!item||typeof item!=='object'||Array.isArray(item))return false;
      const row=item as Record<string,unknown>;
      if(Object.keys(row).sort().join(',')!=='kind,name'
        ||!['file','directory'].includes(row.kind as string)
        ||typeof row.name!=='string'
        ||!safePath(row.name,host,false)
        ||row.name.includes('/')||row.name.includes('\\'))return false;
      const key=isWindows(host)?row.name.toLowerCase():row.name;
      if(seen.has(key))return false;
      seen.add(key);
    }
    return true;
  }
  if(!['file','directory'].includes(v.kind as string))return false;
  if(method==='native_file_stat'){
    return v.kind==='directory' ? v.size_bytes===null
      : Number.isSafeInteger(v.size_bytes)&&(v.size_bytes as number)>=0;
  }
  if(v.kind!=='file'||v.encoding!=='base64'||!Number.isSafeInteger(v.size_bytes)
      ||(v.size_bytes as number)<0||(v.size_bytes as number)>262144
      ||typeof v.sha256!=='string'||!HEX.test(v.sha256)
      ||typeof v.data!=='string'||v.data.length>349528
      ||!/^[A-Za-z0-9+/]*={0,2}$/.test(v.data)||v.data.length%4!==0)return false;
  const data=Buffer.from(v.data,'base64');
  return data.length===v.size_bytes && data.toString('base64')===v.data
    && createHash('sha256').update(data).digest('hex')===v.sha256;
}

export async function invokeOwnerNativeThreeRead(
    hub:DeviceHub,store:SqliteStore,ctx:InvokeContext,
    name:string,input:unknown) {
  if(!ALL.includes(name as Tool))return DENY;
  const tool=name as Tool;
  const checked=safeArgs(tool,input);
  if(!checked)return DENY;
  const started=Date.now();
  const reservation=await resolveOwnerDevice(hub,store,ctx.userId,checked.host);
  if(!reservation)return DENY;
  const identity=reservation.identity;
  const sameSocket=()=>{
    try { return !reservation.socket || hub.get(identity.id)?.socket===reservation.socket; }
    catch { return false; }
  };
  const authorized=()=>stillAuthorized(hub,store,ctx.userId,checked.host,identity);
  // A Linux reader can retire its socket normally. Pin the service through audit.
  const canReturn=()=>authorized() && (checked.host!=='windows-scm'||sameSocket());
  if(!sameSocket() || !authorized()){
    releaseReservation(reservation);
    return DENY;
  }
  const deviceId=identity.id;
  const argsHash=createHash('sha256').update(JSON.stringify(
      {host:checked.host,tool,args:checked.args})).digest('hex').slice(0,16);
  let result:Record<string,unknown>|null=null;
  let responded=false;
  try {
    const response=await hub.call(deviceId,tool,checked.args,{
      client:{name:ctx.clientId},timeoutMs:8000,
    });
    responded=true;
    if(response && !response.isError && Array.isArray(response.content)
       && response.content.length===1&&response.content[0]?.type==='text'
       && typeof response.content[0].text==='string'
       && response.content[0].text.length<=370000){
      const raw=JSON.parse(response.content[0].text);
      const wrapped=isWindows(checked.host) ? raw :
        raw && typeof raw==='object' && !Array.isArray(raw)
        && exactKeys(raw,['status','tool','id','result'])
        && raw.status==='ok' && raw.tool===tool
        && typeof raw.id==='string' && /^[A-Za-z0-9_-]{1,128}$/.test(raw.id)
        ? raw.result : null;
      if(validResult(wrapped,tool,checked.args,checked.host))
        result=wrapped as Record<string,unknown>;
    }
  }catch{
    // No reply may mean the reader did not count the call. Release capacity
    // for future independent requests, but never replay this uncertain call.
    if(!responded)releaseReservation(reservation);
    // Never forward original host exception paths or socket errors.
  }
  if(!canReturn())result=null;
  try {
    store.audit({ts:started,user_id:ctx.userId,device_id:deviceId,
      client:ctx.clientId,tool:tool,args_hash:argsHash,ok:result?1:0,
      ms:Date.now()-started,error:result?null:'NATIVE_HOST_READ_DENIED'});
  }catch{return DENY;}
  // Revocation and deletion may race both remote call and audit.
  if(!canReturn())return DENY;
  return result ? {content:[{type:'text' as const,text:JSON.stringify(result)}],
    isError:false} : DENY;
}
