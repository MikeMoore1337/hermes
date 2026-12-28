#!/usr/bin/env node
// Hermes #454: invoke the compiled EXISTING MCP relay's new native dispatcher
// against synthetic owner/device records. No owner host IO.
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';

const root=process.cwd();
const url=pathToFileURL(path.join(root,
  'packages/relay/dist/mcp/hermes-native-three-read.js')).href;
const {NATIVE_THREE_TOOLS,invokeOwnerNativeThreeRead}=await import(url);
const assert=(check,why)=>{if(!check)throw Error(why);};
const repository=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const python=spawnSync(process.env.H454_TEST_PYTHON || 'python3',['-B','-m','tests.h454_native_wire_fixture'],
  {cwd:repository,encoding:'utf8',timeout:10000,windowsHide:true});
assert(python.status===0,'ACTUAL_PYTHON_WIRE_FIXTURE_FAILED');
const actualLinuxRead=JSON.parse(python.stdout);
const ctx={userId:'owner-1',clientId:'chatgpt-fixture'};
const profiles=[
 {host:'windows',name:'H454 Windows native read-only',id:'h454-win-native-'+'a'.repeat(32),platform:'win32',n:4},
 {host:'hermes-vps',name:'H454 Hermes VPS native read-only',id:'h454-linux-hermes-'+'b'.repeat(32),platform:'linux',n:4},
 {host:'yfc-vps',name:'H454 YFC VPS native read-only',id:'h454-linux-yfc-'+'c'.repeat(32),platform:'linux',n:4},
];
const SHA=createHash('sha256').update('abc').digest('hex');
const denied=(response)=>response?.isError===true
  && JSON.stringify(response).includes('native_host_read_denied');
assert(NATIVE_THREE_TOOLS.length===4,'EXACT_TOOL_CATALOG');
assert(new Set(NATIVE_THREE_TOOLS.map(x=>x.name)).size===4,'NO_DUPLICATES');
const rows=profiles.map(p=>({device_id:p.id,user_id:ctx.userId,name:p.name,
    platform:p.platform,paused:0,token_hash:'f'.repeat(64)}));
const devices=new Map(profiles.map(p=>[p.id,{
    ownerId:ctx.userId,
    info:{deviceId:p.id,name:p.name,platform:p.platform,arch:'x64'},
    tools:(p.n===3
      ? ['native_file_stat','native_file_read','native_file_list']
      : ['native_file_stat','native_file_read','native_file_list','native_file_search'])
      .map(name=>({name})),
    socket:{hermesAuthTokenHash:'f'.repeat(64)},
}]));
const audited=[];
let rotateDuringAudit=false;
const store={
  listDevices(owner){return rows.filter(row=>row.user_id===owner);},
  audit(record){
    audited.push(record);
    if(rotateDuringAudit){
      rows.find(r=>r.device_id===record.device_id).token_hash='1'.repeat(64);
      devices.get(record.device_id).socket.hermesAuthTokenHash='1'.repeat(64);
    }
  },
};
let calls=0, revokeNext=false, rotateNext=false, malformed=false, escapeSearch=false, failCall=false;
let invalidNext=false;
const hub={
  get(id){return devices.get(id);},
  async call(id,tool,args,opts){
    calls++;
    if(failCall)throw Error('synthetic uncertain result');
    assert(opts.timeoutMs===8000,'BOUNDED_TIME');
    assert(opts.client.name===ctx.clientId,'CLIENT_BOUND');
    assert(!('host' in args),'HOST_NOT_SENT_TO_AGENT');
    const row=profiles.find(p=>p.id===id);
    assert(row,'UNKNOWN_DEVICE_ROUTE');
    let payload;
    if(tool==='native_file_read'){
      payload={status:'ok',project:args.project,relative:args.relative,
        action:'read',kind:'file',size_bytes:3,
        encoding:'base64',data:'YWJj',sha256:SHA};
    } else if(tool==='native_file_stat'){
      payload={status:'ok',project:args.project,relative:args.relative,
        action:'stat',kind:'directory',size_bytes:null};
    } else if(tool==='native_file_list'){
      const paging=Object.hasOwn(args,'cursor');
      const second=paging&&args.cursor!=='';
      const entries=Array.from({length:second?1:64},(_,i)=>({name:`file-${i}.py`,kind:'file'}));
      payload={status:'ok',project:args.project,relative:args.relative,
        action:'list',kind:'directory',entries,truncated:paging&&!second};
      if(paging)payload.next_cursor=second?(invalidNext?'128:'+'b'.repeat(64):''):'64:'+'a'.repeat(64);
    } else if(tool==='native_file_search'){
      const child=args.relative_root+(row.host==='windows'?'\\':'/')+'safe.py';
      payload={status:'ok',project:args.project,relative_root:args.relative_root,
        mode:'names',matches:[{path:args.relative_root&&!escapeSearch?child:'src',
          kind:args.relative_root&&!escapeSearch?'file':'directory'}],
        entries_scanned:1,bytes_scanned:0,truncated:false};
      if(Object.hasOwn(args,'cursor')){
        payload.next_cursor=args.cursor===''?'YWJj':'';
        payload.truncated=Boolean(payload.next_cursor);
        payload.incomplete=false;
      }
    }else throw Error('UNEXPECTED_TOOL');
    if(malformed)payload.secret='should-not-leak';
    if(revokeNext) rows.find(r=>r.device_id===id).paused=1;
    if(rotateNext){
      rows.find(r=>r.device_id===id).token_hash='1'.repeat(64);
      devices.get(id).socket.hermesAuthTokenHash='1'.repeat(64);
    }
    if(row.host==='hermes-vps' && tool==='native_file_read' && !malformed && !revokeNext)
      return actualLinuxRead;
    const value=row.host==='windows' ? payload
      : {status:'ok',tool,id:'call-id-1',result:payload};
    return {isError:false,content:[{type:'text',text:JSON.stringify(value)}]};
  },
};

for(const p of profiles){
  const args={host:p.host,project:'hermes',relative:'README.md'};
  const got=await invokeOwnerNativeThreeRead(hub,store,ctx,
    'native_file_read',args);
  assert(!got.isError,'VALID_NATIVE_READ_REFUSED_'+p.host);
  const value=JSON.parse(got.content[0].text);
  assert(value.sha256===SHA&&value.data==='YWJj','BODY_NOT_VALIDATED');
  for(const wrong of [
    {...args,deviceId:'h15-win-05be75515428'},
    {...args,approved:true},
    {...args,relative:'../private.md'},
    {...args,relative:'.env'},
    {...args,relative:'vault/secret.md'},
    {...args,project:'unknown'},
  ]){
    assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,
      'native_file_read',wrong)), 'UNSAFE_NATIVE_ARGUMENT_ACCEPTED');
  }
  const row=rows.find(x=>x.device_id===p.id);
  row.paused=1;
  assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,
    'native_file_read',args)), 'PAUSED_DEVICE_ALLOWED');
  row.paused=0;
  const live=devices.get(p.id);
  live.socket.hermesAuthTokenHash='0'.repeat(64);
  assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,
    'native_file_read',args)), 'STALE_TOKEN_SOCKET_ALLOWED');
  live.socket.hermesAuthTokenHash='f'.repeat(64);
  malformed=true;
  assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,
    'native_file_read',args)), 'UNEXPECTED_DATA_FIELD_ACCEPTED');
  malformed=false;
  revokeNext=true;
  assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,
    'native_file_read',args)), 'MIDFLIGHT_REVOCATION_ALLOWED');
  revokeNext=false;
  row.paused=0;
  {
    const found=await invokeOwnerNativeThreeRead(hub,store,ctx,
      'native_file_search',{host:p.host,project:'hermes',query:'src',
         mode:'names',relative_root:'.'});
    assert(!found.isError,'NATIVE_SEARCH_REFUSED_'+p.host);
    assert(JSON.parse(found.content[0].text).relative_root==='', 'ROOT_DOT_NOT_CANONICALIZED');
    const pageArgs={host:p.host,project:'hermes',query:'src',mode:'names',relative_root:'.',cursor:''};
    const firstSearch=await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_search',pageArgs);
    assert(!firstSearch.isError,'PAGED_SEARCH_FIRST_REFUSED');
    const searchCursor=JSON.parse(firstSearch.content[0].text).next_cursor;
    assert(searchCursor==='YWJj','PAGED_SEARCH_CURSOR_MISSING');
    const nextSearch=await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_search',{...pageArgs,relative_root:'',cursor:searchCursor});
    assert(!nextSearch.isError&&JSON.parse(nextSearch.content[0].text).next_cursor==='', 'PAGED_SEARCH_LAST_REFUSED');
    for(const root of ['..','./','../outside','src/../outside'])
      assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_search',{...pageArgs,relative_root:root})),
        'UNSAFE_SEARCH_ROOT_ACCEPTED');
    assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_search',{...pageArgs,cursor:'bad!'})),
      'PAGED_SEARCH_INVALID_CURSOR_ACCEPTED');
    const nested={host:p.host,project:'hermes',query:'safe',mode:'names',relative_root:'different'};
    assert(!(await invokeOwnerNativeThreeRead(hub,store,ctx,
      'native_file_search',nested)).isError, 'NESTED_SEARCH_REFUSED_'+p.host);
    escapeSearch=true;
    assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,
      'native_file_search',nested)), 'SEARCH_ROOT_ESCAPE_ACCEPTED');
    escapeSearch=false;
  }
  {
    const stat=await invokeOwnerNativeThreeRead(hub,store,ctx,
      'native_file_stat',{host:p.host,project:'hermes',relative:'.'});
    assert(!stat.isError && JSON.parse(stat.content[0].text).relative==='',
      'STAT_ROOT_DOT_NOT_CANONICALIZED_'+p.host);
    assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,
      'native_file_read',{host:p.host,project:'hermes',relative:'.'})),
      'READ_DIRECTORY_AS_FILE_ACCEPTED_'+p.host);
    const list={host:p.host,project:'hermes',relative:'.',cursor:''};
    const first=await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_list',list);
    assert(!first.isError,'PAGED_LIST_FIRST_REFUSED_'+p.host);
    assert(JSON.parse(first.content[0].text).relative==='', 'LIST_ROOT_DOT_NOT_CANONICALIZED');
    const cursor=JSON.parse(first.content[0].text).next_cursor;
    assert(cursor==='64:'+'a'.repeat(64),'PAGED_LIST_CURSOR_NOT_RETURNED');
    const second=await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_list',{...list,relative:'',cursor});
    assert(!second.isError&&JSON.parse(second.content[0].text).next_cursor==='', 'PAGED_LIST_LAST_REFUSED');
    const later=await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_list',
      {...list,cursor:'1024:'+'a'.repeat(64)});
    assert(!later.isError,'PAGED_LIST_LARGE_CURSOR_REFUSED');
    invalidNext=true;
    assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_list',{...list,cursor})),
      'INVALID_NEXT_CURSOR_ACCEPTED');
    invalidNext=false;
    assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_list',{...list,cursor:'65:'+'a'.repeat(64)})),
      'INVALID_INPUT_CURSOR_ACCEPTED');
    assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_list',{...list,cursor:'16384:'+'a'.repeat(64)})),
      'OVER_BUDGET_CURSOR_ACCEPTED');
    if(p.host==='windows'){
      const nested={...list,relative:'src\\nested'};
      assert(!(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_list',nested)).isError,
        'WINDOWS_NESTED_LIST_REFUSED');
      for(const relative of ['..\\private','.git','src\\.env','src/escape'])
        assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_list',{...list,relative})),
          'WINDOWS_UNSAFE_LIST_ACCEPTED');
    }
    if(p.host!=='windows')devices.set(p.id,{...devices.get(p.id),socket:{...devices.get(p.id).socket}});
  }
}

// #853. The owner reader may remain connected during a restricted SCM pilot.
// An explicit service request must never reach it, even after a revocation.
{
  const args={host:'windows-scm',project:'financial-horizon',relative:'README.md'};
  const read='native_file_read', stat='native_file_stat';
  const id='h454-win-scm-'+'5'.repeat(32);
  const name='H454 Windows SCM read-only';
  const row={...rows[0],name,device_id:id};
  const legacy=devices.get(profiles[0].id);
  const live={...legacy,info:{...legacy.info,deviceId:id,name},
    socket:{hermesAuthTokenHash:row.token_hash}};
  const run=(tool=read,input=args)=>invokeOwnerNativeThreeRead(hub,store,ctx,tool,input);
  const refuse=async(label,tool=read,input=args)=>{
    const start=calls;
    assert(denied(await run(tool,input)) && calls===start, label);
  };
  await refuse('SCM_MISSING_FELL_BACK_TO_OWNER');
  rows.push(row);
  await refuse('SCM_OFFLINE_FELL_BACK_TO_OWNER');
  devices.set(id,live);
  // The fake worker sends the same native wire response as the owner reader.
  profiles.push({host:'windows',name,id,platform:'win32',n:4});
  for(const tool of [stat,read]){
    const start=calls;
    const reply=await run(tool);
    assert(!reply.isError && calls===start+1 && audited.at(-1)?.device_id===id,
      'SCM_READ_NOT_BOUND_TO_SERVICE');
  }
  for(const tool of NATIVE_THREE_TOOLS){
    const offered=tool.inputSchema.properties.host.enum.includes(args.host);
    assert(offered===[stat,read].includes(tool.name),'SCM_CATALOG_SCOPE');
  }
  assert(!(await run(read,{...args,host:'windows'})).isError &&
    audited.at(-1)?.device_id===profiles[0].id,'EXISTING_READER_CHANGED');
  for(const wrong of [
    {...args,project:'hermes'}, {...args,project:'ai-development-toolkit'},
    {...args,relative:'src/foreign.md'}, {...args,relative:'..\\outside.md'},
    {...args,relative:'.git\\config'}, {...args,relative:'.env'},
    {...args,relative:'vault\\text.md'}, {...args,relative:'NUL.md'}, {...args,deviceId:id}
  ])await refuse('SCM_ARGUMENT_SCOPE',stat,wrong);
  await refuse('SCM_LIST_SCOPE','native_file_list',{...args,relative:''});
  await refuse('SCM_SEARCH_SCOPE','native_file_search',
    {host:args.host,project:args.project,query:'file',mode:'names',relative_root:''});
  row.paused=1;
  await refuse('SCM_PAUSED_FELL_BACK_TO_OWNER');
  row.paused=0;
  rows.push({...row});
  await refuse('SCM_AMBIGUOUS_OWNER');
  rows.pop();
  row.device_id=profiles[0].id;
  await refuse('SCM_NAME_WITH_LEGACY_ID');
  row.device_id=id;
  row.name=profiles[0].name;
  await refuse('SCM_ID_WITH_LEGACY_NAME');
  row.name=name;
  live.tools=[...legacy.tools,{name:'unexpected'}];
  await refuse('SCM_UNEXPECTED_WORKER_CATALOG');
  live.tools=legacy.tools;
  live.ownerId='another-owner';
  await refuse('SCM_FOREIGN_OWNER');
  live.ownerId=ctx.userId;
  live.socket.hermesAuthTokenHash='3'.repeat(64);
  await refuse('SCM_TOKEN_MISMATCH');
  live.socket.hermesAuthTokenHash=row.token_hash;
  {
    const start=calls;
    failCall=true;
    assert(denied(await run()) && calls===start+1,'SCM_UNCERTAIN_READ_REPLAYED');
    failCall=false;
    const swapping={...hub,async call(...params){
      const response=await hub.call(...params);
      live.socket={...live.socket};
      return response;
    }};
    assert(denied(await invokeOwnerNativeThreeRead(swapping,store,ctx,read,args)) &&
      calls===start+2 && audited.at(-1)?.ok===0,'SCM_RECONNECTED_DURING_READ');
  }
  revokeNext=true;
  const start=calls;
  assert(denied(await run()) && calls===start+1 && row.paused===1,
    'SCM_REVOKED_DURING_READ');
  revokeNext=false;
  row.paused=0;
  rotateDuringAudit=true;
  assert(denied(await run()) && calls===start+2,'SCM_ROTATED_DURING_AUDIT');
  rotateDuringAudit=false;
  devices.delete(id);
  rows.pop();
  profiles.pop();
  await refuse('SCM_RETIRED_FELL_BACK_TO_OWNER');
}

// Calls arriving during the owner's brief disconnect wait before dispatch.
// They are never replayed after dispatch, and every identity change fails closed.
const yfc=profiles.find(p=>p.host==='yfc-vps');
const yfcRow=rows.find(r=>r.device_id===yfc.id);
const yfcLive=devices.get(yfc.id);
const request={host:yfc.host,project:'hermes',relative:'README.md'};
devices.delete(yfc.id);
let before=calls;
const waiting=invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request);
setTimeout(()=>devices.set(yfc.id,yfcLive),100);
assert(!(await waiting).isError && calls===before+1,'RECONNECT_WAIT_MUST_DISPATCH_ONCE');

// A real YFC restart was observed to complete just after the old 4s window.
// Exercise that delay without dispatching to the absent socket or replaying.
devices.delete(yfc.id);
before=calls;
const slowReconnect=invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request);
setTimeout(()=>devices.set(yfc.id,{...yfcLive,socket:{...yfcLive.socket}}),5200);
assert(!(await slowReconnect).isError && calls===before+1,'SLOW_RECONNECT_MUST_DISPATCH_ONCE');

devices.delete(yfc.id);
before=calls;
const revoked=invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request);
setTimeout(()=>{yfcRow.paused=1;},100);
assert(denied(await revoked) && calls===before,'REVOKED_WHILE_WAITING');
yfcRow.paused=0;

const changedToken=invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request);
setTimeout(()=>{yfcRow.token_hash='1'.repeat(64);},100);
assert(denied(await changedToken) && calls===before,'TOKEN_CHANGED_WHILE_WAITING');
yfcRow.token_hash='f'.repeat(64);

const duplicate=invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request);
setTimeout(()=>{rows.push({...yfcRow});},100);
assert(denied(await duplicate) && calls===before,'AMBIGUOUS_OWNER_WHILE_WAITING');
rows.pop();

const forged=invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request);
setTimeout(()=>devices.set(yfc.id,{...yfcLive,ownerId:'other-owner'}),100);
assert(denied(await forged) && calls===before,'FORGED_RECONNECT_MUST_NOT_DISPATCH');
devices.delete(yfc.id);

const bounded=Array.from({length:4},()=>invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request));
assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request)),
  'OWNER_WAIT_LIMIT_NOT_ENFORCED');
setTimeout(()=>devices.set(yfc.id,yfcLive),100);
assert((await Promise.all(bounded)).every(result=>!result.isError),'BOUNDED_WAIT_RECOVERY_FAILED');
assert(calls===before+4,'BOUNDED_WAIT_DISPATCH_COUNT');

// Different owners cannot fill an unbounded number of pending requests either.
const extraRows=Array.from({length:5},(_,i)=>({
  ...yfcRow,user_id:'extra-owner-'+i,device_id:'h454-linux-yfc-'+String(i+1).repeat(32),
}));
rows.push(...extraRows);
const globalPending=extraRows.slice(0,4).flatMap(row=>Array.from({length:4},()=>
  invokeOwnerNativeThreeRead(hub,store,{userId:row.user_id,clientId:'synthetic'},'native_file_read',request)));
assert(denied(await invokeOwnerNativeThreeRead(hub,store,
  {userId:extraRows[4].user_id,clientId:'synthetic'},'native_file_read',request)),
  'GLOBAL_WAIT_LIMIT_NOT_ENFORCED');
for(const row of extraRows)row.paused=1;
assert((await Promise.all(globalPending)).every(denied),'GLOBAL_WAIT_REVOCATION_NOT_ENFORCED');
rows.splice(rows.length-extraRows.length,extraRows.length);

failCall=true;
before=calls;
assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request)),
  'UNCERTAIN_DISPATCH_MUST_FAIL_CLOSED');
assert(calls===before+1,'UNCERTAIN_DISPATCH_MUST_NOT_RETRY');
failCall=false;

rotateNext=true;
assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request)),
  'MIDFLIGHT_TOKEN_ROTATION_ALLOWED');
rotateNext=false;
yfcRow.token_hash=yfcLive.socket.hermesAuthTokenHash='f'.repeat(64);
rotateDuringAudit=true;
assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request)),
  'TOKEN_ROTATION_DURING_AUDIT_ALLOWED');
rotateDuringAudit=false;
yfcRow.token_hash=yfcLive.socket.hermesAuthTokenHash='f'.repeat(64);

devices.delete(yfc.id);
before=calls;
assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request)),
  'OFFLINE_WAIT_MUST_EXPIRE');
assert(calls===before,'OFFLINE_WAIT_MUST_NOT_DISPATCH');
devices.set(yfc.id,yfcLive);

// A still-visible socket retires immediately after the sixteenth call. The
// seventeenth call must remain undispatched until a fresh socket appears.
const newYfcSocket=()=>({...yfcLive,socket:{...yfcLive.socket}});

// An uncertain failure is never replayed, but cannot permanently consume a
// future session slot when the reader may have discarded the frame.
devices.set(yfc.id,newYfcSocket());
before=calls;
failCall=true;
const unnormalizedRequest={...request,relative:'a\u0301.md'};
assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',unnormalizedRequest)),
  'UNCERTAIN_FAILURE_MUST_DENY');
failCall=false;
assert(calls===before+1,'UNCERTAIN_FAILURE_MUST_NOT_RETRY');
for(let i=0;i<16;i++){
  assert(!(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request)).isError,
    'FAILED_SLOT_NOT_RELEASED_'+i);
}
assert(calls===before+17,'FAILED_SLOT_DISPATCH_COUNT');

// A received but invalid result still consumed a call on the reader.
devices.set(yfc.id,newYfcSocket());
before=calls;
malformed=true;
assert(denied(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request)),
  'MALFORMED_RESULT_ACCEPTED');
malformed=false;
for(let i=0;i<15;i++){
  assert(!(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request)).isError,
    'MALFORMED_RESULT_BUDGET_'+i);
}
const afterMalformed=invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request);
await new Promise(resolve=>setTimeout(resolve,50));
assert(calls===before+16,'MALFORMED_RESULT_SLOT_NOT_COUNTED');
devices.set(yfc.id,newYfcSocket());
assert(!(await afterMalformed).isError && calls===before+17,'MALFORMED_BUDGET_RECOVERY');

// Revocation between reservation and dispatch must release the unused slot.
devices.set(yfc.id,newYfcSocket());
let schedulePause=true;
const pauseBetween={...hub,get(id){
  const result=hub.get(id);
  if(schedulePause){schedulePause=false;queueMicrotask(()=>{yfcRow.paused=1;});}
  return result;
}};
before=calls;
assert(denied(await invokeOwnerNativeThreeRead(pauseBetween,store,ctx,'native_file_read',request)),
  'PRE_DISPATCH_REVOCATION_ALLOWED');
assert(calls===before,'PRE_DISPATCH_REVOCATION_SENT');
yfcRow.paused=0;
for(let i=0;i<16;i++){
  assert(!(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request)).isError,
    'UNDISPATCHED_RESERVATION_NOT_RELEASED_'+i);
}

// A socket replaced before dispatch is never charged or sent as the old one.
const replacedLive=newYfcSocket();
devices.set(yfc.id,replacedLive);
let scheduleReplace=true;
const replaceBetween={...hub,get(id){
  const result=hub.get(id);
  if(scheduleReplace){scheduleReplace=false;queueMicrotask(()=>devices.set(yfc.id,newYfcSocket()));}
  return result;
}};
before=calls;
assert(denied(await invokeOwnerNativeThreeRead(replaceBetween,store,ctx,'native_file_read',request)),
  'PRE_DISPATCH_SOCKET_REPLACEMENT_ALLOWED');
assert(calls===before,'PRE_DISPATCH_SOCKET_REPLACEMENT_SENT');

devices.set(yfc.id,newYfcSocket());
before=calls;
for(let i=0;i<16;i++){
  assert(!(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request)).isError,
    'YFC_SESSION_CALL_REFUSED_'+i);
}
assert(calls===before+16,'YFC_SESSION_COUNT');
const afterBudget=invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request);
await new Promise(resolve=>setTimeout(resolve,50));
assert(calls===before+16,'EXHAUSTED_SOCKET_DISPATCHED');
devices.set(yfc.id,newYfcSocket());
assert(!(await afterBudget).isError && calls===before+17,'NEW_SOCKET_NOT_USED_ONCE');

// Reservations must serialize the seventeenth simultaneous call too.
devices.set(yfc.id,newYfcSocket());
before=calls;
const simultaneous=Array.from({length:17},()=>
  invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',request));
await new Promise(resolve=>setTimeout(resolve,50));
assert(calls===before+16,'CONCURRENT_EXHAUSTED_SOCKET_DISPATCHED');
devices.set(yfc.id,newYfcSocket());
assert((await Promise.all(simultaneous)).every(result=>!result.isError),
  'CONCURRENT_SESSION_RECONNECT_FAILED');
assert(calls===before+17,'CONCURRENT_DISPATCH_COUNT');

// Hermes has the same 16-call worker lifecycle as YFC.
const hermes=profiles.find(p=>p.host==='hermes-vps');
const hermesLive=devices.get(hermes.id);
const freshHermes=()=>({...hermesLive,socket:{...hermesLive.socket}});
const hermesRequest={host:'hermes-vps',project:'hermes',relative:'README.md'};
devices.set(hermes.id,freshHermes());
before=calls;
for(let i=0;i<16;i++){
  assert(!(await invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',hermesRequest)).isError,
    'HERMES_SESSION_CALL_REFUSED_'+i);
}
const afterHermesBudget=invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',hermesRequest);
await new Promise(resolve=>setTimeout(resolve,50));
assert(calls===before+16,'HERMES_EXHAUSTED_SOCKET_DISPATCHED');
devices.set(hermes.id,freshHermes());
assert(!(await afterHermesBudget).isError&&calls===before+17,'HERMES_RECONNECT_FAILED');
devices.delete(hermes.id);
before=calls;
const slowHermes=invokeOwnerNativeThreeRead(hub,store,ctx,'native_file_read',hermesRequest);
setTimeout(()=>devices.set(hermes.id,freshHermes()),10500);
assert(!(await slowHermes).isError&&calls===before+1,'HERMES_MEASURED_RECONNECT_REFUSED');

assert(audited.length>=profiles.length,'NO_AUDIT');
assert(audited.every(x=>x.user_id===ctx.userId&&
  typeof x.args_hash==='string'&&x.args_hash.length===16),
  'AUDIT_PRIVACY_OR_OWNER_MISMATCH');
console.log('H454_THREE_NATIVE_MCP_ROUTE_E2E=PASS');
console.log('H454_OWNER_ORIGINAL_HOSTS=NOT_RUN');
