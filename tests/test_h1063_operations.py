"""Bounded local operation contracts with synthetic users, devices and SQLite."""
from pathlib import Path
import json
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import h1063_operation_id_patch as patcher
from scripts.h15_remote_commander_candidate_audit import AuditError

ROOT = Path(__file__).resolve().parents[1]


class OperationTests(unittest.TestCase):
    def test_relay_concurrency_limit_is_versioned_scoped_and_enforced(self):
        node=shutil.which('node')
        if not node:
            self.skipTest('Node unavailable')
        version=subprocess.run([node,'--version'],capture_output=True,text=True,check=True).stdout.strip()
        if int(version.removeprefix('v').split('.')[0]) < 24:
            self.skipTest('Node 24 required')
        with tempfile.TemporaryDirectory() as temporary:
            folder=Path(temporary)
            module=folder/'operations.ts'
            shutil.copyfile(ROOT/'deploy/h15/hermes-operations.template.ts',module)
            (folder/'package.json').write_text('{"type":"module"}',encoding='utf-8')
            (folder/'hermes-policy.js').write_text("export function isPermittedRemoteTool(n){return n==='write_file'}\n",encoding='utf-8')
            code=r"""
const assert=require('node:assert/strict'),{DatabaseSync}=require('node:sqlite'),{pathToFileURL}=require('node:url');
(async()=>{
 const api=await import(pathToFileURL(process.argv[1]).href),db=new DatabaseSync(':memory:');
 db.exec('CREATE TABLE audit (user_id TEXT,device_id TEXT,tool TEXT,ok INTEGER)');
 const id='h454-win-personal-'+'a'.repeat(32),name='H454 Windows personal Commander';
 let grant={device_id:id,user_id:'owner',token_hash:'token',name,platform:'win32',paused:0},failAudit=false;
 const dev={ownerId:'owner',info:{deviceId:id,name,platform:'win32',arch:'x64'},
  socket:{hermesAuthTokenHash:'token'},tools:[{name:'hermes_inspect_personal_config'}]};
 const store={db,getDevice:key=>key===id?grant:undefined,audit:row=>{
  if(failAudit) throw Error('fixture audit failure');
  db.prepare('INSERT INTO audit VALUES (?,?,?,?)').run(row.user_id,row.device_id,row.tool,row.ok);
 }};
 const hub={resolveDefault:()=>id,get:key=>key===id?dev:undefined,
  call:async()=>({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
   roots:[{access_path:'D:/fixture',original_path:'D:/fixture'}],operations:['write_file']})}]})};
 const ctx={userId:'owner',clientId:'fixture'},other={...ctx,userId:'other'};
 const set=(revision,value,who=ctx)=>api.updatePersonalConfig({deviceId:id,key:'max_running_recoverable_calls',
  expected_revision:revision,value},hub,store,who);
 const read=()=>api.readPersonalConfig({deviceId:id},hub,store,ctx);
 assert.equal((await read()).relay_operation_settings.max_running_recoverable_calls,4);
 assert.equal((await set(0,5)).reason,'invalid_arguments');
 assert.equal((await set(0,2,other)).reason,'device_unavailable');
 const changed=await set(0,2);
 assert.equal(changed.status,'changed');assert.equal(changed.applies_after_reconnect,false);
 assert.equal(changed.previous_value,4);assert.equal((await read()).relay_operation_settings.revision,1);
 assert.equal((await set(0,3)).reason,'settings_revision_changed');
 let pending=[];const invoke=()=>new Promise(resolve=>pending.push(resolve));
 const action=(name,args)=>api.operationAction(name,args,hub,store,ctx,invoke);
 const start=()=>{const p=action('prepare_remote_tool_call',{deviceId:id});return {id:p.operationId,
  result:action('start_remote_tool_call',{operationId:p.operationId,tool:'write_file',arguments:{}})}};
 const a=start(),b=start();assert.equal(a.result.state,'running');assert.equal(b.result.state,'running');
 await new Promise(resolve=>setImmediate(resolve));assert.equal(pending.length,2);
 assert.equal((await set(1,1)).status,'changed');
 const c=start();assert.equal(c.result.reason,'operation_device_busy');
 pending.shift()({ok:true,result:{content:[]}});await new Promise(resolve=>setImmediate(resolve));
 assert.equal(action('start_remote_tool_call',{operationId:c.id,tool:'write_file',arguments:{}}).reason,'operation_device_busy');
 pending.shift()({ok:true,result:{content:[]}});await new Promise(resolve=>setImmediate(resolve));
 assert.equal(action('start_remote_tool_call',{operationId:c.id,tool:'write_file',arguments:{}}).state,'running');
 await new Promise(resolve=>setImmediate(resolve));pending.shift()({ok:true,result:{content:[]}});
 await new Promise(resolve=>setImmediate(resolve));
 const d=start();await new Promise(resolve=>setImmediate(resolve));
 pending.shift()({ok:false});await new Promise(resolve=>setImmediate(resolve));
 assert.equal(action('get_tool_result',{operationId:d.id}).state,'unknown');
 const e=start();assert.equal(e.result.reason,'operation_device_busy');
 const configCall=hub.call;
 dev.tools.push({name:'hermes_get_cached_result'});
 hub.call=async()=>({content:[{type:'text',text:JSON.stringify({status:'found',result:{content:[]}})}]});
 assert.equal(action('get_tool_result',{operationId:d.id}).recovery_requested,true);
 await new Promise(resolve=>setImmediate(resolve));
 assert.equal(action('get_tool_result',{operationId:d.id}).state,'success');
 assert.equal(action('start_remote_tool_call',{operationId:e.id,tool:'write_file',arguments:{}}).state,'running');
 await new Promise(resolve=>setImmediate(resolve));
 const afterRestart=await import(pathToFileURL(process.argv[1]).href+'?restart-limit=1');
 const resumed=(name,args)=>afterRestart.operationAction(name,args,hub,store,ctx,invoke);
 const f=resumed('prepare_remote_tool_call',{deviceId:id});
 assert.equal(resumed('get_tool_result',{operationId:e.id}).state,'unknown');
 assert.equal(resumed('start_remote_tool_call',{operationId:f.operationId,tool:'write_file',arguments:{}}).reason,'operation_device_busy');
 await new Promise(resolve=>setImmediate(resolve));
 assert.equal(resumed('get_tool_result',{operationId:e.id}).state,'success');
 assert.equal(resumed('start_remote_tool_call',{operationId:f.operationId,tool:'write_file',arguments:{}}).state,'running');
 await new Promise(resolve=>setImmediate(resolve));
 pending.shift()({ok:true,result:{content:[]}});pending.shift()({ok:true,result:{content:[]}});
 await new Promise(resolve=>setImmediate(resolve));hub.call=configCall;
 const g=start();await new Promise(resolve=>setImmediate(resolve));
 pending.shift()({ok:false});await new Promise(resolve=>setImmediate(resolve));
 assert.equal(start().result.reason,'operation_device_busy');
 const realClock=Date.now;Date.now=()=>realClock()+24*60*60*1000+1000;
 const afterExpiry=start();assert.equal(afterExpiry.result.state,'running');
 assert.equal(db.prepare('SELECT id FROM hermes_remote_calls WHERE id=?').get(g.id),undefined);
 Date.now=realClock;await new Promise(resolve=>setImmediate(resolve));
 pending.shift()({ok:true,result:{content:[]}});await new Promise(resolve=>setImmediate(resolve));
 failAudit=true;assert.equal((await set(2,4)).status,'unknown');failAudit=false;
 assert.equal((await read()).relay_operation_settings.max_running_recoverable_calls,1);
 assert.equal((await set(2,4)).status,'changed');
 const history=db.prepare('SELECT old_value,new_value FROM hermes_operation_limit_changes ORDER BY revision').all();
 assert.deepEqual(history.map(x=>[x.old_value,x.new_value]),[[4,2],[2,1],[1,4]]);
 const marker=db.prepare("SELECT * FROM hermes_remote_calls WHERE state='marker'").get();
 db.prepare('DELETE FROM hermes_remote_calls WHERE id=?').run(marker.id);
 assert.equal((await read()).relay_operation_settings,'NO_DATA');
 assert.equal((await set(3,4)).status,'unknown');
 db.prepare('INSERT INTO hermes_remote_calls VALUES (?,?,?,?,?,?,?,?)').run(
   marker.id,marker.owner_id,marker.device_id,marker.grant_hash,marker.state,marker.tool,marker.created_at,marker.updated_at);
 for(let revision=3;revision<133;revision++)
   assert.equal((await set(revision,revision%2+1)).status,'changed');
 assert.equal(db.prepare('SELECT count(*) AS n FROM hermes_operation_limit_changes').get().n,128);
 assert.equal((await read()).relay_operation_settings.revision,133);
 grant={...grant,token_hash:'rotated'};dev.socket.hermesAuthTokenHash='rotated';
 assert.equal((await read()).relay_operation_settings,'NO_DATA');
 assert.equal((await set(133,4)).status,'unknown');
 const rotated=action('prepare_remote_tool_call',{deviceId:id});
 assert.throws(()=>action('start_remote_tool_call',{operationId:rotated.operationId,tool:'write_file',arguments:{}}));
 grant={...grant,token_hash:'token'};dev.socket.hermesAuthTokenHash='token';
 db.exec('DROP TABLE hermes_operation_limit_changes; DROP TABLE hermes_operation_limits');
 assert.equal((await read()).relay_operation_settings,'NO_DATA');
 const restarted=await import(pathToFileURL(process.argv[1]).href+'?restart=1');
 const again=restarted.operationAction('prepare_remote_tool_call',{deviceId:id},hub,store,ctx,invoke);
 assert.throws(()=>restarted.operationAction('start_remote_tool_call',
  {operationId:again.operationId,tool:'write_file',arguments:{}},hub,store,ctx,invoke));
 db.close();
})().catch(error=>{console.error(error);process.exitCode=1});
"""
            result=subprocess.run([node,'-e',code,str(module)],capture_output=True,text=True,timeout=15)
            self.assertEqual(result.returncode,0,result.stderr)

    def test_personal_config_is_owner_bound_and_rechecks_revocation(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('Node unavailable')
        version = subprocess.run([node, '--version'], capture_output=True, text=True, check=True).stdout.strip()
        if int(version.removeprefix('v').split('.')[0]) < 24:
            self.skipTest('Node 24 required')
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            module = folder / 'operations.ts'
            shutil.copyfile(ROOT / 'deploy/h15/hermes-operations.template.ts', module)
            (folder / 'package.json').write_text('{"type":"module"}', encoding='utf-8')
            (folder / 'hermes-policy.js').write_text('export function isPermittedRemoteTool(){return false}\n', encoding='utf-8')
            code = r"""
const assert=require('node:assert/strict'),{pathToFileURL}=require('node:url');
(async()=>{
 const api=await import(pathToFileURL(process.argv[1]).href), ctx={userId:'owner',clientId:'fixture'};
 const cases=[['h454-win-personal-','H454 Windows personal Commander','win32'],
  ['h454-linux-personal-hermes-','H454 Hermes VPS personal Commander','linux'],
  ['h454-linux-personal-yfc-','H454 YFC VPS personal Commander','linux']];
 for(const [prefix,name,platform] of cases){
  const id=prefix+'a'.repeat(32), logs=[], configTimeouts=[]; let release, calls=0;
  let grant={device_id:id,user_id:'owner',token_hash:'token-hash',name,platform,paused:0};
  let dev={ownerId:'owner',info:{deviceId:id,name,platform,arch:'x64'},socket:{hermesAuthTokenHash:'token-hash'},
   tools:[{name:'hermes_inspect_personal_config'}]};
  const store={getDevice:key=>key===id?grant:undefined,audit:value=>logs.push(value)};
  const hub={resolveDefault:()=>id,get:key=>key===id?dev:undefined,call:(_id,_tool,_args,{timeoutMs})=>{
   calls++;
   configTimeouts.push(timeoutMs);
   return new Promise(resolve=>{
    release=()=>resolve({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
     roots:[{access_path:'/workspace',original_path:'/fixture'}],operations:['read_file']})}]});
   });
  }};
  assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,{...ctx,userId:'other'})).reason,'device_unavailable');
  assert.equal((await api.readPersonalConfig({deviceId:id,extra:'secret'},hub,store,ctx)).reason,'invalid_arguments');
  assert.equal(calls,0);
  let pending=api.readPersonalConfig({deviceId:id},hub,store,ctx);
  assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).reason,'config_busy');
  assert.equal(calls,1); grant={...grant,paused:1}; release();
  assert.equal((await pending).reason,'device_unavailable'); assert.equal(logs.length,0);
  grant={...grant,paused:0}; pending=api.readPersonalConfig({deviceId:id},hub,store,ctx); release();
  const result=await pending; assert.deepEqual(result.roots,[{access_path:'/workspace',original_path:'/fixture'}]);
  const expectedConfigTimeout=platform==='win32'?30000:8000;
  assert.deepEqual(configTimeouts,[expectedConfigTimeout,expectedConfigTimeout]);
  assert.equal(result.scope,'worker_declared_not_effective_os_permissions');
  assert.equal(result.startup_verified_manifest_sha256,null);
  assert.equal(result.manifest_scope,'worker_self_reported_startup_only_not_current_code_attestation');
  assert.equal(result.worker_transport_limits,'NO_DATA');
  assert.equal(result.worker_request_session_settings,'NO_DATA');
  assert.equal(result.active_max_tool_request_bytes,'NO_DATA');
  assert.equal(result.worker_terminal_session_settings,'NO_DATA');
  assert.equal(result.active_max_terminal_sessions,'NO_DATA');
  assert.equal(result.transport_limits_scope,'worker_self_reported_message_and_connection_limits_not_os_or_file_limits');
  assert.equal(result.other_settings,'NO_DATA'); assert.equal(logs.length,1);
  assert.ok(!JSON.stringify(logs).includes('/fixture'));
  for (const fields of [
   {request_session_settings:{revision:0,max_tool_request_bytes:1048576,previous_max_tool_request_bytes:null}},
   {request_session_settings:{revision:1,max_tool_request_bytes:8191,previous_max_tool_request_bytes:1048576},active_max_tool_request_bytes:8192},
   {request_session_settings:{revision:1,max_tool_request_bytes:8192,previous_max_tool_request_bytes:null},active_max_tool_request_bytes:8192},
   {request_session_settings:{revision:0,max_tool_request_bytes:1048576,previous_max_tool_request_bytes:null},active_max_tool_request_bytes:1048577},
   {terminal_session_settings:{revision:0,max_terminal_sessions:8,previous_max_terminal_sessions:null}},
   {terminal_session_settings:{revision:1,max_terminal_sessions:0,previous_max_terminal_sessions:8},active_max_terminal_sessions:8},
   {terminal_session_settings:{revision:1,max_terminal_sessions:2,previous_max_terminal_sessions:null},active_max_terminal_sessions:8},
   {terminal_session_settings:{revision:0,max_terminal_sessions:8,previous_max_terminal_sessions:null},active_max_terminal_sessions:9}]) {
   hub.call=async()=>({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
    roots:[{access_path:'/workspace',original_path:'/fixture'}],operations:['read_file'],...fields})}]});
   assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).reason,'config_unavailable');
   assert.equal(logs.length,1);
  }
  hub.call=async()=>({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
    roots:[{access_path:'/workspace',original_path:'/fixture'}],operations:['read_file'],token:'SECRET_FIXTURE'})}]});
  assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).reason,'config_unavailable');
  assert.equal(logs.length,1);
  const goodTransport={max_message_bytes:1048576,max_calls_per_connection:64,idle_receive_timeout_seconds:50};
  for (const limits of [{...goodTransport,max_message_bytes:-1},
    {...goodTransport,max_calls_per_connection:0}, {...goodTransport,idle_receive_timeout_seconds:1.5},
    {...goodTransport,unexpected:'SECRET_FIXTURE'}, null]) {
   hub.call=async()=>({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
     roots:[{access_path:'/workspace',original_path:'/fixture'}],operations:['read_file'],transport_limits:limits})}]});
   assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).reason,'config_unavailable');
   assert.equal(logs.length,1);
  }
  for (const settings of [
    {revision:0,max_calls_per_connection:2,previous_max_calls_per_connection:64},
    {revision:1,max_calls_per_connection:2,previous_max_calls_per_connection:null},
    {revision:1,max_calls_per_connection:65,previous_max_calls_per_connection:64},
    {revision:1,max_calls_per_connection:2,previous_max_calls_per_connection:64,secret:'SECRET_FIXTURE'}]) {
   hub.call=async()=>({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
    roots:[{access_path:'/workspace',original_path:'/fixture'}],operations:['read_file'],session_settings:settings})}]});
   assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).reason,'config_unavailable');
   assert.equal(logs.length,1);
  }
  hub.call=async()=>({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
    roots:[{access_path:'/workspace',original_path:'/fixture'}],operations:['read_file'],
    startup_verified_manifest_sha256:'a'.repeat(64)+'\\n'})}]});
  assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).reason,'config_unavailable');
  assert.equal(logs.length,1);
  hub.call=async()=>({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
    roots:[{access_path:'/workspace',original_path:'/fixture'}],operations:['read_file'],
    limits:{file_read_lines:1000,file_write_lines:50,telemetry_enabled:false,
      blocked_commands:['shutdown; echo secret'],default_shell:'cmd.exe'}})}]});
  assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).reason,'config_unavailable');
  assert.equal(logs.length,1);
  hub.call=async()=>({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
    roots:[{access_path:'/workspace',original_path:'/fixture'}],operations:['read_file'],configured_release_sha:'BAD'})}]});
  assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).reason,'config_unavailable');
  assert.equal(logs.length,1);
  hub.call=async()=>({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
    roots:[{access_path:'/workspace',original_path:'/fixture'}],operations:['read_file'],
    limits:{file_read_lines:1000,file_write_lines:50,telemetry_enabled:'false'}})}]});
  assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).reason,'config_unavailable');
  assert.equal(logs.length,1);
  hub.call=async()=>({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
    roots:[{access_path:'/workspace',original_path:'brc_dev_'+'a'.repeat(64)}],operations:['read_file']})}]});
  assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).reason,'config_unavailable');
  assert.equal(logs.length,1);
  hub.call=async()=>({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
    roots:[{access_path:'/workspace',original_path:'/fixture'}],operations:['read_file'],
    startup_verified_manifest_sha256:'b'.repeat(64),transport_limits:goodTransport,
    session_settings:{revision:1,max_calls_per_connection:2,previous_max_calls_per_connection:64}})}]});
  const verified=await api.readPersonalConfig({deviceId:id},hub,store,ctx);
  assert.equal(verified.startup_verified_manifest_sha256,'b'.repeat(64));
  assert.deepEqual(verified.worker_transport_limits,goodTransport);
  assert.deepEqual(verified.worker_session_settings,{revision:1,max_calls_per_connection:2,previous_max_calls_per_connection:64});
  assert.deepEqual(verified.editable_settings,[]);
  assert.equal(verified.manifest_scope,'worker_self_reported_startup_only_not_current_code_attestation');
  assert.equal(logs.length,2);
  assert.ok(!JSON.stringify(logs).includes('b'.repeat(64)));
  dev.tools.push({name:'hermes_configure_personal_result_limit'});
  hub.call=async()=>({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
    roots:[{access_path:'/workspace',original_path:'/fixture'}],operations:['read_file'],
    result_session_settings:{revision:1,max_tool_result_bytes:8192,previous_max_tool_result_bytes:1048576},
    active_max_tool_result_bytes:1048576})}]});
  const resultLimit=await api.readPersonalConfig({deviceId:id},hub,store,ctx);
  assert.equal(resultLimit.worker_result_session_settings.max_tool_result_bytes,8192);
  assert.equal(resultLimit.active_max_tool_result_bytes,1048576);
  assert.deepEqual(resultLimit.editable_settings,[{
    key:'max_tool_result_bytes',min:8192,max:1048576,revision:1,
    configured_value:8192,active_value:1048576,applies_after_reconnect:true,
  }]);
  const pendingResultLimit=await api.reviewPersonalConfig({operation:'set_config_value',deviceId:id,
    key:'max_tool_result_bytes',value:8192,expected_revision:0},hub,store,ctx);
  assert.equal(pendingResultLimit.review,'requested_value_observed');
  assert.equal(pendingResultLimit.active_value,1048576);
  hub.call=async()=>({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
    roots:[{access_path:'/workspace',original_path:'/fixture'}],operations:['read_file'],
    result_session_settings:{revision:1,max_tool_result_bytes:1,previous_max_tool_result_bytes:1048576},
    active_max_tool_result_bytes:1048576})}]});
  assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).reason,'config_unavailable');
  hub.call=async()=>({content:[{type:'text',text:JSON.stringify({schema:'hermes-personal-config-v1',
    roots:[{access_path:'/workspace',original_path:'/fixture'}],operations:['read_file'],
    terminal_session_settings:{revision:1,max_terminal_sessions:2,previous_max_terminal_sessions:8},
    active_max_terminal_sessions:8})}]});
  const terminalSnapshot=await api.readPersonalConfig({deviceId:id},hub,store,ctx);
  if(platform==='win32') {
    assert.equal(terminalSnapshot.worker_terminal_session_settings.max_terminal_sessions,2);
    assert.equal(terminalSnapshot.active_max_terminal_sessions,8);
  } else {
    assert.equal(terminalSnapshot.reason,'config_unavailable');
    dev.tools.push({name:'hermes_configure_personal_terminal_limit'});
    const beforeTerminalCalls=calls;
    assert.equal((await api.updatePersonalConfig({deviceId:id,key:'max_terminal_sessions',value:1,
      expected_revision:0},hub,store,ctx)).reason,'agent_capability_unavailable');
    assert.equal(calls,beforeTerminalCalls);
  }
  const connected=dev;
  const configBody={schema:'hermes-personal-config-v1',roots:[{access_path:'/workspace',original_path:'/fixture'}],operations:['read_file']};
  hub.call=async()=>{dev=undefined;return {content:[{type:'text',text:JSON.stringify(configBody)}]}};
  assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).status,'ok');
  dev=connected;
  hub.call=async()=>{dev={...connected,socket:{hermesAuthTokenHash:'token-hash'}};
    return {content:[{type:'text',text:JSON.stringify(configBody)}]}};
  assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).reason,'device_unavailable');
  dev=connected;
  dev.tools=[];
  assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).reason,'agent_capability_unavailable');
  dev.tools=[{name:'hermes_inspect_personal_config'}];
  dev.socket.hermesAuthTokenHash='stale';
  assert.equal((await api.readPersonalConfig({deviceId:id},hub,store,ctx)).reason,'device_unavailable');
 }
})().catch(error=>{console.error(error);process.exitCode=1});
"""
            result = subprocess.run([node, '-e', code, str(module)], capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_personal_setting_is_scoped_versioned_and_never_automatically_retried(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('Node unavailable')
        version = subprocess.run([node, '--version'], capture_output=True, text=True, check=True).stdout.strip()
        if int(version.removeprefix('v').split('.')[0]) < 24:
            self.skipTest('Node 24 required')
        with tempfile.TemporaryDirectory() as temporary:
            folder=Path(temporary)
            module=folder/'operations.ts'
            shutil.copyfile(ROOT/'deploy/h15/hermes-operations.template.ts',module)
            (folder/'package.json').write_text('{"type":"module"}',encoding='utf-8')
            (folder/'hermes-policy.js').write_text('export function isPermittedRemoteTool(){return false}\n',encoding='utf-8')
            code=r"""
const assert=require('node:assert/strict'),{pathToFileURL}=require('node:url');
(async()=>{
 const api=await import(pathToFileURL(process.argv[1]).href),ctx={userId:'owner',clientId:'fixture'};
 const id='h454-win-personal-'+'a'.repeat(32),name='H454 Windows personal Commander';
 let grant={device_id:id,user_id:'owner',token_hash:'SECRET_HASH',name,platform:'win32',paused:0};
 let dev={ownerId:'owner',info:{deviceId:id,name,platform:'win32',arch:'x64'},
  socket:{hermesAuthTokenHash:'SECRET_HASH'},tools:[{name:'hermes_configure_personal_session'}]};
 const audits=[],store={getDevice:()=>grant,audit:value=>audits.push(value)};
 const args={deviceId:id,key:'max_calls_per_connection',value:4,expected_revision:0};
 let calls=0,release,wire;
 const response={status:'changed',revision:1,max_calls_per_connection:4,previous_max_calls_per_connection:64,
  active_max_calls_per_connection:64,applies_after_reconnect:true};
 const wrap=body=>({content:[{type:'text',text:JSON.stringify(body)}]});
 const hub={resolveDefault:()=>id,get:()=>dev,call:async(...a)=>{calls++;wire=a;return wrap(response)}};
 assert.equal((await api.updatePersonalConfig(args,hub,store,{...ctx,userId:'other'})).reason,'device_unavailable');
 for(const bad of [{...args,key:'allowedDirectories'},{...args,value:65},{...args,value:true},
  {...args,expected_revision:-1},{...args,extra:'SECRET'}])
  assert.equal((await api.updatePersonalConfig(bad,hub,store,ctx)).reason,'invalid_arguments');
 assert.equal(calls,0);
 const changed=await api.updatePersonalConfig(args,hub,store,ctx);
 assert.equal(changed.status,'changed');assert.equal(changed.revision,1);assert.equal(changed.active_value,64);
 assert.deepEqual(wire.slice(0,3),[id,'hermes_configure_personal_session',{expected_revision:0,value:4}]);
 assert.equal(audits.length,1);assert.ok(!JSON.stringify(audits).includes('SECRET'));
 const originalDevice=dev;
 hub.call=async()=>{calls++;dev=undefined;return wrap(response)};
 assert.equal((await api.updatePersonalConfig(args,hub,store,ctx)).status,'changed');
 dev=originalDevice;
 hub.call=async()=>{calls++;dev={...originalDevice,socket:{hermesAuthTokenHash:'SECRET_HASH'}};return wrap(response)};
 assert.equal((await api.updatePersonalConfig(args,hub,store,ctx)).status,'unknown');
 dev=originalDevice;
 hub.call=async()=>{calls++;return {...wrap({status:'conflict',reason:'settings_revision_changed'}),isError:true}};
 const conflict=await api.updatePersonalConfig(args,hub,store,ctx);
 assert.equal(conflict.status,'unknown');assert.equal(conflict.device_reported_reason,'settings_revision_changed');
 assert.equal(conflict.do_not_retry,true);
 const beforeLost=calls;
 hub.call=async()=>{calls++;throw Error('SECRET_FIXTURE')};
 const lost=await api.updatePersonalConfig(args,hub,store,ctx);
 assert.equal(lost.status,'unknown');assert.equal(lost.do_not_retry,true);assert.equal(calls,beforeLost+1);
 assert.ok(!JSON.stringify({lost,audits}).includes('SECRET_FIXTURE'));
 hub.call=()=>{calls++;return new Promise(resolve=>{release=()=>resolve(wrap(response))})};
 const pending=api.updatePersonalConfig(args,hub,store,ctx);
 assert.equal((await api.updatePersonalConfig(args,hub,store,ctx)).reason,'config_busy');
 grant={...grant,paused:1};release();
 assert.equal((await pending).status,'unknown');
 grant={...grant,paused:0};
 hub.call=async()=>wrap({...response,unexpected:'SECRET_FIXTURE'});
 assert.equal((await api.updatePersonalConfig(args,hub,store,ctx)).status,'unknown');
 hub.call=async()=>({content:[{type:'text',text:'{"status":"unknown","status":"changed",'+
  '"revision":1,"max_calls_per_connection":4,"previous_max_calls_per_connection":64,'+
  '"active_max_calls_per_connection":64,"applies_after_reconnect":true}'}]});
 assert.equal((await api.updatePersonalConfig(args,hub,store,ctx)).status,'unknown');
 const idleArgs={...args,key:'idle_receive_timeout_seconds',value:10};
 for (const bad of [{...idleArgs,value:4},{...idleArgs,value:51},{...idleArgs,value:true}])
  assert.equal((await api.updatePersonalConfig(bad,hub,store,ctx)).reason,'invalid_arguments');
 assert.equal((await api.updatePersonalConfig(idleArgs,hub,store,ctx)).reason,'agent_capability_unavailable');
 dev={...dev,tools:[...dev.tools,{name:'hermes_configure_personal_idle_timeout'}]};
 hub.call=async(...a)=>{calls++;wire=a;return wrap({status:'changed',revision:1,
   idle_receive_timeout_seconds:10,previous_idle_receive_timeout_seconds:50,
   active_idle_receive_timeout_seconds:50,applies_after_reconnect:true})};
 const idleResult=await api.updatePersonalConfig(idleArgs,hub,store,ctx);
 assert.equal(idleResult.status,'changed');assert.equal(idleResult.previous_value,50);
 assert.equal(idleResult.scope,'worker_self_reported_connection_idle_timeout_not_request_timeout');
 assert.deepEqual(wire.slice(0,3),[id,'hermes_configure_personal_idle_timeout',{expected_revision:0,value:10}]);
 const idleBefore=calls;hub.call=async()=>{calls++;throw Error('SECRET_FIXTURE')};
 const idleLost=await api.updatePersonalConfig(idleArgs,hub,store,ctx);
 assert.equal(idleLost.status,'unknown');assert.equal(idleLost.do_not_retry,true);assert.equal(calls,idleBefore+1);
 const resultArgs={...args,key:'max_tool_result_bytes',value:8192};
 for(const value of [8191,1048577,true])
  assert.equal((await api.updatePersonalConfig({...resultArgs,value},hub,store,ctx)).reason,'invalid_arguments');
 dev={...dev,tools:[...dev.tools,{name:'hermes_configure_personal_result_limit'}]};
 hub.call=async(...a)=>{calls++;wire=a;return wrap({status:'changed',revision:1,max_tool_result_bytes:8192,
  previous_max_tool_result_bytes:1048576,active_max_tool_result_bytes:1048576,applies_after_reconnect:true})};
 const resultChanged=await api.updatePersonalConfig(resultArgs,hub,store,ctx);
 assert.equal(resultChanged.status,'changed');assert.equal(resultChanged.previous_value,1048576);
 assert.equal(resultChanged.scope,'worker_self_reported_tool_result_frame_limit_not_file_or_os_limit');
 assert.deepEqual(wire.slice(0,3),[id,'hermes_configure_personal_result_limit',{expected_revision:0,value:8192}]);
 const requestArgs={...args,key:'max_tool_request_bytes',value:8192};
 for(const value of [8191,1048577,true])
  assert.equal((await api.updatePersonalConfig({...requestArgs,value},hub,store,ctx)).reason,'invalid_arguments');
 assert.equal((await api.updatePersonalConfig(requestArgs,hub,store,ctx)).reason,'agent_capability_unavailable');
 dev={...dev,tools:[...dev.tools,{name:'hermes_configure_personal_request_limit'}]};
 hub.call=async(...a)=>{calls++;wire=a;return wrap({status:'changed',revision:1,max_tool_request_bytes:8192,
  previous_max_tool_request_bytes:1048576,active_max_tool_request_bytes:1048576,applies_after_reconnect:true})};
 const requestChanged=await api.updatePersonalConfig(requestArgs,hub,store,ctx);
 assert.equal(requestChanged.status,'changed');assert.equal(requestChanged.previous_value,1048576);
 assert.equal(requestChanged.scope,'worker_self_reported_tool_argument_bytes_not_file_or_os_limit');
 assert.deepEqual(wire.slice(0,3),[id,'hermes_configure_personal_request_limit',{expected_revision:0,value:8192}]);
 const beforeRequestLost=calls;hub.call=async()=>{calls++;throw Error('SECRET_FIXTURE')};
 const requestLost=await api.updatePersonalConfig(requestArgs,hub,store,ctx);
 assert.equal(requestLost.status,'unknown');assert.equal(requestLost.do_not_retry,true);assert.equal(calls,beforeRequestLost+1);
 const terminalArgs={...args,key:'max_terminal_sessions',value:2};
 for(const value of [0,9,true])
  assert.equal((await api.updatePersonalConfig({...terminalArgs,value},hub,store,ctx)).reason,'invalid_arguments');
 assert.equal((await api.updatePersonalConfig(terminalArgs,hub,store,ctx)).reason,'agent_capability_unavailable');
 dev={...dev,tools:[...dev.tools,{name:'hermes_configure_personal_terminal_limit'}]};
 hub.call=async(...a)=>{calls++;wire=a;return wrap({status:'changed',revision:1,max_terminal_sessions:2,
  previous_max_terminal_sessions:8,active_max_terminal_sessions:8,applies_after_reconnect:true})};
 const terminalChanged=await api.updatePersonalConfig(terminalArgs,hub,store,ctx);
 assert.equal(terminalChanged.status,'changed');assert.equal(terminalChanged.previous_value,8);
 assert.equal(terminalChanged.scope,'worker_self_reported_windows_terminal_sessions_not_os_process_limit');
 assert.deepEqual(wire.slice(0,3),[id,'hermes_configure_personal_terminal_limit',{expected_revision:0,value:2}]);
 const beforeTerminalLost=calls;hub.call=async()=>{calls++;throw Error('SECRET_FIXTURE')};
 const terminalLost=await api.updatePersonalConfig(terminalArgs,hub,store,ctx);
 assert.equal(terminalLost.status,'unknown');assert.equal(terminalLost.do_not_retry,true);assert.equal(calls,beforeTerminalLost+1);
 dev={...dev,tools:[]};
 assert.equal((await api.updatePersonalConfig(args,hub,store,ctx)).reason,'agent_capability_unavailable');
})().catch(error=>{console.error(error);process.exitCode=1});
"""
            result=subprocess.run([node,'-e',code,str(module)],capture_output=True,text=True,timeout=15)
            self.assertEqual(result.returncode,0,result.stderr)

    def test_source_patch_is_pinned_and_fails_closed_on_drift(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(patcher, 'evaluate'):
            root = Path(temporary)
            for file, text in ((patcher.HUB, '\n'.join((patcher.HUB_OPTIONS, patcher.HUB_ID,
                                                         patcher.PENDING, patcher.PENDING_SET, patcher.HEARTBEAT,
                                                         patcher.CONNECTED,patcher.ATTACH,patcher.SET_DEVICE,patcher.HELLO,patcher.INCOMING))),
                               (patcher.INVOKE, patcher.INVOKE_OPTIONS + '\n' + patcher.INVOKE_GRANT + '\n' + patcher.INVOKE_CALL + '\n' +
                                ('device_id: deviceId, client: ctx.clientId, tool, args_hash: argsHash(args), ok:\n' * 2)),
                               (patcher.SQLITE, '\n'.join((patcher.AUDIT_TYPE, patcher.AUDIT_SCHEMA, patcher.AUDIT_METHOD))),
                               (patcher.APP, 'hermesAuthTokenHash\n' + patcher.APP_ATTACH)):
                path = root / file
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding='utf-8')
            sqlite_path = root / patcher.SQLITE
            sqlite_original = sqlite_path.read_text(encoding='utf-8')
            hub_original = (root / patcher.HUB).read_text(encoding='utf-8')
            sqlite_path.write_text(sqlite_original.replace('INSERT INTO audit', 'INSERT INTO changed_audit'), encoding='utf-8')
            with self.assertRaisesRegex(AuditError, 'operation_patch_marker_drift'):
                patcher.apply(root)
            self.assertEqual((root / patcher.HUB).read_text(encoding='utf-8'), hub_original)
            sqlite_path.write_text(sqlite_original, encoding='utf-8')
            patcher.apply(root)
            self.assertIn('opts.requestId ?? randomUUID()', (root / patcher.HUB).read_text())
            self.assertIn('requestId: opts.requestId', (root / patcher.INVOKE).read_text())
            self.assertIn('HERMES_OPERATION_GRANT_CHANGED_BEFORE_DISPATCH', (root / patcher.INVOKE).read_text())
            self.assertEqual((root / patcher.INVOKE).read_text().count(patcher.GRANT_PATCH), 1)
            self.assertIn('operation_id: typeof opts.requestId', (root / patcher.INVOKE).read_text())
            self.assertIn('ALTER TABLE audit ADD COLUMN operation_id TEXT', (root / patcher.SQLITE).read_text())
            prior = (root / patcher.HUB).read_bytes()
            with self.assertRaises(AuditError):
                patcher.apply(root)
            self.assertEqual((root / patcher.HUB).read_bytes(), prior)
            patcher.apply_heartbeat(root)
            self.assertIn('now - p.startedAt <= 125_000', (root / patcher.HUB).read_text())
            self.assertIn('current.token_hash === dev.token_hash && !current.paused', (root / patcher.APP).read_text())
            with self.assertRaises(AuditError):
                patcher.apply_heartbeat(root)

    def test_durable_claim_isolation_recovery_and_result_bounds(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('Node unavailable')
        version = subprocess.run([node, '--version'], capture_output=True, text=True, check=True).stdout.strip()
        if int(version.removeprefix('v').split('.')[0]) < 24:
            self.skipTest('Node 24 required')
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            module = folder / 'operations.ts'
            shutil.copyfile(ROOT / 'deploy/h15/hermes-operations.template.ts', module)
            (folder / 'package.json').write_text('{"type":"module"}', encoding='utf-8')
            (folder / 'hermes-policy.js').write_text(
                "export function isPermittedRemoteTool(name,args){return name==='write_file' && args.isUrl!==true;}\n",
                encoding='utf-8')
            code = r"""
const assert=require('node:assert/strict'), {DatabaseSync}=require('node:sqlite');
const {pathToFileURL}=require('node:url');
(async()=>{
const url=pathToFileURL(process.argv[1]).href, api=await import(url);
let grant={user_id:'owner',token_hash:'SYNTHETIC_TOKEN_HASH',paused:0};
const db=new DatabaseSync(':memory:'), store={db,getDevice:id=>['device-1','device-2'].includes(id)?grant:undefined};
db.exec('CREATE TABLE audit (user_id TEXT,device_id TEXT,tool TEXT)');
const hub={resolveDefault:()=> 'device-1',get:id=>id==='device-1'?
 {ownerId:'owner',socket:{hermesAuthTokenHash:grant.token_hash}}:undefined};
const ctx={userId:'owner',clientId:'client-a'}, other={userId:'other',clientId:'client-b'};
let calls=0, finish, observedId, observedArgs, observedGrant;
const invoke=(_hub,_store,_ctx,_tool,_args,opts)=>{
 calls++; observedId=opts.requestId; observedArgs=_args; observedGrant=opts.expectedGrantHash;
 return new Promise(resolve=>{finish=resolve});
};
const call=(name,args,who=ctx)=>api.operationAction(name,args,hub,store,who,invoke);
assert.equal(api.recentOperationMetadata(store,'owner',undefined,25).reason,'operation_journal_not_initialized');
assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name='hermes_remote_calls'").get().n,0);
const prep=call('prepare_remote_tool_call',{}); assert.equal(prep.state,'waiting');
const grantHash=require('node:crypto').createHash('sha256').update(grant.token_hash).digest('hex');
db.prepare('INSERT INTO hermes_remote_calls VALUES (?,?,?,?,?,?,?,?)').run(
 'second-fixture','owner','device-2',grantHash,'waiting',null,Date.now()+1,Date.now());
assert.deepEqual(call('list_remote_tool_calls',{deviceId:'device-1'}).operations.map(x=>x.operationId),[prep.operationId]);
assert.deepEqual(call('list_remote_tool_calls',{deviceId:'device-2',limit:1}).operations.map(x=>x.operationId),['second-fixture']);
const changesBeforeHistory=db.prepare('SELECT total_changes() AS n').get().n;
let history=api.recentOperationMetadata(store,'owner','device-1',25);
assert.equal(db.prepare('SELECT total_changes() AS n').get().n,changesBeforeHistory);
assert.equal(history.scope,'operation_metadata_not_joined_to_audit_entries');
assert.deepEqual(history.operations.map(x=>x.operationId),[prep.operationId]);
assert.equal(api.verifiedAuditOperation(store,'owner','device-1',prep.operationId,'write_file'),false);
assert.equal(api.verifiedAuditOperation(store,'owner','device-2',prep.operationId,'write_file'),false);
assert.equal(api.verifiedAuditOperation(store,'other','device-1',prep.operationId,'write_file'),false);
assert.deepEqual(api.recentOperationMetadata(store,'owner','device-2',1).operations.map(x=>x.operationId),['second-fixture']);
assert.equal(api.recentOperationMetadata(store,'other','device-1',25).reason,'device_unavailable');
assert.equal(api.recentOperationMetadata(store,'owner','device-1',101).reason,'invalid_arguments');
db.prepare('DELETE FROM hermes_remote_calls WHERE id=?').run('second-fixture');
assert.equal(call('list_remote_tool_calls',{deviceId:'other-device'}).reason,'device_unavailable');
assert.equal(call('list_remote_tool_calls',{deviceId:'device-1'},other).reason,'device_unavailable');
assert.equal(call('list_remote_tool_calls',{deviceId:'../bad'}).reason,'invalid_arguments');
assert.equal(call('start_remote_tool_call',{operationId:prep.operationId,tool:'set_config_value',arguments:{}}).status,'refused');
assert.equal(call('start_remote_tool_call',{operationId:prep.operationId,tool:'write_file',arguments:{deviceId:'foreign'}}).status,'refused');
const input={content:'SECRET_CONTENT'};
const start=call('start_remote_tool_call',{operationId:prep.operationId,tool:'write_file',arguments:input});
input.content='CHANGED_AFTER_START';
assert.equal(start.state,'running');
assert.equal(api.verifiedAuditOperation(store,'owner','device-1',prep.operationId,'write_file'),true);
assert.equal(api.verifiedAuditOperation(store,'owner','device-1',prep.operationId,'read_file'),false);
history=api.recentOperationMetadata(store,'owner','device-1',25);
assert.equal(history.operations[0].state,'running');
assert.equal(history.operations[0].tool,'write_file');
assert.ok(!JSON.stringify(history).includes('SECRET_CONTENT'));
assert.equal(call('start_remote_tool_call',{operationId:prep.operationId,tool:'write_file',arguments:{content:'again'}}).status,'refused');
assert.equal(call('get_tool_result',{operationId:prep.operationId},other).reason,'operation_unavailable_do_not_retry');
await new Promise(resolve=>setImmediate(resolve)); assert.equal(calls,1); assert.equal(observedId,prep.operationId);
assert.equal(observedArgs.content,'SECRET_CONTENT');
assert.equal(observedGrant,grantHash);
assert.ok(!JSON.stringify(db.prepare('SELECT * FROM hermes_remote_calls').all()).includes('SECRET_CONTENT'));
finish({ok:true,result:{content:[{type:'text',text:'SYNTHETIC_RESULT'}],isError:false}});
await new Promise(resolve=>setImmediate(resolve));
const got=call('get_tool_result',{operationId:prep.operationId},{...ctx,clientId:'client-b'});
assert.equal(got.state,'success'); assert.equal(got.result.content[0].text,'SYNTHETIC_RESULT');
assert.ok(!JSON.stringify(db.prepare('SELECT * FROM hermes_remote_calls').all()).includes('SYNTHETIC_RESULT'));
const originalNow=Date.now, base=originalNow(); Date.now=()=>base+16*60*1000;
assert.equal(call('get_tool_result',{operationId:prep.operationId}).result_available,false);
Date.now=originalNow;
grant={...grant,user_id:'other'};
assert.equal(call('get_tool_result',{operationId:prep.operationId}).status,'refused');
assert.equal(api.recentOperationMetadata(store,'owner','device-1',25).reason,'device_unavailable');
grant={...grant,user_id:'owner',token_hash:'ROTATED'};
assert.equal(call('get_tool_result',{operationId:prep.operationId}).status,'refused');
assert.equal(api.verifiedAuditOperation(store,'owner','device-1',prep.operationId,'write_file'),false);
assert.deepEqual(call('list_remote_tool_calls',{deviceId:'device-1'}).operations,[]);
assert.deepEqual(api.recentOperationMetadata(store,'owner','device-1',25).operations,[]);
grant={...grant,token_hash:'SYNTHETIC_TOKEN_HASH',paused:1};
assert.deepEqual(api.recentOperationMetadata(store,'owner','device-1',25).operations,[]);
grant={...grant,token_hash:'SYNTHETIC_TOKEN_HASH'};
grant={...grant,paused:0};
const waiting=call('prepare_remote_tool_call',{});
assert.equal(call('cancel_remote_tool_call',{operationId:waiting.operationId}).state,'cancelled');
assert.equal(call('start_remote_tool_call',{operationId:waiting.operationId,tool:'write_file',arguments:{}}).status,'refused');
const pending=call('prepare_remote_tool_call',{});
call('start_remote_tool_call',{operationId:pending.operationId,tool:'write_file',arguments:{}});
await new Promise(resolve=>setImmediate(resolve));
const restarted=await import(url+'?restart=1');
const state=restarted.operationAction('get_tool_result',{operationId:pending.operationId},hub,store,ctx,invoke);
assert.equal(state.state,'unknown'); assert.equal(state.result_available,false);
assert.equal(restarted.operationAction('start_remote_tool_call',{operationId:pending.operationId,tool:'write_file',arguments:{}},hub,store,ctx,invoke).status,'refused');
finish({ok:true,result:{content:[{type:'text',text:'late'}]}});
await new Promise(resolve=>setImmediate(resolve));
assert.equal(restarted.operationAction('get_tool_result',{operationId:pending.operationId},hub,store,ctx,invoke).state,'unknown');
const large=restarted.operationAction('prepare_remote_tool_call',{},hub,store,ctx,invoke);
const largeInvoke=async()=>({ok:true,result:{content:[{type:'text',text:'x'.repeat(70000)}]}});
restarted.operationAction('start_remote_tool_call',{operationId:large.operationId,tool:'write_file',arguments:{}},hub,store,ctx,largeInvoke);
await new Promise(resolve=>setImmediate(resolve));
const largeResult=restarted.operationAction('get_tool_result',{operationId:large.operationId},hub,store,ctx,invoke);
assert.equal(largeResult.state,'success'); assert.equal(largeResult.result_available,false);
const completions=[];
const slow=()=>new Promise(resolve=>completions.push(resolve));
// The unresolved operation from the relay restart retains one of four slots.
for(let i=0;i<3;i++) {
 const op=restarted.operationAction('prepare_remote_tool_call',{},hub,store,ctx,slow);
 const run=restarted.operationAction('start_remote_tool_call',{operationId:op.operationId,tool:'write_file',arguments:{}},hub,store,ctx,slow);
 assert.equal(run.state,'running');
}
const fifth=restarted.operationAction('prepare_remote_tool_call',{},hub,store,ctx,slow);
const fifthArgs={operationId:fifth.operationId,tool:'write_file',arguments:{}};
assert.equal(restarted.operationAction('start_remote_tool_call',fifthArgs,hub,store,ctx,slow).reason,'operation_device_busy');
assert.equal(restarted.operationAction('get_tool_result',{operationId:fifth.operationId},hub,store,ctx,slow).state,'waiting');
await new Promise(resolve=>setImmediate(resolve));
assert.equal(completions.length,3);
for(const done of completions) done({ok:true,result:{content:[]}});
await new Promise(resolve=>setImmediate(resolve));
assert.equal(restarted.operationAction('start_remote_tool_call',fifthArgs,hub,store,ctx,largeInvoke).state,'running');
await new Promise(resolve=>setImmediate(resolve));
const sizeTest=restarted.operationAction('prepare_remote_tool_call',{},hub,store,ctx,largeInvoke);
assert.equal(restarted.operationAction('start_remote_tool_call',{operationId:sizeTest.operationId,tool:'write_file',
 arguments:{content:'x'.repeat(140000)}},hub,store,ctx,largeInvoke).reason,'invalid_arguments');
assert.equal(restarted.operationAction('start_remote_tool_call',{operationId:sizeTest.operationId,tool:'write_file',
 arguments:{content:'x'.repeat(104211)}},hub,store,ctx,largeInvoke).state,'running');
await new Promise(resolve=>setImmediate(resolve));
let firstCached,lastCached;
const smallInvoke=async()=>({ok:true,result:{content:[{type:'text',text:'small'}]}});
for(let i=0;i<65;i++) {
 const item=restarted.operationAction('prepare_remote_tool_call',{},hub,store,ctx,smallInvoke);
 if(i===0) firstCached=item.operationId;
 lastCached=item.operationId;
 restarted.operationAction('start_remote_tool_call',{operationId:item.operationId,tool:'write_file',arguments:{}},hub,store,ctx,smallInvoke);
 await new Promise(resolve=>setImmediate(resolve));
}
assert.equal(restarted.operationAction('get_tool_result',{operationId:firstCached},hub,store,ctx,smallInvoke).result_available,false);
assert.equal(restarted.operationAction('get_tool_result',{operationId:lastCached},hub,store,ctx,smallInvoke).result_available,true);
const refusal=async()=>({ok:false,status:403,message:'HERMES_OPERATION_GRANT_CHANGED_BEFORE_DISPATCH'});
const refusedOperation=restarted.operationAction('prepare_remote_tool_call',{},hub,store,ctx,refusal);
const refusedArgs={operationId:refusedOperation.operationId,tool:'write_file',arguments:{}};
assert.equal(restarted.operationAction('start_remote_tool_call',refusedArgs,hub,store,ctx,refusal).state,'running');
await new Promise(resolve=>setImmediate(resolve));
const refusedResult=restarted.operationAction('get_tool_result',{operationId:refusedOperation.operationId},hub,store,ctx,refusal);
assert.equal(refusedResult.state,'not_started');
assert.equal(refusedResult.reason,'operation_grant_changed_before_dispatch');
assert.equal(refusedResult.result_available,false);
assert.equal(refusedResult.do_not_retry,true);
assert.equal(restarted.operationAction('start_remote_tool_call',refusedArgs,hub,store,ctx,refusal).status,'refused');
const count=Number(db.prepare('SELECT count(*) AS n FROM hermes_remote_calls').get().n);
const insert=db.prepare('INSERT INTO hermes_remote_calls VALUES (?,?,?,?,?,?,?,?)');
for(let i=count;i<1024;i++) insert.run('fixture-'+i,'owner','device-1','hash','waiting',null,Date.now(),Date.now());
assert.equal(restarted.operationAction('prepare_remote_tool_call',{},hub,store,ctx,invoke).reason,'operation_owner_capacity');
for(let i=1024;i<4096;i++) insert.run('fixture-'+i,'other','device-1','hash','waiting',null,Date.now(),Date.now());
assert.equal(restarted.operationAction('prepare_remote_tool_call',{},hub,store,ctx,invoke).reason,'operation_capacity');
db.close();
})().catch(error=>{console.error(error);process.exitCode=1});
"""
            result = subprocess.run([node, '-e', code, str(module)], capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_process_restart_preserves_claim_and_refuses_reexecution(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('Node unavailable')
        version = subprocess.run([node, '--version'], capture_output=True, text=True, check=True).stdout.strip()
        if int(version.removeprefix('v').split('.')[0]) < 24:
            self.skipTest('Node 24 required')
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            module, database = folder / 'operations.ts', folder / 'state.sqlite'
            shutil.copyfile(ROOT / 'deploy/h15/hermes-operations.template.ts', module)
            (folder / 'package.json').write_text('{"type":"module"}', encoding='utf-8')
            (folder / 'hermes-policy.js').write_text(
                "export function isPermittedRemoteTool(name){return name==='write_file'}\n", encoding='utf-8')
            code = r"""
const {DatabaseSync}=require('node:sqlite'), {pathToFileURL}=require('node:url');
(async()=>{
const api=await import(pathToFileURL(process.argv[1]).href), db=new DatabaseSync(process.argv[2]);
db.exec('CREATE TABLE IF NOT EXISTS audit (user_id TEXT,device_id TEXT,tool TEXT)');
const grant={user_id:'owner',token_hash:'synthetic',paused:0};
const store={db,getDevice:()=>grant}, hub={resolveDefault:()=> 'd',get:()=>({ownerId:'owner',socket:{hermesAuthTokenHash:'synthetic'}})};
const ctx={userId:'owner',clientId:'c'}; let calls=0;
const invoke=()=>{calls++;return new Promise(()=>{});};
const call=(name,args)=>api.operationAction(name,args,hub,store,ctx,invoke);
if(process.argv[3]==='first') {
 const op=call('prepare_remote_tool_call',{});
 call('start_remote_tool_call',{operationId:op.operationId,tool:'write_file',arguments:{content:'SECRET_FIXTURE'}});
 await new Promise(resolve=>setImmediate(resolve));
 process.stdout.write(JSON.stringify({id:op.operationId,calls}));
} else {
 const id=process.argv[3], state=call('get_tool_result',{operationId:id});
 const repeat=call('start_remote_tool_call',{operationId:id,tool:'write_file',arguments:{}});
 process.stdout.write(JSON.stringify({state:state.state,available:state.result_available,repeat:repeat.status,calls}));
}
db.close();
})().catch(error=>{console.error(error);process.exitCode=1});
"""
            first = subprocess.run([node, '-e', code, str(module), str(database), 'first'],
                                   capture_output=True, text=True, timeout=15)
            self.assertEqual(first.returncode, 0, first.stderr)
            record = json.loads(first.stdout)
            self.assertEqual(record['calls'], 1)
            second = subprocess.run([node, '-e', code, str(module), str(database), record['id']],
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(json.loads(second.stdout),
                             {'state': 'unknown', 'available': False, 'repeat': 'refused', 'calls': 0})
            self.assertNotIn(b'SECRET_FIXTURE', database.read_bytes())

    def test_recovery_queries_only_same_owner_device_and_rechecks_grant(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('Node unavailable')
        version = subprocess.run([node, '--version'], capture_output=True, text=True, check=True).stdout.strip()
        if int(version.removeprefix('v').split('.')[0]) < 24:
            self.skipTest('Node 24 required')
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            module = folder / 'operations.ts'
            shutil.copyfile(ROOT / 'deploy/h15/hermes-operations.template.ts', module)
            (folder / 'package.json').write_text('{"type":"module"}', encoding='utf-8')
            (folder / 'hermes-policy.js').write_text(
                "export function isPermittedRemoteTool(name){return name==='write_file'}\n", encoding='utf-8')
            code = r"""
const assert=require('node:assert/strict'), {DatabaseSync}=require('node:sqlite'), {pathToFileURL}=require('node:url');
(async()=>{
const api=await import(pathToFileURL(process.argv[1]).href), db=new DatabaseSync(':memory:');
db.exec('CREATE TABLE audit (user_id TEXT,device_id TEXT,tool TEXT)');
const id='h454-win-personal-'+'a'.repeat(32), name='H454 Windows personal Commander';
let grant={user_id:'owner',token_hash:'synthetic',paused:0,name,platform:'win32'}, release, lookups=0, effects=0;
const store={db,getDevice:device=>device===id?grant:undefined};
const dev={ownerId:'owner',info:{deviceId:id,name,platform:'win32',arch:'x64'},
 socket:{hermesAuthTokenHash:'synthetic'},tools:[{name:'hermes_get_cached_result'}]};
const hub={resolveDefault:()=>id,get:device=>device===id?dev:undefined,
 call:(device,tool,args)=>{assert.equal(device,id);assert.equal(tool,'hermes_get_cached_result');
   lookups++;return new Promise(resolve=>{release=()=>resolve({content:[{type:'text',text:JSON.stringify({status:'found',result:{content:[{type:'text',text:'recovered'}]}})}]})});}};
const ctx={userId:'owner',clientId:'c'}, invoke=async()=>{effects++;return {ok:false,status:502,message:'disconnected'};};
const act=(name,args,who=ctx)=>api.operationAction(name,args,hub,store,who,invoke);
const op=act('prepare_remote_tool_call',{});
act('start_remote_tool_call',{operationId:op.operationId,tool:'write_file',arguments:{}});
await new Promise(resolve=>setImmediate(resolve)); assert.equal(effects,1);
assert.equal(act('get_tool_result',{operationId:op.operationId},{...ctx,userId:'other'}).status,'refused');
assert.equal(lookups,0);
assert.equal(act('get_tool_result',{operationId:op.operationId}).recovery_requested,true);
assert.equal(act('get_tool_result',{operationId:op.operationId}).recovery_requested,false);
assert.equal(lookups,1);
grant={...grant,paused:1}; release(); await new Promise(resolve=>setImmediate(resolve));
grant={...grant,paused:0};
const now=Date.now; Date.now=()=>now()+16000;
const stillUnknown=act('get_tool_result',{operationId:op.operationId});
assert.equal(stillUnknown.state,'unknown'); assert.equal(stillUnknown.recovery_requested,true);
assert.equal(lookups,2);
// A reply from a replaced connection must not settle the old operation,
// even when the replacement presents the same still-valid grant.
dev.socket={hermesAuthTokenHash:'synthetic'};
release(); await new Promise(resolve=>setImmediate(resolve));
Date.now=()=>now()+32000;
const afterReplacement=act('get_tool_result',{operationId:op.operationId});
assert.equal(afterReplacement.state,'unknown'); assert.equal(afterReplacement.recovery_requested,true);
assert.equal(lookups,3); release(); await new Promise(resolve=>setImmediate(resolve));
const recovered=act('get_tool_result',{operationId:op.operationId});
assert.equal(recovered.state,'success'); assert.equal(recovered.result.content[0].text,'recovered');
assert.equal(effects,1); assert.ok(!JSON.stringify(db.prepare('SELECT * FROM hermes_remote_calls').all()).includes('recovered'));
Date.now=now; db.close();
})().catch(error=>{console.error(error);process.exitCode=1});
"""
            result = subprocess.run([node, '-e', code, str(module)], capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
