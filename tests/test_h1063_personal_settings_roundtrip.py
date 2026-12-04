"""Synthetic cross-process relay/worker configuration without network access."""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


if sys.platform in ('linux','win32'):
    class PersonalSettingsRoundtripTests(unittest.TestCase):
        def test_lost_reply_conflict_and_restore_across_worker_restarts(self):
            node=shutil.which('node')
            if not node:
                self.skipTest('Node unavailable')
            version=subprocess.run([node,'--version'],capture_output=True,text=True,check=True).stdout.strip()
            if int(version.removeprefix('v').split('.')[0]) < 24:
                self.skipTest('Node 24 required')
            with tempfile.TemporaryDirectory(prefix='h1063-settings-roundtrip-') as temporary:
                root=Path(temporary).resolve()
                if sys.platform == 'linux':
                    from device_fabric.linux_native_replay import _MAGIC
                    (root/'claims').write_bytes(_MAGIC)
                    (root/'claims').chmod(0o600)
                shutil.copyfile(ROOT/'deploy/h15/hermes-operations.template.ts',root/'operations.ts')
                (root/'package.json').write_text('{"type":"module"}',encoding='utf-8')
                (root/'hermes-policy.js').write_text('export function isPermittedRemoteTool(){return false}\n',encoding='utf-8')
                worker=r'''
import json,sys
from contextlib import nullcontext
from pathlib import Path
from device_fabric.personal_session_settings import PersonalSessionSettings
from device_fabric.windows_personal_commander_transport import CONFIG_SCHEMA,CONFIG_SET_SCHEMA,CONFIG_IDLE_SCHEMA,CONFIG_RESULT_SCHEMA,CONFIG_REQUEST_SCHEMA,CONFIG_TERMINAL_SCHEMA,run_session
from tests.test_windows_personal_commander_transport import TOOLS
root=Path(sys.argv[1]); request=json.loads(sys.argv[2]); windows=sys.platform=='win32'
device=('h454-win-personal-' if windows else 'h454-linux-personal-yfc-')+'a'*32
if windows:
 from device_fabric.personal_replay import PersonalReplay
 replay_context=nullcontext(PersonalReplay(root,create=not (root/'read-replay.sqlite3').exists()))
else:
 from device_fabric.linux_native_replay import LinuxReadReplay
 replay_context=LinuxReadReplay(root/'claims')
class Socket:
 def __init__(self):
  self.sent=[];self.frames=[{'type':'welcome','protocol':1,'relayVersion':'fixture','serverTime':1},request]
 def __enter__(self):return self
 def __exit__(self,*args):return None
 def send(self,data):self.sent.append(json.loads(data))
 def recv(self,*,timeout):
  if not self.frames:raise TimeoutError()
  return json.dumps(self.frames.pop(0))
with replay_context as replay:
 settings=PersonalSessionSettings(root,device,marker_exists=replay.contains,marker_claim=replay.claim)
 socket=Socket()
 run_session(target='windows' if windows else 'yfc-vps',device_id=device,bearer='brc_dev_'+'b'*64,
  tools=TOOLS+[CONFIG_SCHEMA,CONFIG_SET_SCHEMA,CONFIG_IDLE_SCHEMA,CONFIG_RESULT_SCHEMA,CONFIG_REQUEST_SCHEMA]+([CONFIG_TERMINAL_SCHEMA] if windows else []),connector=lambda *_a,**_k:socket,
  dispatch=lambda *_:{'content':[]},is_active=lambda:True,claim_call=replay.claim,
  config_roots=('/workspace',),config_original_roots=('/fixture',),session_settings=settings,
  active_terminal_sessions=settings.read_terminal()['max_terminal_sessions'] if windows else None)
 print(json.dumps(socket.sent[-1]['result']))
'''
                (root/'worker.py').write_text(worker,encoding='utf-8')
                script=r'''
const assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
const {randomUUID}=require('node:crypto'),{pathToFileURL}=require('node:url');
(async()=>{
 const root=process.argv[2],python=process.argv[3],source=process.argv[4];
 const api=await import(pathToFileURL(root+'/operations.ts').href);
 const windows=process.platform==='win32';
 const id=(windows?'h454-win-personal-':'h454-linux-personal-yfc-')+'a'.repeat(32);
 const name=windows?'H454 Windows personal Commander':'H454 YFC VPS personal Commander';
 const platform=windows?'win32':'linux';
 const grant={device_id:id,user_id:'owner',token_hash:'synthetic-hash',name,platform,paused:0};
 const dev={ownerId:'owner',lastSeen:Date.now(),info:{deviceId:id,name,platform,arch:'x64',agentVersion:'2.1.0'},
  socket:{hermesAuthTokenHash:'synthetic-hash'},tools:[{name:'hermes_inspect_personal_config'},
   {name:'hermes_configure_personal_session'},{name:'hermes_configure_personal_idle_timeout'},
   {name:'hermes_configure_personal_result_limit'},{name:'hermes_configure_personal_request_limit'},
   ...(windows?[{name:'hermes_configure_personal_terminal_limit'}]:[])]};
 const logs=[],store={getDevice:()=>grant,audit:value=>logs.push(value)},ctx={userId:'owner',clientId:'fixture'};
 let calls=0,lose=false,connected=true,disconnectAfterRead=false;
 const hub={resolveDefault:()=>id,get:()=>connected?dev:undefined,call:async(_id,tool,args)=>{
  calls++;
  const frame={type:'call',id:randomUUID(),tool,args};
  const proc=spawnSync(python,['-B',root+'/worker.py',root,JSON.stringify(frame)],
   {cwd:source,encoding:'utf8',timeout:15000});
  assert.equal(proc.status,0,proc.stderr);
  const result=JSON.parse(proc.stdout);
  if(lose && (tool==='hermes_configure_personal_session' || tool==='hermes_configure_personal_idle_timeout' ||
   tool==='hermes_configure_personal_result_limit' || tool==='hermes_configure_personal_request_limit' ||
   tool==='hermes_configure_personal_terminal_limit')){lose=false;throw Error('synthetic lost reply')}
  if(disconnectAfterRead && tool==='hermes_inspect_personal_config'){disconnectAfterRead=false;connected=false}
  return result;
 }};
 const read=()=>api.readPersonalConfig({deviceId:id},hub,store,ctx);
 const review=(key,revision,value,who=ctx)=>api.reviewPersonalConfig({
  operation:'set_config_value',deviceId:id,key,expected_revision:revision,value,
 },hub,store,who);
 const change=(version,value)=>api.updatePersonalConfig({deviceId:id,key:'max_calls_per_connection',
  expected_revision:version,value},hub,store,ctx);
 const idle=(version,value)=>api.updatePersonalConfig({deviceId:id,key:'idle_receive_timeout_seconds',
  expected_revision:version,value},hub,store,ctx);
 const resultLimit=(version,value)=>api.updatePersonalConfig({deviceId:id,key:'max_tool_result_bytes',
  expected_revision:version,value},hub,store,ctx);
 const requestLimit=(version,value)=>api.updatePersonalConfig({deviceId:id,key:'max_tool_request_bytes',
  expected_revision:version,value},hub,store,ctx);
 const terminalLimit=(version,value)=>api.updatePersonalConfig({deviceId:id,key:'max_terminal_sessions',
  expected_revision:version,value},hub,store,ctx);
 let state=await read();assert.equal(state.worker_session_settings.revision,0);
 assert.equal(state.worker_transport_limits.max_calls_per_connection,64);
 assert.deepEqual(state.editable_settings.find(entry=>entry.key==='max_calls_per_connection'),{
  key:'max_calls_per_connection',min:1,max:64,revision:0,configured_value:64,active_value:64,
  applies_after_reconnect:true,
 });
 const display=()=>api.personalDeviceObservation(id,hub,store,'owner',Date.now());
 const view=display();
 assert.equal(view.agent_version,'2.1.0');
 assert.ok(view.worker_settings_observed_at_ms);
 assert.equal(view.settings.find(item=>item.key==='max_calls_per_connection').active_value,64);
 assert.equal(Object.hasOwn(view,'roots'),false);
 assert.equal(api.personalDeviceObservation(id,hub,store,'other',Date.now()),null);
 dev.socket={hermesAuthTokenHash:'synthetic-hash'};
 assert.equal(display().worker_settings_observed_at_ms,null);
 const beforeReview=calls;
 const proposal=await review('max_calls_per_connection',0,3);
 assert.equal(proposal.deviceName,name);
 assert.equal(proposal.current_value,64);
 assert.equal(proposal.active_value,64);
 assert.equal(proposal.requested_value,3);
 assert.equal(proposal.current_revision,0);
 assert.equal(proposal.review,'revision_matches');
 assert.equal(proposal.applies_after_reconnect,true);
 assert.equal(proposal.changed_by_tool,false);
 assert.equal(proposal.approval,'not_observed');
 assert.equal(Object.hasOwn(proposal,'roots'),false);
 assert.equal((await review('max_calls_per_connection',0,3,{userId:'other'})).reason,'device_unavailable');
 assert.equal((await review('max_calls_per_connection',0,65)).reason,'invalid_arguments');
 grant.paused=1;
 assert.equal((await review('max_calls_per_connection',0,3)).reason,'device_unavailable');
 grant.paused=0;
 assert.equal(calls,beforeReview+1);
 assert.equal(logs.filter(event=>event.tool==='set_config_value').length,0);
 lose=true;const before=calls;const lost=await change(0,3);
 assert.equal(lost.status,'unknown');assert.equal(lost.do_not_retry,true);assert.equal(calls,before+1);
 assert.deepEqual(display().settings,[]);
 const observed=await review('max_calls_per_connection',0,3);
 assert.equal(observed.review,'requested_value_observed');
 assert.equal(observed.active_value,3);
 assert.equal(observed.approval,'not_observed');
 assert.equal((await review('max_calls_per_connection',0,4)).review,'revision_changed');
 state=await read();assert.equal(state.worker_session_settings.revision,1);
 assert.equal(state.worker_session_settings.previous_max_calls_per_connection,64);
 assert.equal(state.worker_transport_limits.max_calls_per_connection,3);
 const conflict=await change(0,3);assert.equal(conflict.status,'unknown');
 assert.equal(conflict.device_reported_reason,'settings_revision_changed');assert.equal(conflict.do_not_retry,true);
 state=await read();assert.equal(state.worker_session_settings.revision,1);
 const restore=await change(1,64);assert.equal(restore.status,'changed');assert.equal(restore.revision,2);
 state=await read();assert.equal(state.worker_session_settings.max_calls_per_connection,64);
 assert.equal(state.worker_session_settings.previous_max_calls_per_connection,3);
 assert.equal(state.worker_idle_session_settings.idle_receive_timeout_seconds,50);
 lose=true;const idleLost=await idle(0,10);
 assert.equal(idleLost.status,'unknown');assert.equal(idleLost.do_not_retry,true);
 state=await read();assert.equal(state.worker_idle_session_settings.revision,1);
 assert.equal(state.worker_idle_session_settings.previous_idle_receive_timeout_seconds,50);
 assert.equal(state.worker_transport_limits.idle_receive_timeout_seconds,10);
 const staleIdle=await idle(0,10);assert.equal(staleIdle.status,'unknown');
 assert.equal(staleIdle.device_reported_reason,'settings_revision_changed');
 const idleRestore=await idle(1,50);assert.equal(idleRestore.status,'changed');
 state=await read();assert.equal(state.worker_transport_limits.idle_receive_timeout_seconds,50);
 assert.equal(state.worker_idle_session_settings.previous_idle_receive_timeout_seconds,10);
 lose=true;const resultLost=await resultLimit(0,8192);
 assert.equal(resultLost.status,'unknown');assert.equal(resultLost.do_not_retry,true);
 state=await read();assert.equal(state.worker_result_session_settings.revision,1);
 assert.equal(state.worker_result_session_settings.previous_max_tool_result_bytes,1048576);
 assert.equal(state.active_max_tool_result_bytes,8192);
 const staleResult=await resultLimit(0,8192);assert.equal(staleResult.status,'unknown');
 assert.equal(staleResult.device_reported_reason,'settings_revision_changed');
 const resultRestore=await resultLimit(1,1048576);assert.equal(resultRestore.status,'changed');
 state=await read();assert.equal(state.active_max_tool_result_bytes,1048576);
 assert.equal(state.worker_result_session_settings.previous_max_tool_result_bytes,8192);
 lose=true;const requestLost=await requestLimit(0,8192);
 assert.equal(requestLost.status,'unknown');assert.equal(requestLost.do_not_retry,true);
 state=await read();assert.equal(state.worker_request_session_settings.revision,1);
 assert.equal(state.worker_request_session_settings.previous_max_tool_request_bytes,1048576);
 assert.equal(state.active_max_tool_request_bytes,8192);
 const staleRequest=await requestLimit(0,8192);assert.equal(staleRequest.status,'unknown');
 assert.equal(staleRequest.device_reported_reason,'settings_revision_changed');
 const requestRestore=await requestLimit(1,1048576);assert.equal(requestRestore.status,'changed');
 state=await read();assert.equal(state.active_max_tool_request_bytes,1048576);
 assert.equal(state.worker_request_session_settings.previous_max_tool_request_bytes,8192);
 if(windows){
  assert.equal(state.worker_terminal_session_settings.max_terminal_sessions,8);
  lose=true;const terminalLost=await terminalLimit(0,2);
  assert.equal(terminalLost.status,'unknown');assert.equal(terminalLost.do_not_retry,true);
  state=await read();assert.equal(state.worker_terminal_session_settings.revision,1);
  assert.equal(state.worker_terminal_session_settings.previous_max_terminal_sessions,8);
  assert.equal(state.active_max_terminal_sessions,2);
  const staleTerminal=await terminalLimit(0,2);assert.equal(staleTerminal.status,'unknown');
  assert.equal(staleTerminal.device_reported_reason,'settings_revision_changed');
  const terminalRestore=await terminalLimit(1,8);assert.equal(terminalRestore.status,'changed');
  state=await read();assert.equal(state.active_max_terminal_sessions,8);
  assert.equal(state.worker_terminal_session_settings.previous_max_terminal_sessions,2);
 }else assert.equal((await terminalLimit(0,2)).reason,'agent_capability_unavailable');
 const narrow=await change(2,1);assert.equal(narrow.status,'changed');
 disconnectAfterRead=true;state=await read();
 assert.equal(state.status,'ok');assert.equal(state.worker_transport_limits.max_calls_per_connection,1);
 assert.equal(state.worker_session_settings.revision,3);
 connected=true;const recover=await change(3,64);assert.equal(recover.status,'changed');
 assert.ok(logs.filter(x=>x.tool==='set_config_value').every(x=>x.args_hash===null));
 assert.ok(!JSON.stringify(logs).includes('synthetic-hash'));
 console.log('PERSONAL_SETTINGS_CROSS_PROCESS_ROUNDTRIP=PASS');
})().catch(error=>{console.error(error);process.exitCode=1});
'''
                (root/'roundtrip.cjs').write_text(script,encoding='utf-8')
                env={**os.environ,'PYTHONPATH':str(ROOT),'PYTHONDONTWRITEBYTECODE':'1'}
                result=subprocess.run([node,str(root/'roundtrip.cjs'),str(root),sys.executable,str(ROOT)],
                                      cwd=ROOT,env=env,capture_output=True,text=True,timeout=60)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertIn('PERSONAL_SETTINGS_CROSS_PROCESS_ROUNDTRIP=PASS',result.stdout)
