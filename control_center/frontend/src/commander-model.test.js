import assert from "node:assert/strict";
import test from "node:test";
import {execFileSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {commanderProjects,commanderDevices,commanderPresence,parseBrcObservation,
 projectExpectedOrigin,projectSandboxRoot,parseBrcSourceCheck} from "./commander-model.js";

const fixtures=(...args)=>JSON.parse(execFileSync("python3",["-B",
 fileURLToPath(new URL("../../../tests/commander_cases.py",import.meta.url)),...args
],{encoding:"utf8"}));
const cases=fixtures();
for(const [name,value,age,accepted] of cases){
 test(`shared schema ${value.schema}: ${name}`,()=>{
  const now=Date.parse(value.observed_at)+age*1000;
  assert.deepEqual(parseBrcObservation(value,now),accepted?value:null);
 });
}
const clean=()=>{
 const packet=structuredClone(cases.find(([name,v])=>v.schema===1&&name==="5 projects, 11 profiles")[1]);
 delete packet.personal_devices;
 delete packet.native_devices;
 packet.observed_at=new Date().toISOString();
 return packet;
};
const clone=obj=>structuredClone(obj);
test("approved explorer resolves five exact project contracts",()=>{
 assert.equal(commanderProjects.length,5);
 assert.deepEqual(commanderProjects.map(p=>p.branch),["main","main","main","master","main"]);
 for(const p of commanderProjects){
  assert.equal(projectSandboxRoot(p),"/workspace/projects/"+p.repo);
  assert.equal(projectExpectedOrigin(p),"https://github.com/MikeMoore1337/"+p.repo+".git");
  assert.ok(p.windowsPath.startsWith("D:\\Pet-projects\\"));
 }
 const brain=commanderProjects.find(p=>p.id==="brain");
 assert.equal(brain.windowsPath,brain.parentWorkspace+"\\second-brain");
 assert.notEqual(brain.parentWorkspace,brain.windowsPath);
 const finance=commanderProjects.find(p=>p.repo==="financial-horizon");
 assert.equal(finance.windowsPath,"D:\\Pet-projects\\financial-horizon");
});
test("legacy sandbox age includes snapshot or source-check transit only once",()=>{
 const value=clean(),now=Date.parse(value.observed_at);
 value.devices[1].last_seen_age_seconds=296;
 assert.deepEqual(parseBrcObservation(value,now+4000),value);
 assert.equal(parseBrcObservation(value,now+4001),null);
 assert.equal(parseBrcObservation(value,now+12000),null);
 const check=goodSourceCheck();
 check.checked_at=value.observed_at;
 check.devices[1].last_seen_age_seconds=296;
 assert.deepEqual(parseBrcSourceCheck(check,now+4000),check);
 assert.equal(parseBrcSourceCheck(check,now+4001),null);
 check.snapshot_age_seconds=297;
 assert.equal(parseBrcSourceCheck(check,now+4000),null);
});
test("legacy four-project observation remains readable during rollout",()=>{
 const value=clean();value.workspaces.pop();
 assert.deepEqual(parseBrcObservation(value),value);
 const missing=clone(clean());missing.workspaces.splice(0,1);
 assert.equal(parseBrcObservation(missing),null);
});
test("only valid sanitized, fresh owner-scoped observation is rendered",()=>{
 const data=clean();
 assert.deepEqual(parseBrcObservation(data),data);
});
test("offline SCM and the four previous native profiles coexist without granting access",()=>{
 const value=clean();
 value.native_devices=["H15 Windows native read-only","H454 Windows native read-only",
  "H454 Hermes VPS native read-only","H454 YFC VPS native read-only","H454 Windows SCM read-only"
 ].map((name,i)=>({name,status:["paused","online","online","online","offline"][i],
  last_seen_age_seconds:i===4?3600:1,configured_access:"read_only"}));
 assert.deepEqual(parseBrcObservation(value),value);
 for(const change of [{configured_access:"read_write"},{status:"online"},{device_id:"private"},
                      {name:"H454 Windows native read-only"}]){
  const rejected=clone(value);
  Object.assign(rejected.native_devices.at(-1),change);
  assert.equal(parseBrcObservation(rejected),null);
 }
});
test("native presence reports configured read-only access without claiming OS rights",()=>{
 const value=clean();
 const native={name:"H454 Windows native read-only",status:"online",last_seen_age_seconds:1,configured_access:"read_only"};
 value.native_devices=[native];
 assert.deepEqual(parseBrcObservation(value),value);
 for(const mutate of [
  v=>v.native_devices[0].deviceId="private",v=>v.native_devices[0].configured_access="read_write",
  v=>v.native_devices[0].name="unknown",v=>v.native_devices[0].last_seen_age_seconds=301,
  v=>v.native_devices.push({...native}),v=>v.devices[0].name=native.name,
 ]){const forged=clone(value);mutate(forged);assert.equal(parseBrcObservation(forged),null);}
});
test("forged permissions, device list and malformed data are denied",()=>{
 for(const mutate of [
  v=>v.schema=2,v=>v.source="desktop_commander_remote_mcp",
  v=>v.execution_verified=true,v=>v.native_host_access=true,
  v=>v.onboarding_enabled=true,
  v=>v.devices[0].name="unapproved device",
  v=>v.devices[1].status="healthy",
  v=>v.devices[0].deviceId="secret",
  v=>v.devices[2].last_seen_age_seconds=-1,
  v=>v.workspaces[0].root="D:\\Pet-projects\\hermes",
  v=>v.workspaces[0].git_verified=true,
  v=>v.workspaces[1].name=v.workspaces[0].name,
  v=>v.workspaces[0].branch="danger",
  v=>v.workspaces[0].unknown="oops",
  v=>v.status="critical",
  v=>v.observed_at="2000-01-01T00:00:00Z",
 ]){
   const v=clone(clean());mutate(v);
   assert.equal(parseBrcObservation(v),null);
 }
 assert.equal(parseBrcObservation(null),null);
});
test("offline and stale presence still never grant shell or host access",()=>{
 const v=clean();
 v.status="partial";
 v.devices[0].status="offline";
 v.devices[2].status="stale";
 v.workspaces.forEach(w=>{w.state="not_ready";});
 assert.deepEqual(parseBrcObservation(v),v);
 assert.equal(v.execution_verified,false);
 assert.equal(v.native_host_access,false);
});

const goodSourceCheck=()=>({
 schema:1,source:"hermes_brc_validated_snapshot",check:"snapshot_validity_only",
 checked_at:new Date().toISOString(),snapshot_age_seconds:5,status:"online",
 devices:commanderDevices.map(name=>({name,status:"online",
  last_seen_age_seconds:12,command_execution:"not_verified"})),
 verification:{snapshot:"valid",relay:"not_probed",oauth:"not_probed",
  tools:"not_probed",git:"not_probed",onboarding:"disabled",native_host:"disabled"}
});
test("source check validates only a bounded snapshot, never MCP execution",()=>{
 const valid=goodSourceCheck();
 assert.deepEqual(parseBrcSourceCheck(valid),valid);
 for(const mutate of [
  v=>v.source="owner_shell",v=>v.extra="token",
  v=>v.verification.tools="verified",v=>v.verification.native_host="enabled",
  v=>v.devices[0].command_execution="verified",v=>v.devices[1].deviceId="secret",
  v=>v.snapshot_age_seconds=999,v=>v.checked_at="2000-01-01T00:00:00Z"
 ]){
  const forged=clone(valid);mutate(forged);
  assert.equal(parseBrcSourceCheck(forged),null);
 }
});
test("snapshot refuses extra fields, inconsistent presence and state promotion",()=>{
 for(const mutate of [
  v=>v.secret="bad",v=>v.devices[0].last_seen_age_seconds=99999,
  v=>v.status="partial",v=>v.workspaces[0].state="not_ready",
  v=>v.observed_at=new Date(Date.now()-310000).toISOString()
 ]){
  const forged=clone(clean());mutate(forged);
  assert.equal(parseBrcObservation(forged),null);
 }
});

test("fork snapshot uses each workspace's device and rejects forged access",()=>{
 const value={schema:2,source:"hermes_brc_fork",status:"partial",observed_at:new Date().toISOString(),
  execution_verified:false,native_host_access:"not_verified",onboarding_enabled:false,
  devices:[{name:"Laptop",status:"online",last_seen_age_seconds:1,command_execution:"not_verified"},
   {name:"Sandbox",status:"paused",last_seen_age_seconds:2,command_execution:"not_verified"}],
  workspaces:[{name:"alpha",root:"/workspace/projects/alpha",branch:"main",device_name:"Laptop",git_verified:false,state:"reachable_not_git_verified"},
   {name:"beta",root:"/workspace/projects/beta",branch:"dev",device_name:"Sandbox",git_verified:false,state:"not_ready"}]};
 assert.deepEqual(parseBrcObservation(value),value);
 assert.equal(projectSandboxRoot({repo:"alpha",root:"/workspace/projects/other"}),"/workspace/projects/other");
 for(const mutate of [
  v=>v.devices[0].deviceId="private",v=>v.workspaces[0].device_name="Other",
  v=>v.workspaces[1].state="reachable_not_git_verified",v=>v.workspaces[0].root="/etc/secrets",
  v=>v.workspaces[0].branch="../production",v=>v.workspaces[0].git_verified=true,
  v=>v.devices[1].name="Laptop",v=>v.status="online",v=>v.onboarding_enabled=true,
  v=>v.native_host_access=false,v=>v.devices[0].last_seen_age_seconds=301,
 ]){const forged=clone(value);mutate(forged);assert.equal(parseBrcObservation(forged),null);}
 const check=goodSourceCheck();check.schema=2;check.devices=value.devices;check.status="partial";check.verification.native_host="not_probed";
 assert.deepEqual(parseBrcSourceCheck(check),check);
 const expired=clone(value);expired.devices[0].last_seen_age_seconds=299;
 assert.equal(parseBrcObservation(expired,Date.parse(expired.observed_at)+2000),null);
});

test("fork source check refuses presence that expired in transit",()=>{
 const now=Date.now(), checked=goodSourceCheck();
 checked.schema=2;checked.verification.native_host="not_probed";
 checked.devices=[{name:"Laptop",status:"online",last_seen_age_seconds:290,command_execution:"not_verified"}];
 checked.checked_at=new Date(now-10000).toISOString();
 assert.deepEqual(parseBrcSourceCheck(checked,now),checked);
 const staleHeartbeat=clone(checked);staleHeartbeat.devices[0].last_seen_age_seconds=291;
 assert.equal(parseBrcSourceCheck(staleHeartbeat,now),null);
 const staleSnapshot=clone(checked);staleSnapshot.snapshot_age_seconds=291;
 assert.equal(parseBrcSourceCheck(staleSnapshot,now),null);
});

const reports=fixtures("--reports");
for(const [name,snapshot,revision,state,check] of reports){
 test("same server and client presence: "+name,()=>{
  const now=Date.parse(check.checked_at);
  const model=commanderPresence(snapshot,revision,now);
  assert.equal(model.presence.state,state);
  assert.deepEqual(model.presence,check.presence);
  assert.deepEqual(parseBrcSourceCheck(check,now),check);
  assert.equal(model.primary.scope,snapshot.schema===1?"sandbox":"registry");
  assert.equal(model.primary.online,name==="sandbox"?2:3);
  assert.equal(model.devices.filter(d=>d.expected==="online"&&d.status==="online").length,
    model.presence.required_online);
  for(const loss of model.presence.lost){
   const profile=model.devices.find(d=>d.name===loss.name);
   assert.equal(profile.signalAge,loss.last_seen_age_seconds);
   assert.equal(profile.expected,"online");
  }
  if(name.startsWith("expires")){
   assert.equal(commanderPresence(snapshot,revision,now+1),null);
   assert.equal(parseBrcSourceCheck(check,now+1),null);
  }
  assert.equal(commanderPresence(snapshot,revision,now+289000),null);
  assert.equal(parseBrcSourceCheck(check,now+289000),null);
 });
}
test("only extended reports carry a well-formed snapshot tag",()=>{
 const check=reports[0][4],now=Date.parse(check.checked_at);
 assert.match(check.snapshot_tag,/^[0-9a-f]{64}$/);
 for(const tag of [undefined,null,check.snapshot_tag.slice(1),"z".repeat(64)]){
  assert.equal(parseBrcSourceCheck({...check,snapshot_tag:tag},now),null);
 }
 const {presence,snapshot_tag,...legacy}=check;
 assert.deepEqual(parseBrcSourceCheck(legacy,now),legacy);
 assert.equal(parseBrcSourceCheck({...legacy,snapshot_tag},now),null);
});
test("a forged plan, unsupported report field or contradictory success is rejected",()=>{
 const [,packet,revision,,summary]=reports.find(([name])=>name==="substitution");
 for(const mutation of [
  p=>p.state="ok",p=>p.valid_for_ms=300001,p=>p.plan="invented",p=>p.required_online++,p=>p.online++,
  p=>p.lost[0].device_id="secret",p=>p.lost[0].name=p.unexpected[0],
  p=>p.lost[0].last_seen_age_seconds=-1,p=>p.missing.push("unknown"),
  p=>p.unexpected.push(p.unexpected[0]),p=>p.required=0
 ]){
  const check=clone(summary);
  mutation(check.presence);
  assert.equal(parseBrcSourceCheck(check,Date.parse(check.checked_at)),null);
 }
 const now=Date.parse(summary.checked_at);
 assert.equal(commanderPresence({...packet,plan:revision},revision,now),null);
 assert.equal(commanderPresence(packet,null,now).presence.state,"unknown");
});
