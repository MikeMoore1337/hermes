import catalog from "../../commander_catalog.json" with {type:"json"};

const {fixed,registry}=catalog.schemas;
const fresh=catalog.fresh_seconds, skew=catalog.clock_skew_seconds;
export const commanderDevices=Object.freeze(catalog.profiles.sandbox.map(row=>row.name));
// Explorer presentation is independent of the schema 1 wire order.
// Labels are not filesystem mounts, permissions or evidence of Git state.
const explorerOrder=["toolkit","hermes","brain","yfc","fh"];
const base="D:\\Pet-projects\\";
export const commanderProjects=Object.freeze(catalog.projects.map(project=>{
 const parentWorkspace=base+"second-brain-workspace";
 return {...project,...(project.id==="brain"
  ?{parentWorkspace,windowsPath:parentWorkspace+"\\"+project.repo}
  :{windowsPath:base+project.repo})};
}).sort((a,b)=>explorerOrder.indexOf(a.id)-explorerOrder.indexOf(b.id)));

export const projectSandboxRoot=project=>project.root??(project.repo?"/workspace/projects/"+project.repo:"");
export const projectExpectedOrigin=project=>"https://github.com/MikeMoore1337/"+project.repo+".git";

// Strict owner-scoped BRC metadata. A device being online never proves tool
// execution, Git state, or permission to reach the Windows host.
const exact=(value,keys)=>value!==null&&typeof value==="object"&&!Array.isArray(value)
 &&Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
const states=new Set(["online","offline","paused","stale"]);
const workspaceFields=["name","root","branch","git_verified","state"];
const deviceFields=["name","status","last_seen_age_seconds","command_execution"];
const projectByRepo=new Map(commanderProjects.map(p=>[p.repo,p]));
const label=/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$/;
const projectName=/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const branchName=/^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const personalNames=new Set(catalog.profiles.personal.map(row=>row.name));
const nativeNames=new Set(catalog.profiles.native.map(row=>row.name));
const personalFields=["name","status","last_seen_age_seconds","agent_version","worker_settings_observed_at_ms",
 "settings","operations"];
const observationFields=["schema","source","observed_at","status","execution_verified","native_host_access",
 "onboarding_enabled","devices","workspaces"];
export const personalSettingLabels=Object.freeze({
 max_calls_per_connection:"Вызовы за соединение",idle_receive_timeout_seconds:"Ожидание ввода, с",
 max_tool_result_bytes:"Ответ инструмента, байт",max_tool_request_bytes:"Аргументы инструмента, байт",
 max_terminal_sessions:"Сеансы терминала",max_running_recoverable_calls:"Одновременные восстановимые вызовы"
});
const settingsBounds={max_calls_per_connection:[1,64],idle_receive_timeout_seconds:[5,50],
 max_tool_result_bytes:[8192,1048576],max_tool_request_bytes:[8192,1048576],max_terminal_sessions:[1,8],
 max_running_recoverable_calls:[1,4]};
const relaySetting="max_running_recoverable_calls";
export const operationLabels=Object.freeze({waiting:"Ожидает",running:"Запуск запрошен",success:"Завершена",
 error:"Ошибка",unknown:"Результат неизвестен",cancelled:"Отменена",not_started:"Не запущена"});
const integer=(value,min,max)=>Number.isSafeInteger(value)&&value>=min&&value<=max;
function personalSettings(device,observed){
 if(!Array.isArray(device.settings)||device.settings.length>6)return false;
 const seen=new Set();
 for(const setting of device.settings){
  if(!exact(setting,["key","min","max","revision","configured_value","active_value","applies_after_reconnect"])||
      typeof setting.key!=="string"||!Object.hasOwn(settingsBounds,setting.key)||seen.has(setting.key))return false;
  const [min,max]=settingsBounds[setting.key];
  const relay=setting.key===relaySetting;
  if(setting.min!==min||setting.max!==max||!integer(setting.revision,0,Number.MAX_SAFE_INTEGER)||
     !integer(setting.configured_value,min,max)||
     (setting.active_value!==null&&!integer(setting.active_value,min,max))||
     setting.applies_after_reconnect!==!relay||
     (relay&&setting.active_value!==setting.configured_value)||
     (setting.key==="max_terminal_sessions"&&device.name!=="H454 Windows personal Commander"))return false;
  seen.add(setting.key);
 }
 const worker=device.settings.some(setting=>setting.applies_after_reconnect);
 return worker?integer(device.worker_settings_observed_at_ms,observed-fresh*1000,observed):
  device.worker_settings_observed_at_ms===null;
}
function personalDevices(records,observed,age){
 if(!Array.isArray(records)||!integer(records.length,1,personalNames.size))return false;
 const names=new Set();
 for(const d of records){
  if(!exact(d,personalFields)||!personalNames.has(d.name)||names.has(d.name)||!states.has(d.status)||
     !integer(d.last_seen_age_seconds,0,86400)||(d.status==="online"&&d.last_seen_age_seconds+age>fresh)||
     (d.agent_version!==null&&(d.status!=="online"||typeof d.agent_version!=="string"||
      !/^\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[a-z0-9.]{1,24})?$/i.test(d.agent_version)))||
     !personalSettings(d,observed)||(d.status!=="online"&&d.settings.length))return false;
  names.add(d.name);
  if(d.operations===null)continue;
  if(d.status==="paused"||!Array.isArray(d.operations)||d.operations.length>10||d.operations.some(operation=>
     !exact(operation,["tool","state","updated_at_ms"])||typeof operation.state!=="string"||
     !Object.hasOwn(operationLabels,operation.state)||
     !integer(operation.updated_at_ms,observed-86400000,observed)||
     (operation.tool!==null&&(typeof operation.tool!=="string"||!/^[a-z][a-z0-9_]{0,63}$/.test(operation.tool)))))return false;
 }
 return true;
}
function nativeDevices(records,age,primary){
 if(!Array.isArray(records)||!integer(records.length,1,nativeNames.size)||!Array.isArray(primary))return false;
 const names=new Set(primary.map(device=>device?.name));
 for(const d of records){
  if(!exact(d,["name","status","last_seen_age_seconds","configured_access"])||
     !nativeNames.has(d.name)||names.has(d.name)||!states.has(d.status)||
     !integer(d.last_seen_age_seconds,0,86400)||(d.status==="online"&&d.last_seen_age_seconds+age>fresh)||
     d.configured_access!=="read_only")return false;
  names.add(d.name);
 }
 return true;
}
function forkDevices(records,status){
 if(!Array.isArray(records)||records.length>registry.limit)return false;
 const names=new Set();
 for(const d of records){
  if(!exact(d,deviceFields)||typeof d.name!=="string"||!label.test(d.name)||names.has(d.name)||
    personalNames.has(d.name)||nativeNames.has(d.name)||
    !states.has(d.status)||d.command_execution!=="not_verified"||
    !Number.isSafeInteger(d.last_seen_age_seconds)||d.last_seen_age_seconds<0||d.last_seen_age_seconds>86400)return false;
  names.add(d.name);
 }
 const online=records.filter(d=>d.status==="online").length;
 return status===(online&&online===records.length?"online":online?"partial":"unavailable");
}
function parseForkObservation(value,now){
 if(value.source!==registry.source||
    value.native_host_access!=="not_verified"||value.onboarding_enabled!==false||
    typeof value.observed_at!=="string"||!forkDevices(value.devices,value.status)||
    !Array.isArray(value.workspaces)||value.workspaces.length>registry.limit)return null;
 const stamp=Date.parse(value.observed_at),lag=now-stamp;
 if(!Number.isFinite(stamp)||lag>fresh*1000||lag< -skew*1000)return null;
 if(value.devices.some(d=>d.status==="online"&&d.last_seen_age_seconds+Math.max(0,lag)/1000>fresh))return null;
 const devices=new Map(value.devices.map(d=>[d.name,d.status])),names=new Set(),roots=new Set();
 for(const w of value.workspaces){
  if(!exact(w,[...workspaceFields,"device_name"])||typeof w.name!=="string"||!projectName.test(w.name)||
    names.has(w.name.toLowerCase())||typeof w.root!=="string"||!w.root.startsWith("/workspace/projects/")||
    !projectName.test(w.root.slice("/workspace/projects/".length))||typeof w.branch!=="string"||
    !branchName.test(w.branch)||w.branch.includes("..")||w.branch.includes("//")||
    /[/.]$/.test(w.branch)||w.branch.split("/").some(part=>part.startsWith(".")||part.endsWith(".lock"))||
    typeof w.device_name!=="string"||!devices.has(w.device_name)||roots.has(w.device_name+"\0"+w.root)||
    w.git_verified!==false||w.state!==(devices.get(w.device_name)==="online"?"reachable_not_git_verified":"not_ready"))return null;
  names.add(w.name.toLowerCase());roots.add(w.device_name+"\0"+w.root);
 }
 return value;
}
export function parseBrcObservation(value,now=Date.now()){
 if(!value||typeof value!=="object"||!Number.isFinite(now))return null;
 const withPersonal=Object.hasOwn(value,"personal_devices");
 const withNative=Object.hasOwn(value,"native_devices");
 if(!exact(value,[...observationFields,...(withPersonal?["personal_devices"]:[]),...(withNative?["native_devices"]:[])])||
    value.execution_verified!==false||value.onboarding_enabled!==false||typeof value.observed_at!=="string")return null;
 if(!/(?:Z|[+-]\d\d:\d\d)$/.test(value.observed_at))return null;
 const observed=Date.parse(value.observed_at),age=Math.max(0,now-observed)/1000;
 if(withPersonal&&!personalDevices(value.personal_devices,observed,age))return null;
 if(withNative&&!nativeDevices(value.native_devices,age,value.devices))return null;
 if(value.schema===registry.version)return parseForkObservation(value,now);
 if(value.schema!==fixed.version||value.source!==fixed.source||
    !["online","partial","unavailable"].includes(value.status)||
    value.execution_verified!==false||value.native_host_access!==false||
    value.onboarding_enabled!==false||
    typeof value.observed_at!=="string"||
    !Array.isArray(value.devices)||value.devices.length!==commanderDevices.length||
    !Array.isArray(value.workspaces)||
    ![fixed.legacy_projects,catalog.projects.length].includes(value.workspaces.length))return null;
 const stamp=Date.parse(value.observed_at),lag=now-stamp;
 if(!Number.isFinite(stamp)||lag>fresh*1000||lag< -skew*1000)return null;
 if(value.devices.some((d,i)=>!exact(d,deviceFields)||
    d.name!==commanderDevices[i]||!states.has(d.status)||
    d.command_execution!=="not_verified"||!Number.isSafeInteger(d.last_seen_age_seconds)||
    d.last_seen_age_seconds<0||d.last_seen_age_seconds>86400||
    (d.status==="online"&&d.last_seen_age_seconds+age>fresh)))return null;
 const online=value.devices.filter(d=>d.status==="online").length;
 if(value.status!==(online===commanderDevices.length?"online":online?"partial":"unavailable"))return null;
 const expected=value.devices[0].status==="online"?"reachable_not_git_verified":"not_ready";
 if(value.workspaces.some((w,i)=>{
   const p=projectByRepo.get(w?.name);
   return !exact(w,workspaceFields)||!p||w.name!==catalog.projects[i].repo||w.root!==projectSandboxRoot(p)||
     w.branch!==p.branch||w.git_verified!==false||w.state!==expected;
 }))return null;
 return value;
}

export const planHeader="X-Hermes-BRC-Plan";
export const reportHeader="X-Hermes-BRC-Report";
export const snapshotHeader="X-Hermes-BRC-Snapshot";
const expectations=new Map(Object.values(catalog.profiles).flat().map(p=>[p.name,p.expected]));
const required=[...expectations.values()].filter(state=>state==="online").length;

function conclusion(plan,missing,lost,unexpected){
 if(!plan)return "unknown";
 if(missing.length)return "incomplete";
 if(lost.length)return "loss";
 return unexpected.length?"deviation":"ok";
}

// A single, time-bound view for summary, deviations and profile rows. Never
// select a plan from the observed names/count or from a device-supplied field.
export function commanderPresence(value,revision,now=Date.now()){
 const snapshot=parseBrcObservation(value,now);
 if(!snapshot)return null;
 const plan=revision===catalog.plan.revision&&snapshot.schema===catalog.plan.schema&&
   snapshot.workspaces.length===catalog.projects.length?revision:null;
 const elapsed=Math.max(0,now-Date.parse(snapshot.observed_at));
 const age=Math.floor(elapsed/1000);
 const devices=[...snapshot.devices,...(snapshot.personal_devices??[]),...(snapshot.native_devices??[])]
  .map(device=>({...device,expected:plan?expectations.get(device.name):null,
   signalAge:device.last_seen_age_seconds===86400?null:device.last_seen_age_seconds+age}));
 const oldest=Math.max(0,...devices.filter(d=>d.status==="online").map(d=>d.last_seen_age_seconds));
 const byName=new Map(devices.map(d=>[d.name,d]));
 const lost=[],missing=[],unexpected=[];
 let requiredOnline=0,planned=0;
 if(plan)for(const [name,expected] of expectations){
  const device=byName.get(name);
  if(!device)missing.push(name);
  else if(expected==="online"){
   if(device.status==="online")requiredOnline++;
   else lost.push({name,last_seen_age_seconds:device.signalAge});
  }else if(device.status===expected)planned++;
  else unexpected.push(name);
 }
 const online=rows=>rows.filter(d=>d.status==="online").length;
 return {snapshot,devices,primary:{online:online(snapshot.devices),total:snapshot.devices.length,
   scope:snapshot.schema===fixed.version?"sandbox":"registry"},
  presence:{plan,state:conclusion(plan,missing,lost,unexpected),online:online(devices),total:devices.length,
   valid_for_ms:(fresh-oldest)*1000-Math.ceil(elapsed),
   required_online:requiredOnline,required:plan?required:0,planned,lost,missing,unexpected}};
}

function validPresence(p,check,transit){
 if(!exact(p,["plan","state","valid_for_ms","online","total","required_online","required","planned",
     "lost","missing","unexpected"])||
    !integer(p.valid_for_ms,0,(fresh-check.snapshot_age_seconds)*1000)||transit>p.valid_for_ms||
    !Array.isArray(p.lost)||!Array.isArray(p.missing)||!Array.isArray(p.unexpected)||
    p.state!==conclusion(p.plan,p.missing,p.lost,p.unexpected)||
    !integer(p.total,check.devices.length,registry.limit+personalNames.size+nativeNames.size)||
    !integer(p.online,0,p.total))return false;
 const primaryOnline=check.devices.filter(d=>d.status==="online").length;
 if(p.online<primaryOnline||p.total-p.online<check.devices.length-primaryOnline)return false;
 if(p.plan===null)return p.required===0&&p.required_online===0&&p.planned===0&&
   !p.missing.length&&!p.lost.length&&!p.unexpected.length;
 if(p.plan!==catalog.plan.revision||check.schema!==catalog.plan.schema||p.required!==required||
    !integer(p.required_online,0,required)||!integer(p.planned,0,expectations.size-required)||
    p.total+p.missing.length!==expectations.size)return false;
 const seen=new Set(),take=name=>{
  if(!expectations.has(name)||seen.has(name))return false;
  seen.add(name);
  return true;
 };
 if(p.missing.some(name=>!take(name)||commanderDevices.includes(name))||
    p.unexpected.some(name=>!take(name)||expectations.get(name)==="online")||
    p.lost.some(d=>!exact(d,["name","last_seen_age_seconds"])||!take(d.name)||expectations.get(d.name)!=="online"||
     (d.last_seen_age_seconds!==null&&!integer(d.last_seen_age_seconds,0,86399+check.snapshot_age_seconds))))return false;
 const absent=p.missing.filter(name=>expectations.get(name)==="online").length;
 return p.required_online+absent+p.lost.length===required&&
  p.required_online+p.lost.length+p.planned+p.unexpected.length===p.total&&
  p.online>=p.required_online&&p.online<=p.required_online+p.unexpected.length&&
  check.devices.every(d=>(d.status!=="online")===p.lost.some(l=>l.name===d.name));
}

// The explicit source-check revalidates only the existing sanitized snapshot;
// relay, tools, Git, OAuth and original Windows access remain unprobed.
export function parseBrcSourceCheck(value,now=Date.now()){
 const report=value!=null&&Object.hasOwn(value,"presence");
 if(!Number.isFinite(now)||!exact(value,["schema","source","check","checked_at","snapshot_age_seconds",
     "status","devices","verification",...(report?["presence","snapshot_tag"]:[])])||
    (report&&(typeof value.snapshot_tag!=="string"||!/^[a-f0-9]{64}$/.test(value.snapshot_tag)))||
    ![fixed.version,registry.version].includes(value.schema)||
    value.source!=="hermes_brc_validated_snapshot"||
    value.check!=="snapshot_validity_only"||
    !["online","partial","unavailable"].includes(value.status)||
    !Number.isSafeInteger(value.snapshot_age_seconds)||
    value.snapshot_age_seconds<0||value.snapshot_age_seconds>fresh||
    typeof value.checked_at!=="string")return null;
 const stamp=Date.parse(value.checked_at);
 if(!Number.isFinite(stamp)||Math.abs(now-stamp)>skew*1000)return null;

 if(!exact(value.verification,["snapshot","relay","oauth","tools","git","onboarding","native_host"])||
    value.verification.snapshot!=="valid"||
    !["relay","oauth","tools","git"].every(key=>value.verification[key]==="not_probed")||
    value.verification.onboarding!=="disabled"||
    value.verification.native_host!==(value.schema===fixed.version?"disabled":"not_probed"))return null;
 if(value.schema===registry.version){
  const age=Math.max(0,now-stamp)/1000;
  if(value.snapshot_age_seconds+age>fresh||!forkDevices(value.devices,value.status)||
    value.devices.some(d=>d.status==="online"&&d.last_seen_age_seconds+age>fresh))return null;
  return !report||validPresence(value.presence,value,Math.max(0,now-stamp))?value:null;
 }
 if(value.snapshot_age_seconds+Math.max(0,now-stamp)/1000>fresh||
    !Array.isArray(value.devices)||value.devices.length!==commanderDevices.length||
    value.devices.some((d,i)=>!exact(d,deviceFields)||
      d.name!==commanderDevices[i]||!states.has(d.status)||
      d.command_execution!=="not_verified"||!Number.isSafeInteger(d.last_seen_age_seconds)||
      d.last_seen_age_seconds<0||d.last_seen_age_seconds>86400||
      (d.status==="online"&&d.last_seen_age_seconds+Math.max(0,now-stamp)/1000>fresh)))return null;
 const online=value.devices.filter(d=>d.status==="online").length;
 if(value.status!==(online===commanderDevices.length?"online":online?"partial":"unavailable"))return null;
 return !report||validPresence(value.presence,value,Math.max(0,now-stamp))?value:null;
}
