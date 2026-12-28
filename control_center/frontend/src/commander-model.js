// Approved owner paths from Hermes Commander Redesign (#455).
// Labels are NOT filesystem mounts, permissions, or live Git verification.
export const commanderProjects=Object.freeze([
  {id:"toolkit",name:"AI Development Toolkit",short:"Toolkit",repo:"ai-development-toolkit",branch:"main",windowsPath:"D:\\Pet-projects\\ai-development-toolkit"},
  {id:"hermes",name:"Hermes",short:"Hermes",repo:"hermes",branch:"main",windowsPath:"D:\\Pet-projects\\hermes"},
  {id:"brain",name:"Second Brain",short:"Second Brain",repo:"second-brain",branch:"main",windowsPath:"D:\\Pet-projects\\second-brain-workspace\\second-brain",parentWorkspace:"D:\\Pet-projects\\second-brain-workspace"},
  {id:"yfc",name:"Your Fitness Coach",short:"YFC",repo:"your-fitness-coach",branch:"master",windowsPath:"D:\\Pet-projects\\your-fitness-coach"},
  {id:"fh",name:"Financial Horizon",short:"FH",repo:"financial-horizon",branch:"main",windowsPath:"D:\\Pet-projects\\financial-horizon"},
]);

export const commanderDevices=Object.freeze([
 "H15 Windows permanent sandbox",
 "H15 Hermes VPS sandbox",
 "H15 YFC VPS sandbox",
]);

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
const personalNames=new Set(["H454 Windows personal Commander","H454 Hermes VPS personal Commander",
 "H454 YFC VPS personal Commander"]);
const nativeNames=new Set(["H15 Windows native read-only","H454 Windows native read-only",
 "H454 Hermes VPS native read-only","H454 YFC VPS native read-only","H454 Windows SCM read-only"]);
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
 return worker?integer(device.worker_settings_observed_at_ms,observed-300000,observed):
  device.worker_settings_observed_at_ms===null;
}
function personalDevices(records,observed,age){
 if(!Array.isArray(records)||!integer(records.length,1,3))return false;
 const names=new Set();
 for(const d of records){
  if(!exact(d,personalFields)||!personalNames.has(d.name)||names.has(d.name)||!states.has(d.status)||
     !integer(d.last_seen_age_seconds,0,86400)||(d.status==="online"&&d.last_seen_age_seconds+age>300)||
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
     !integer(d.last_seen_age_seconds,0,86400)||(d.status==="online"&&d.last_seen_age_seconds+age>300)||
     d.configured_access!=="read_only")return false;
  names.add(d.name);
 }
 return true;
}
function forkDevices(records,status){
 if(!Array.isArray(records)||records.length>64)return false;
 const names=new Set();
 for(const d of records){
  if(!exact(d,deviceFields)||typeof d.name!=="string"||!label.test(d.name)||names.has(d.name)||
    !states.has(d.status)||d.command_execution!=="not_verified"||
    !Number.isSafeInteger(d.last_seen_age_seconds)||d.last_seen_age_seconds<0||d.last_seen_age_seconds>86400)return false;
  names.add(d.name);
 }
 const online=records.filter(d=>d.status==="online").length;
 return status===(online&&online===records.length?"online":online?"partial":"unavailable");
}
function parseForkObservation(value,now){
 if(value.source!=="hermes_brc_fork"||
    value.native_host_access!=="not_verified"||value.onboarding_enabled!==false||
    typeof value.observed_at!=="string"||!forkDevices(value.devices,value.status)||
    !Array.isArray(value.workspaces)||value.workspaces.length>64)return null;
 const stamp=Date.parse(value.observed_at),lag=now-stamp;
 if(!Number.isFinite(stamp)||lag>300000||lag< -60000)return null;
 if(value.devices.some(d=>d.status==="online"&&d.last_seen_age_seconds+Math.max(0,lag)/1000>300))return null;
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
 if(!value||typeof value!=="object")return null;
 const withPersonal=Object.hasOwn(value,"personal_devices");
 const withNative=Object.hasOwn(value,"native_devices");
 if(!exact(value,[...observationFields,...(withPersonal?["personal_devices"]:[]),...(withNative?["native_devices"]:[])])||
    value.execution_verified!==false||value.onboarding_enabled!==false||typeof value.observed_at!=="string")return null;
 const observed=Date.parse(value.observed_at),age=Math.max(0,now-observed)/1000;
 if(withPersonal&&!personalDevices(value.personal_devices,observed,age))return null;
 if(withNative&&!nativeDevices(value.native_devices,age,value.devices))return null;
 if(value.schema===2)return parseForkObservation(value,now);
 if(value.schema!==1||value.source!=="hermes_brc_mcp"||
    !["online","partial","unavailable"].includes(value.status)||
    value.execution_verified!==false||value.native_host_access!==false||
    value.onboarding_enabled!==false||
    typeof value.observed_at!=="string"||
    !Array.isArray(value.devices)||value.devices.length!==3||
    !Array.isArray(value.workspaces)||
    ![commanderProjects.length-1,commanderProjects.length].includes(value.workspaces.length))return null;
 const stamp=Date.parse(value.observed_at),lag=now-stamp;
 if(!Number.isFinite(stamp)||lag>300000||lag< -60000)return null;
 if(value.devices.some((d,i)=>!exact(d,deviceFields)||
    d.name!==commanderDevices[i]||!states.has(d.status)||
    d.command_execution!=="not_verified"||!Number.isSafeInteger(d.last_seen_age_seconds)||
    d.last_seen_age_seconds<0||d.last_seen_age_seconds>86400||
    (d.status==="online"&&d.last_seen_age_seconds+age>300)))return null;
 const online=value.devices.filter(d=>d.status==="online").length;
 if(value.status!==(online===3?"online":online?"partial":"unavailable"))return null;
 const expected=value.devices[0].status==="online"?"reachable_not_git_verified":"not_ready";
 if(value.workspaces.some(w=>{
   const p=projectByRepo.get(w?.name);
   return !exact(w,workspaceFields)||!p||w.root!==projectSandboxRoot(p)||
     w.branch!==p.branch||w.git_verified!==false||w.state!==expected;
 }))return null;
 const expectedNames=new Set(commanderProjects.filter(p=>
   value.workspaces.length===commanderProjects.length||p.repo!=="financial-horizon").map(p=>p.repo));
 const names=new Set(value.workspaces.map(w=>w.name));
 if(names.size!==expectedNames.size||[...expectedNames].some(name=>!names.has(name)))return null;
 return value;
}

// The explicit source-check revalidates only the existing sanitized snapshot;
// relay, tools, Git, OAuth and original Windows access remain unprobed.
export function parseBrcSourceCheck(value,now=Date.now()){
 if(!exact(value,["schema","source","check","checked_at","snapshot_age_seconds",
     "status","devices","verification"])||![1,2].includes(value.schema)||
    value.source!=="hermes_brc_validated_snapshot"||
    value.check!=="snapshot_validity_only"||
    !["online","partial","unavailable"].includes(value.status)||
    !Number.isSafeInteger(value.snapshot_age_seconds)||
    value.snapshot_age_seconds<0||value.snapshot_age_seconds>300||
    typeof value.checked_at!=="string")return null;
 const stamp=Date.parse(value.checked_at);
 if(!Number.isFinite(stamp)||Math.abs(now-stamp)>60000)return null;
 if(!exact(value.verification,["snapshot","relay","oauth","tools","git","onboarding","native_host"])||
    value.verification.snapshot!=="valid"||
    !["relay","oauth","tools","git"].every(key=>value.verification[key]==="not_probed")||
    value.verification.onboarding!=="disabled"||
    value.verification.native_host!==(value.schema===1?"disabled":"not_probed"))return null;
 if(value.schema===2){
  const age=Math.max(0,now-stamp)/1000;
  if(value.snapshot_age_seconds+age>300||!forkDevices(value.devices,value.status)||
    value.devices.some(d=>d.status==="online"&&d.last_seen_age_seconds+age>300))return null;
  return value;
 }
 if(value.snapshot_age_seconds+Math.max(0,now-stamp)/1000>300||
    !Array.isArray(value.devices)||value.devices.length!==3||
    value.devices.some((d,i)=>!exact(d,deviceFields)||
      d.name!==commanderDevices[i]||!states.has(d.status)||
      d.command_execution!=="not_verified"||!Number.isSafeInteger(d.last_seen_age_seconds)||
      d.last_seen_age_seconds<0||d.last_seen_age_seconds>86400||
      (d.status==="online"&&d.last_seen_age_seconds+Math.max(0,now-stamp)/1000>300)))return null;
 const online=value.devices.filter(d=>d.status==="online").length;
 if(value.status!==(online===3?"online":online?"partial":"unavailable"))return null;
 return value;
}
