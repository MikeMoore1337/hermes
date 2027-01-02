import HostApprovals from "./HostApprovals.jsx";
import React,{useCallback,useEffect,useMemo,useRef,useState} from "react";
import {Activity,ArrowUpRight,Check,CircleAlert,Clipboard,ExternalLink,FolderGit2,
  GitBranch,HardDrive,LockKeyhole,Monitor,RefreshCw,Search,Server,ShieldCheck,
  ShieldAlert,Workflow} from "lucide-react";
import {commanderPresence,commanderProjects,operationLabels,parseBrcObservation,
  parseBrcSourceCheck,personalSettingLabels,planHeader,projectSandboxRoot,reportHeader,snapshotHeader} from "./commander-model.js";
import "./commander.css";

// This is an Orbit 3.0 module, not a second standalone application.
// Snapshot requests stay read-only. Host decisions have their own owner-only API.
const projects=[
  ...commanderProjects.map(p=>({
    ...p,name:p.repo==="hermes"?"Hermes Agent":p.name,
    caption:p.repo==="hermes"?"Рабочее пространство Hermes":
      p.repo==="your-fitness-coach"?"Изолированный проект YFC":
      p.repo==="second-brain"?"Публичный sandbox; приватное хранилище закрыто":
      "Инструменты разработки в sandbox"
  }))
];
const errorText={
 not_loaded:"Нет проверенного снимка BRC.",
 auth:"Сессия Control Center не подтверждена. Войдите через GitHub и обновите страницу.",
 changed:"Данные изменились. Обновите снимок для повторного сравнения.",
 stale:"Нет свежего наблюдения BRC. Проверьте relay и обновление снимка.",
 invalid:"Источник вернул неподтверждённые данные. Статусы скрыты.",
 network:"Не удалось получить снимок BRC. Проверьте соединение и повторите запрос."
};
const labels={online:"ОНЛАЙН",offline:"ОФЛАЙН",paused:"ПРИОСТАНОВЛЕНО",stale:"УСТАРЕЛО"};
const stateLabel=value=>labels[value]||"НЕ ПРОВЕРЕНО";
const SOURCE_URL="/api/providers/hermes-brc/source-check";
const SNAPSHOT_URL="/api/providers/hermes-brc";
const issue="https://github.com/MikeMoore1337/hermes/issues/455";
const formatTime=value=>{
 const date=Date.parse(value||"");
 return Number.isFinite(date)?new Date(date).toLocaleString("ru-RU"):"Нет проверенного снимка";
};
function clientCheckRequest(project){
 if(project.deviceName)return [
  "Проверь подключение Hermes Commander к проекту "+project.name+".",
  "Используй только подключённый Hermes Agent MCP; ничего не изменяй.",
  "Вызови list_devices, list_workspaces и resolve_workspace для "+project.repo+".",
  "Убедись, что каталог находится в разрешённом sandbox, затем проверь его на устройстве "+project.deviceName+" через get_file_info и list_directory.",
  "Покажи только фактически проверенные результаты; Git и права записи не подтверждаются статусом online.",
  "Не обращайся к production-каталогам или приватным хранилищам и не меняй права."
 ].join("\n");
 return [
  "Проверь подключение Hermes Commander к проекту "+project.name+".",
  "Используй только подключённый Hermes Agent MCP; ничего не изменяй.",
  "1. Вызови list_devices, затем list_workspaces и resolve_workspace для "+project.repo+".",
  "2. Найди три разрешённых sandbox-устройства по именам из list_devices;",
  "   для каждого вызови list_directory и get_file_info для /workspace.",
  "3. На Windows sandbox проверь существующий каталог "+projectSandboxRoot(project),
  "   через get_file_info и list_directory (depth=1).",
  "4. Покажи PASS/FAIL/NOT_VERIFIED отдельно по устройствам,",
  "   проверенный root, branch и только фактически проверенные Git-данные.",
  "   Не заявляй права записи или успешность команд на основании статуса online.",
  "5. Не открывай оригинальные папки Windows, приватный vault,",
  "   не запускай процессы, не редактируй файлы и не меняй права.",
  "   Если MCP недоступен, честно сообщи об ошибке и предложи",
  "   восстановить существующее подключение без переподключения устройства."
 ].join("\n");
}
function Status({status}){
 return <span className={"oc-state oc-state-"+(status||"unknown")}>
  <i aria-hidden="true"/>{stateLabel(status)}</span>;
}
function SectionHead({number,title,sub,children}){
 return <div className="oc-section-head">
  <div><span className="orbit-section-code">{number}</span>
   <h2>{title}</h2>{sub&&<p>{sub}</p>}</div>{children}
 </div>;
}
function signalTime(age){
 if(age===null)return "Время последнего сигнала неизвестно";
 const hours=Math.floor(age/3600),minutes=Math.floor(age/60)%60;
 return "Последний сигнал "+(hours?hours+" ч ":"")+(minutes?minutes+" мин ":"")+age%60+" с назад";
}
function Deviations({presence}){
 if(!presence)return null;
 const {lost,missing,unexpected}=presence;
 if(!lost.length&&!missing.length&&!unexpected.length)return null;
 return <div id="brc-deviations" className="oc-deviations">
  {lost.map(row=><div key={row.name}>
   <CircleAlert size={20} aria-hidden="true"/><strong>Нет связи с обязательным профилем</strong>
   <b>{row.name}</b><span>{signalTime(row.last_seen_age_seconds)}</span>
  </div>)}
  {missing.length>0&&<div><CircleAlert size={20} aria-hidden="true"/>
   <strong>В снимке нет данных о профилях</strong><b>{missing.join(", ")}</b>
  </div>}
  {unexpected.length>0&&<div><CircleAlert size={20} aria-hidden="true"/>
   <strong>Состояние отличается от плана</strong><b>{unexpected.join(", ")}</b>
  </div>}
 </div>;
}
function requiredCount(presence){
 return presence?.plan&&presence.state!=="incomplete"
  ?presence.required_online+" из "+presence.required:"—";
}
function Summary({view,forkView,loading}){
 const {snapshot,primary,presence:p}=view??{};
 const reachable=snapshot?.workspaces.filter(w=>w.state==="reachable_not_git_verified").length;
 const health=!p?(loading?"Загрузка…":"Снимок недоступен"):
  p.state==="unknown"?"План не подтверждён":p.state==="incomplete"?"Неполные данные":"На связи";
 const planned=p?.planned??0;
 return <>
  <div className="oc-summary" role="group" aria-label="Сводка Hermes BRC">
   <div><span>ОБЯЗАТЕЛЬНЫЕ</span>
    <strong id="brc-required-count" className={p?.lost.length?"oc-loss":undefined}
     aria-describedby={p?.lost.length?"brc-deviations":undefined}>{requiredCount(p)}</strong>
    <small id="brc-health">{health}</small></div>
   <div><span>ВСЕ ПРОФИЛИ</span><strong id="brc-device-count">{p?p.online+"/"+p.total:"—"}</strong>
    <small>{!p?.total?"Нет данных":planned===1?"1 отключён по плану":
      planned?planned+" отключены по плану":"На связи"}</small></div>
   <div><span>{forkView?"УСТРОЙСТВА РЕЕСТРА":"ИЗОЛИРОВАННЫЕ СРЕДЫ"}</span>
    <strong id="brc-primary-count">{primary?primary.online+"/"+primary.total:"—"}</strong>
    <small>{primary?.total?"На связи":"Нет данных"}</small></div>
   <div><span>{forkView?"ПРОЕКТЫ В РЕЕСТРЕ":"ПРОЕКТЫ В SANDBOX"}</span>
    <strong id="brc-project-count">{snapshot?reachable+"/"+snapshot.workspaces.length:"—"}</strong>
    <small>{snapshot?"По данным снимка":"Нет данных"}</small></div>
  </div>
  <Deviations presence={p}/>
 </>;
}
function diagnosticText(p){
 const boundary=" Доступность инструментов и Git не проверены.";
 if(p.state==="ok")return "Все обязательные профили на связи."+boundary;
 if(p.state==="incomplete")return "Снимок неполный. Проверить все обязательные подключения не удалось."+boundary;
 if(p.state==="loss")return "Обязательные профили на связи — "+requiredCount(p)+"."+boundary;
 if(p.state==="deviation")return "Обязательные профили на связи. Есть отклонения от плана отключений."+boundary;
 return (p.online<p.total?"По снимку часть устройств недоступна. ":"")+"Состав обязательных профилей не подтверждён."+boundary;
}
// A manual check can race with a new publication. Never combine two rosters.
function matchesObservation(check,view,tag){
 if(!view||check.schema!==view.snapshot.schema||check.devices.length!==view.primary.total)return false;
 const {snapshot,presence}=view,report=check.presence;
 if(check.devices.some(d=>!snapshot.devices.some(row=>row.name===d.name&&row.status===d.status)))return false;
 if(!report)return !tag; // Older servers only verify the primary group.
 if(check.snapshot_tag!==tag)return false;
 // Compare at the server's check time, not the browser's receipt time.
 // Date.parse truncates sub-millisecond timestamps, Python rounds elapsed time up.
 const atCheck=commanderPresence(snapshot,presence.plan,Date.parse(check.checked_at))?.presence;
 if(!atCheck||Math.abs(atCheck.valid_for_ms-report.valid_for_ms)>1)return false;
 const sameNames=(a,b)=>a.length===b.length&&a.every(name=>b.includes(name));
 return ["plan","state","online","total","required_online","required","planned"].every(k=>report[k]===presence[k])&&
  sameNames(report.missing,presence.missing)&&sameNames(report.unexpected,presence.unexpected)&&
  report.lost.length===atCheck.lost.length&&report.lost.every(loss=>atCheck.lost.some(expected=>
   expected.name===loss.name&&expected.last_seen_age_seconds===loss.last_seen_age_seconds));
}
function sourceText(result,view,now){
 if(typeof result==="string")return result;
 const check=parseBrcSourceCheck(result,now);
 if(!check||!view)return "Результат проверки устарел. Обновите снимок.";
 const {primary,presence:p}=view;
 const group=primary.scope==="sandbox"?"Изолированные среды":"Устройства реестра";
 let scope=group+" онлайн "+primary.online+"/"+primary.total+".";
 if(check.presence){
  scope+=" Все профили "+p.online+"/"+p.total+".";
  scope+=p.state==="unknown"?" План не подтверждён.":p.state==="incomplete"?" Неполные данные.":
   " Обязательные на связи — "+requiredCount(p)+".";
 }
 return "Снимок проверен "+formatTime(check.checked_at)+". "+scope+" Relay, OAuth, MCP, Git и права ОС не проверялись.";
}
function PersonalActivity({devices,now}){
 return <section className="oc-panel oc-personal-activity" aria-labelledby="brc-personal-title">
  <div className="oc-section-head"><h2 id="brc-personal-title">Операции и настройки</h2></div>
  {devices.map(device=>{
   const stamp=device.worker_settings_observed_at_ms;
   const fresh=stamp!==null&&now-stamp<=300000;
   const settings=device.settings.filter(setting=>fresh||!setting.applies_after_reconnect);
   return <details key={device.name}>
    <summary>{device.name}</summary>
    <h3>Лимиты</h3>
    {fresh&&<p>Настройки агента получены <time dateTime={new Date(stamp).toISOString()}>
     {new Date(stamp).toLocaleString("ru-RU")}</time></p>}
    {settings.length>0&&<dl>{settings.map(setting=><div key={setting.key}>
     <dt>{personalSettingLabels[setting.key]}</dt>
     <dd>Сохранено {setting.configured_value} · Действует {setting.active_value??"—"}
      {setting.applies_after_reconnect&&setting.active_value!==null&&setting.active_value!==setting.configured_value
       ? " · Применится после переподключения" : ""}</dd>
    </div>)}</dl>}
    {!fresh&&<p>Свежих настроек агента нет. Получите их через <code>get_config</code>.</p>}
    <h3>Последние восстановимые операции</h3>
    {device.operations?.length ? <ul>{device.operations.map((operation,i)=><li key={i}>
      <code>{operation.tool??"Вызов"}</code>
      <span>{operationLabels[operation.state]}</span>
      <time dateTime={new Date(operation.updated_at_ms).toISOString()}>
       {new Date(operation.updated_at_ms).toLocaleString("ru-RU")}</time>
     </li>)}</ul> : <p>{device.operations===null?"Журнал недоступен":"За последние сутки операций нет."}</p>}
   </details>;
  })}
 </section>;
}
export default function HermesCommander(){
 const [selected,setSelected]=useState("hermes");
 const [query,setQuery]=useState("");
 const [observation,setObservation]=useState(null);
 const [forkSeen,setForkSeen]=useState(false);
 const [fault,setFault]=useState("not_loaded");
 const [busy,setBusy]=useState(true);
 const [sourceBusy,setSourceBusy]=useState(false);
 const [sourceResult,setSourceResult]=useState("Проверка источника не выполнялась");
 const [clientStatus,setClientStatus]=useState("Выберите проект для проверки в своём MCP-клиенте.");
 const [copied,setCopied]=useState("");
 const [refreshEpoch,setRefreshEpoch]=useState(0);
 const [now,setNow]=useState(Date.now());
 const codeRef=useRef(null);
 const sourceRequest=useRef(null);
 const view=useMemo(()=>observation?commanderPresence(observation.snapshot,observation.plan,now):null,[observation,now]);
 const live=view?.snapshot;
 const forkView=live?view.primary.scope==="registry":forkSeen;
 // Expire the rendered claim even if the next network refresh is still pending.
 useEffect(()=>{
  if(!view||document.hidden)return;
  let deadline=now+view.presence.valid_for_ms;
  if(sourceResult.presence){
   const expiry=Date.parse(sourceResult.checked_at)+sourceResult.presence.valid_for_ms;
   if(expiry>=now)deadline=Math.min(deadline,expiry);
  }
  const remaining=deadline-Date.now()+1;
  const delay=view.presence.lost.length?Math.min(1000,remaining):remaining;
  const timer=setTimeout(()=>setNow(Date.now()),Math.max(1,delay));
  return()=>clearTimeout(timer);
 },[view,sourceResult,now]);
 const choices=useMemo(()=>{
  if(forkView)return (live?.workspaces??[]).map(w=>({
   repo:w.name,name:w.name,branch:w.branch,root:w.root,deviceName:w.device_name,
   caption:"Рабочий каталог из реестра"
  }));
  // A legacy v1 producer only observed the projects in its own catalog.
  return live?projects.filter(p=>live.workspaces.some(w=>w.name===p.repo)):projects;
 },[live,forkView]);
 const current=choices.find(p=>p.repo===selected)||choices[0]||
   {repo:"",name:"Нет доступных проектов",branch:"—",caption:"Нет данных о рабочих каталогах"};
 const shown=useMemo(()=>choices.filter(p=>
   (p.name+" "+p.repo+" "+p.branch).toLocaleLowerCase("ru")
    .includes(query.trim().toLocaleLowerCase("ru"))),[choices,query]);
 const refresh=useCallback(()=>setRefreshEpoch(n=>n+1),[]);

 useEffect(()=>{
  const tick=()=>{setNow(Date.now());if(!document.hidden)refresh();};
  const timer=setInterval(tick,60000);
  const visible=()=>{if(!document.hidden)tick();};
  document.addEventListener("visibilitychange",visible);
  return()=>{clearInterval(timer);document.removeEventListener("visibilitychange",visible);};
 },[refresh]);
 useEffect(()=>{
  let active=true;
  const controller=new AbortController();
  const timeout=setTimeout(()=>controller.abort(),8000);
  setBusy(true);
  setSourceBusy(false);
  setSourceResult("Проверка источника не выполнялась");
  (async()=>{
   try{
    const response=await fetch(SNAPSHOT_URL,{
      credentials:"same-origin",cache:"no-store",signal:controller.signal
    });
    if(response.status===401)throw Error("auth");
    if(response.status===503)throw Error("stale");
    if(!response.ok)throw Error("network");
    let data;
    try{data=await response.json();}catch(_){throw Error("invalid");}
    const received=Date.now();
    const verified=parseBrcObservation(data,received);
    if(!verified)throw Error("invalid");
    if(active){
     setObservation({snapshot:verified,plan:response.headers.get(planHeader),
      tag:response.headers.get(snapshotHeader)});
     setForkSeen(verified.schema===2);setFault("");setNow(received);
    }
   }catch(error){
    if(active){setObservation(null);
      setFault(Object.hasOwn(errorText,error.message)?error.message:"network");}
   }finally{clearTimeout(timeout);if(active)setBusy(false);}
  })();
  return()=>{
   active=false;clearTimeout(timeout);controller.abort();
   sourceRequest.current?.abort();sourceRequest.current=null;
  };
 },[refreshEpoch]);

 const personal=live?.personal_devices??[];
 const nativeRead=live?.native_devices??[];
 const devices=view?.devices??[];
 const deviceState=live?.schema===2?live.devices.find(d=>d.name===current.deviceName)?.status:live?.devices[0]?.status;
 const selectedState=live?deviceState:undefined;
 const loading=busy&&!observation&&fault==="not_loaded";
 const diagnostic=loading?"Получаем снимок BRC…":view?diagnosticText(view.presence):errorText[fault]||errorText.stale;

 const checkSource=async()=>{
  if(sourceBusy||busy)return;
  setSourceBusy(true);
  setSourceResult("Проверяется сохранённый снимок. Команды на устройства не выполняются.");
  const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),8000);
  sourceRequest.current=controller;
  try{
   const response=await fetch(SOURCE_URL,{
    credentials:"same-origin",cache:"no-store",signal:controller.signal,headers:{[reportHeader]:"1"}
   });
   if(response.status===401)throw Error("auth");
   if(response.status===503)throw Error("stale");
   if(!response.ok)throw Error("network");
   let value;
   try{value=await response.json();}catch(_){throw Error("invalid");}
   const received=Date.now(),checked=parseBrcSourceCheck(value,received);
   if(!checked)throw Error("invalid");
   if(sourceRequest.current!==controller)return;
   setNow(received);
   if(!matchesObservation(checked,view,observation?.tag)){
    setObservation(null);setFault("changed");setSourceResult(errorText.changed);
   }else setSourceResult(checked);
  }catch(error){
   if(sourceRequest.current!==controller)return;
   const messages={auth:"Требуется авторизация через GitHub.",stale:"Снимок недоступен или устарел.",
    invalid:"Некорректный ответ источника."};
   if(Object.hasOwn(messages,error.message)){
    setObservation(null);setFault(error.message);setSourceResult(messages[error.message]);
   }else setSourceResult("Не удалось проверить снимок. Повторите запрос после восстановления связи.");
  }finally{
   clearTimeout(timeout);
   if(sourceRequest.current===controller){sourceRequest.current=null;setSourceBusy(false);}
  }
 };
 const copyPath=async()=>{
  try{
   if(!navigator.clipboard?.writeText)throw Error("clipboard_unavailable");
   await navigator.clipboard.writeText(projectSandboxRoot(current));
   setCopied("Скопировано");
  }catch(_){
   if(codeRef.current){
    const selection=window.getSelection(),range=document.createRange();
    selection?.removeAllRanges();range.selectNodeContents(codeRef.current);selection?.addRange(range);
   }
   setCopied("Путь выделен");
  }
 };
 const copyClientCheck=async()=>{
  try{
   if(!navigator.clipboard?.writeText)throw Error("clipboard_unavailable");
   await navigator.clipboard.writeText(clientCheckRequest(current));
   setClientStatus("Запрос скопирован. Вставьте его в ChatGPT или Codex с подключённым Hermes Agent.");
  }catch(_){
   setClientStatus("Копирование недоступно в браузере. Используйте подключённый Hermes Agent для проверки выбранного проекта.");
  }
 };

 return <section className="oc-page" aria-labelledby="brc-title">
  <header className="oc-intro">
   <div><span className="orbit-section-code">HERMES COMMANDER / WORKSPACE CONTROL</span>
    <h1 id="brc-title">Рабочие пространства</h1>
    <p>Данные из снимка BRC. Доступность инструментов MCP, Git и права ОС не проверены.</p>
   </div>
   <div className="oc-intro-symbol" aria-hidden="true">
    <img src="/orbit-brand.svg" width="72" height="72" alt=""/>
    <div><strong>HERMES / BRC</strong><span>НАБЛЮДЕНИЕ · ТОЛЬКО ЧТЕНИЕ</span></div>
   </div>
  </header>
  <Summary view={view} forkView={forkView} loading={loading}/>
  <HostApprovals/>
  <div className="oc-actions">
   <div><span id="brc-time">{live?"Снимок BRC · "+formatTime(live.observed_at):
    loading?"Получаем снимок BRC…":"Нет проверенного снимка"} · Только чтение</span></div>
   <div><button id="brc-refresh" type="button" className="oc-action" onClick={refresh} disabled={busy}>
     <RefreshCw size={15} className={busy?"spin":""} aria-hidden="true"/>{busy?"Обновление…":"Обновить снимок"}</button>
    <button id="brc-check-source" type="button" className="oc-action" onClick={checkSource} disabled={sourceBusy||busy}>
     <ShieldCheck size={15} aria-hidden="true"/>{sourceBusy?"Проверка…":"Проверить источник"}</button>
   </div>
  </div>
  {!live&&!loading&&<div id="brc-error" className="oc-error" role="alert">
    <ShieldAlert size={19} aria-hidden="true"/>{errorText[fault]||errorText.stale}
  </div>}
  <div className="oc-workgrid">
   <section className="oc-panel oc-project-panel" aria-labelledby="oc-project-title">
    <SectionHead number="01 / КОНТЕКСТ" title="Проекты" sub={live?.schema===2?"Каталоги из реестра. Переключение не выдаёт прав.":"Разрешённые sandbox-каталоги. Переключение не выдаёт прав."}/>
    <label className="oc-search"><Search size={17} aria-hidden="true"/>
      <span className="sr-only">Поиск проекта</span>
      <input type="search" value={query} onChange={e=>setQuery(e.target.value)}
       placeholder="Найти проект…" autoComplete="off"/></label>
    <div id="brc-projects" className="oc-projects" role="group" aria-label="Рабочие пространства">
     {shown.map(p=><button type="button" key={p.repo} data-project={p.repo}
      aria-pressed={p.repo===current.repo} className={"oc-project"+(p.repo===current.repo?" selected":"")}
      onClick={()=>{setSelected(p.repo);setCopied("");setClientStatus("Выберите проект для проверки в своём MCP-клиенте.");}}>
      <span className="oc-project-mark"><FolderGit2 size={20} aria-hidden="true"/></span>
      <span><strong>{p.name}</strong><small>{p.branch} · Git не проверен</small></span>
      <ArrowUpRight size={14} aria-hidden="true"/></button>)}
     {!shown.length&&<p className="oc-empty">{forkView&&!choices.length?"Нет доступных проектов":"Проекты по запросу не найдены."}</p>}
    </div>
    <div className="oc-panel-foot"><GitBranch size={16} aria-hidden="true"/>
     Известный путь не подтверждает Git HEAD, чистоту репозитория или право записи.</div>
   </section>
   <section className="oc-panel oc-context-panel" aria-labelledby="brc-selected-name">
    <div className="oc-context-head"><div><span className="orbit-section-code">02 / ВЫБРАННЫЙ КОНТЕКСТ</span>
      <h2 id="brc-selected-name">{current.name}</h2><p>{current.caption}</p></div>
      <span id="brc-selected-state" className={"oc-state oc-state-"+(selectedState||"unknown")}>{stateLabel(selectedState)}</span>
    </div>
    <div className="oc-path-title"><FolderGit2 size={18} aria-hidden="true"/> {forkView?"КАТАЛОГ ИЗ РЕЕСТРА":"РАЗРЕШЁННЫЙ ПУТЬ В SANDBOX"}</div>
    <div className="oc-path"><code id="brc-path" ref={codeRef}>{projectSandboxRoot(current)}</code>
     <button id="brc-copy" type="button" onClick={copyPath} disabled={!current.repo} aria-label="Скопировать путь sandbox">
       {copied==="Скопировано"?<Check size={18}/>:<Clipboard size={18}/>}
       <span>{copied||"Копировать"}</span></button></div>
    <div className="oc-context-facts brc-facts">
     <div><span>{forkView?"УСТРОЙСТВО":"ИЗОЛИРОВАННАЯ СРЕДА"}</span><strong>{forkView?(current.deviceName||"Неизвестно"):"Windows sandbox"}</strong></div>
     <div><span>ВЕТКА (КОНТРАКТ)</span><strong id="brc-branch">{current.branch}</strong></div>
     <div><span>GIT HEAD / CLEAN</span><strong className="oc-unverified">Не проверено</strong></div>
     <div><span>ВЫПОЛНЕНИЕ КОМАНД</span><strong className="oc-unverified">Не подтверждено</strong></div>
    </div>
    <div className="oc-check-guide">
     <div><Workflow size={21} aria-hidden="true"/><div><strong>Безопасный маршрут проверки</strong>
      <p>{forkView?"Подготовьте запрос для подключённого ChatGPT/Codex. Браузер не обращается к устройствам.":"Подготовьте запрос для подключённого ChatGPT/Codex. Он ничего не запускает из браузера и не открывает Windows-хост."}</p></div></div>
     <button id="brc-client-check" type="button" className="oc-primary" onClick={copyClientCheck} disabled={!current.repo}>
       <Clipboard size={16} aria-hidden="true"/> Скопировать запрос проверки</button>
     <p id="brc-client-check-status" role="status" aria-live="polite">{clientStatus}</p>
    </div>
   </section>
  </div>
  <div className="oc-bottomgrid">
   <section className="oc-panel" aria-labelledby="oc-device-title">
    <SectionHead number="03 / ПРИСУТСТВИЕ" title="Устройства">
      <span id="brc-devices-label" className="oc-section-info">{view?view.presence.online+"/"+view.presence.total+" на связи":"Нет данных"}</span>
    </SectionHead>
    <ul id="brc-devices" className="oc-devices" aria-label="Статусы устройств">
     {!live?<li className="oc-empty">Свежие данные устройств недоступны</li>:
      !devices.length?<li className="oc-empty">В снимке нет устройств</li>:
      devices.map((d,i)=>{
       const Icon=(live.schema===1&&i===0)||d.name==="H454 Windows personal Commander"||
         (d.configured_access==="read_only"&&d.name.includes("Windows"))?Monitor:Server;
       const expected=d.expected==="online"?"Обязательный профиль":
        d.expected==="paused"?"По плану приостановлен":d.expected==="offline"?"По плану отключён":null;
       return <li key={d.name}><span className="oc-device-icon"><Icon size={18} aria-hidden="true"/></span>
        <div><strong>{d.name}</strong>{expected&&<small>{expected}</small>}
         <small>{d.signalAge===null?"Время последнего сигнала неизвестно":"Последний сигнал: ~"+d.signalAge+" с назад (по снимку)"}</small>
         {Object.hasOwn(d,"agent_version")&&<small>Версия агента: {d.agent_version??"Нет данных"}</small>}
         {d.configured_access==="read_only"&&<small>Профиль: только чтение · права ОС не проверены</small>}</div>
        <Status status={d.status}/></li>;
      })}
    </ul>
   </section>
   <section className="oc-panel oc-access-panel" aria-labelledby="oc-access-title">
    <SectionHead number="04 / ГРАНИЦЫ" title="Полномочия"/>
    <div className="oc-access-list">
     <div><span><Activity size={16} aria-hidden="true"/> Чтение статусов</span><strong id="brc-read-access">{live?"Разрешено":"Не проверено"}</strong></div>
     <div><span><LockKeyhole size={16} aria-hidden="true"/> Выполнение команд</span><strong className="oc-unverified">Не проверено</strong></div>
     <div><span><HardDrive size={16} aria-hidden="true"/> {nativeRead.length?"Native READ":forkView?"Доступ к хосту":"Оригинальный Windows"}</span><strong className={forkView||nativeRead.length?"oc-unverified":"oc-denied"}>{nativeRead.length?"Права не проверены":forkView?"Не проверено":"Закрыт"}</strong></div>
     <div><span><ShieldCheck size={16} aria-hidden="true"/> Новые проекты</span><strong className="oc-unverified">Не допущено</strong></div>
    </div>
    <p id="brc-diagnostic" className="oc-diagnostic" role="status">{diagnostic}</p>
    <p id="brc-source-result" className="oc-diagnostic" role="status">{sourceText(sourceResult,view,now)}</p>
   </section>
  </div>
  {personal.length>0&&<PersonalActivity devices={personal} now={now}/>}
  <footer className="oc-footer">
   <span>Online не подтверждает выполнение команд или права на файловую систему.</span>
   <div><a href={issue} target="_blank" rel="noopener noreferrer">Контракт BRC <ExternalLink size={14}/></a>
    <a href="/desktop-commander-archive">Архив Desktop Commander <ArrowUpRight size={14}/></a></div>
  </footer>
 </section>;
}
