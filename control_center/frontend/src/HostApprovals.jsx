import React,{useEffect,useRef,useState} from "react";

const url="/api/host-approvals";
const options={cache:"no-store",credentials:"same-origin",redirect:"error",mode:"same-origin"};
const actionName=value=>({process_run:"Операция с процессом",file_edit:"Изменение файла"})[value]??value;
const resultName=value=>({approve:"Разрешено",deny:"Отклонено",expired:"Срок истёк"})[value]??value;
const stamp=seconds=>new Date(seconds*1000).toLocaleString("ru-RU");
const visible=value=>typeof value==="string"&&value.length>0&&
 !/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/u.test(value);

function identity(row){
 return typeof row?.id==="string"&&/^[a-f0-9]{32}$/.test(row.id)&&
  [row.digest,row.payload_sha256].every(value=>typeof value==="string"&&/^[a-f0-9]{64}$/.test(value));
}

function Identity({row,title}){
 return <details>
  <summary>{title}</summary>
  <dl>
   <dt>ID запроса</dt><dd>{row.id}</dd>
   <dt>SHA-256 запроса</dt><dd>{row.digest}</dd>
   <dt>SHA-256 данных</dt><dd>{row.payload_sha256}</dd>
  </dl>
 </details>;
}

function valid(data){
 return typeof data?.fresh==="boolean"&&Array.isArray(data.pending)&&Array.isArray(data.history)&&
  data.pending.every(p=>identity(p)&&Number.isSafeInteger(p.expires_at)&&
   [p.action,p.device,p.project,p.description].every(visible)&&(p.relative===""||visible(p.relative)))&&
  new Set(data.pending.map(p=>p.id)).size===data.pending.length&&
  data.history.every(h=>identity(h)&&visible(h.action)&&["approve","deny","expired"].includes(h.result)&&Number.isSafeInteger(h.at));
}

function Review(){
 const [data,setData]=useState(null);
 const [message,setMessage]=useState("");
 const [now,setNow]=useState(Date.now);
 const [busy,setBusy]=useState(false);
 const lock=useRef(false);
 const controller=useRef(null);

 async function request(item,decision,poll=false){
  if(lock.current)return;
  lock.current=true;
  const abort=new AbortController();
  controller.current=abort;
  const timer=setTimeout(()=>abort.abort(),12000);
  const init={...options,signal:abort.signal};
  if(!poll){
   setBusy(true);
   setData(null);
   setMessage("");
  }
  let receipt="";
  try{
   if(item){
    if(!data.fresh||Date.now()>=item.expires_at*1000){
     setMessage("Срок истёк. Обновите список.");
     return;
    }
    const response=await fetch(url,{...init,method:"POST",
     headers:{"Content-Type":"application/json","X-Hermes-Approval-Intent":"owner-interactive"},
     body:JSON.stringify({id:item.id,digest:item.digest,decision})});
    if(!response.ok||(await response.json()).ok!==true)throw Error();
    receipt=decision==="approve"?"Решение записано. Выполнение не проверено.":"Запрос отклонён.";
    setMessage(receipt);
   }
   const response=await fetch(url,init);
   if(!response.ok)throw Error();
   const snapshot=await response.json();
   if(!valid(snapshot))throw Error();
   setNow(Date.now());
   setData(snapshot);
  }catch{
   setData(null);
   setMessage(item&&!receipt?"Решение не подтверждено. Проверьте журнал перед повторной попыткой.":
    (receipt?receipt+" ":"")+"Список недоступен. Проверьте вход и обновите список.");
  }finally{
   clearTimeout(timer);
   setBusy(false);
   lock.current=false;
  }
 }

 useEffect(()=>{
  const interval=setInterval(()=>setNow(Date.now()),1000);
  return ()=>{clearInterval(interval);controller.current?.abort();};
 },[]);

 useEffect(()=>{
  if(!data?.fresh||data.pending.length)return;
  const timer=setInterval(()=>{
   if(document.visibilityState==="visible")request(null,null,true);
  },3000);
  return ()=>clearInterval(timer);
 },[data]);

 return <div>
  <button type="button" className="oc-action" disabled={busy} onClick={()=>request()}>
   {busy?"Проверяем…":"Проверить запросы"}
  </button>
  <p role="status">{message}</p>
  {data&&!data.fresh&&<p>Перед решением <a href="/auth/github/start">войдите через GitHub повторно</a>. Вернитесь в Commander и проверьте запросы.</p>}
  {data&&!data.pending.length&&<p>Нет запросов на подтверждение.{data.fresh?" Проверяем каждые 3 с.":""}</p>}
  {data?.pending.map(item=>{
   const remaining=Math.ceil((item.expires_at*1000-now)/1000);
   return <article key={item.id}>
    <h3>{actionName(item.action)}</h3>
    <dl>
     <dt>Устройство</dt><dd>{item.device}</dd>
     <dt>Проект</dt><dd>{item.project}</dd>
     {item.relative&&<><dt>Путь</dt><dd>{item.relative}</dd></>}
     <dt>Операция</dt><dd>{item.description}</dd>
    </dl>
    <Identity row={item} title="ID и контрольные суммы"/>
    <p>{remaining>0?"До истечения запроса "+remaining+" с":"Запрос истёк"}</p>
    {remaining>0&&data.fresh&&<div className="oc-decisions">
     <button type="button" className="oc-action" onClick={()=>request(item,"deny")}>Отклонить</button>
     <button type="button" className="oc-primary" onClick={()=>request(item,"approve")}>Разрешить один раз</button>
    </div>}
   </article>;
  })}
  {data&&<><h3>Журнал решений</h3>
   {data.history.length?<ol>{data.history.map(h=><li key={h.id}>
    <Identity row={h} title={stamp(h.at)+" · "+actionName(h.action)+" · "+resultName(h.result)}/>
   </li>)}</ol>:<p>Решений пока нет.</p>}
  </>}
 </div>;
}

export default function HostApprovals(){
 const [open,setOpen]=useState(false);
 return <details className="oc-panel oc-approvals" onToggle={event=>setOpen(event.currentTarget.open)}>
  <summary>Подтверждение операций HC-2 и HC-4</summary>
  {open&&<Review/>}
 </details>;
}
