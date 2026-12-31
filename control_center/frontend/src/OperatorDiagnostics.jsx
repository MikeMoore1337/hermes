import React,{useEffect,useState} from "react";

const names={systemd:"Службы",github:"GitHub Observe",h01:"H-01",ops:"Ops Watch",
 commander:"Commander",release:"Выпуск и откат",disk:"Диск Hermes"};
const freshness={missing:"Нет данных",future:"Время не подтверждено",stale:"Снимок устарел",fresh:"Актуально"};
const statuses={ok:"В норме",attention:"Есть отклонения",unknown:"Не подтверждено",partial:"Неполные данные",
 empty:"История пуста",active:"Есть инциденты",low:"Ниже резерва",error:"Ошибки",incomplete:"Не завершено",
 loss:"Потеря подключения",deviation:"Отклонение от плана",mismatch:"Версии расходятся"};
const phases={source_only:"Только исходники",prepared:"Переключение не завершено",staged:"Идёт подготовка",
 committed:"Переключение записано",restored:"Возврат записан",unknown:"Нет подтверждения"};
const skips={load_above_operating_limit:"по нагрузке",news_job_active:"занят сбор новостей",
 insufficient_memory_headroom:"мало памяти",insufficient_disk_headroom:"мало места",
 required_service_unavailable:"служба недоступна",network_guard_unverified:"нет подтверждения защиты",
 DAILY_CALL_LIMIT_REACHED:"дневной лимит",EVENT_ALREADY_HANDLED:"уже разобрано",
 EVENT_FAILED_NO_RETRY:"предыдущий разбор не удался",EVENT_RESERVED_UNCONFIRMED:"резерв без результата",
 EVENT_SKIPPED_NEWER:"выбран более новый эпизод",EVENT_HISTORY_INSUFFICIENT:"не хватает истории"};
const outcome={pass:"подтверждён",failed:"ошибка",skipped:"пропущен",reserved:"результат не подтверждён",unknown:"нет данных"};
const unknown="Неизвестно";
const yn=v=>v===true?"Да":v===false?"Нет":unknown;
const when=v=>v&&Number.isFinite(Date.parse(v))?new Date(v).toLocaleString("ru-RU",{
 day:"2-digit",month:"short",hour:"2-digit",minute:"2-digit",second:"2-digit",timeZone:"UTC"})+" UTC":unknown;
const expires=s=>s.freshness==="fresh"&&s.expires_at?Date.parse(s.expires_at):Infinity;
const expired=(s,now)=>expires(s)<=now;
const tag=(s,now)=>expired(s,now)?freshness.stale:freshness[s.freshness];

function Facts({rows}){
 return <dl>{rows.map(([key,value])=><div key={key}><dt>{key}</dt><dd>{value??unknown}</dd></div>)}</dl>;
}
function Check({name,label,src,now,children}){
 const live=src.freshness==="fresh"&&!expired(src,now);
 return <details>
  <summary>{name}<em>{live?label:tag(src,now)}</em></summary>
  {live?children:<p>{tag(src,now)}. Обновите сводку.</p>}
 </details>;
}
function Episode({item}){
 return <div className="oi-episode">
  <strong>{item.code} · {item.recovered_at?"Завершён":"Активен"}</strong>
  <Facts rows={[["Открытие",when(item.opened_at)],["Резерв H-01",yn(item.reserved)],
   ["Разбор",outcome[item.analysis]],["Квитанция открытия",when(item.acknowledged_at)],
   ["Восстановление",when(item.recovered_at)],["Квитанция восстановления",when(item.recovery_ack_at)]]}/>
 </div>;
}

function Summary({data}){
 const [now,setNow]=useState(Date.now);
 const {h01:h,ops:o,commander:c,release:r,github:g,disk:d}=data.sources;
 const entries=Object.entries(names);
 const progressExpired=r.progress_expires_at&&Date.parse(r.progress_expires_at)<=now;
 const deadline=Math.min(...entries.map(([key])=>expires(data.sources[key])).filter(t=>t>now),
  ...data.issues.map(expires).filter(t=>t>now),
  ...[r.progress_expires_at,r.pair_expires_at,r.restore_expires_at].map(t=>Date.parse(t)).filter(t=>t>now));
 useEffect(()=>{
  if(!Number.isFinite(deadline))return;
  // Expire the label locally. No new request or interval.
  const id=setTimeout(()=>setNow(Date.now()),Math.max(1,deadline-Date.now()+1));
  return()=>clearTimeout(id);
 },[deadline]);
 const pairExpired=expired(r,now)||progressExpired||(r.pair_freshness==="fresh"&&Date.parse(r.pair_expires_at)<=now);
 const restoreExpired=expired(r,now)||(r.restore_freshness==="fresh"&&Date.parse(r.restore_expires_at)<=now);
 const releaseExpired=pairExpired||restoreExpired;
 const anyExpired=releaseExpired||entries.some(([key])=>expired(data.sources[key],now));
 return <section className="oi-diag" aria-label="Самодиагностика">
  <header><h2>Самодиагностика</h2>
   <span>{when(data.checked_at)} · {anyExpired?"Данные устарели":`Актуально ${data.coverage.fresh} из ${data.coverage.total}`}</span>
  </header>
  {anyExpired&&<p role="status">Срок действия части сведений истёк. Обновите сводку.</p>}
  {data.status==="ok"&&!anyExpired&&<p>По проверенным данным вмешательство не требуется.</p>}
  {data.issues.map(i=>{
   const stale=expired(i,now)||(i.key==="release:rollback"&&restoreExpired)||
    (["release:versions","release:mismatch"].includes(i.key)&&pairExpired);
   return <div className={"oi-finding "+i.severity} key={i.key}>
    <div><b>{i.severity==="critical"?"Критично":"Проверить"} · {names[i.source]}</b>
     <strong>{stale?"Снимок устарел":i.reason}</strong>
     <small>{stale?"Обновить сводку.":i.action}</small>
    </div>
    <span>{when(i.observed_at)} · {stale?freshness.stale:freshness[i.freshness]} · {i.confirmed&&!stale?"Подтверждено":"Нет подтверждения"}</span>
   </div>;
  })}
  {data.truncated&&<p>Список сокращён. Показано {data.issues.length} из {data.total}.</p>}
  <div className="oi-checks">
   <Check name="H-01 за 24 часа" src={h} now={now}
    label={h.actual==null?"История пуста":`${h.actual} из ${h.expected} · полезных ${h.useful}`}>
    <Facts rows={[["Начало окна",when(h.window_start)],["Конец окна",when(h.window_end)],
     ["Полное покрытие",yn(h.complete)],["Ожидалось",h.expected],["Запуски",h.actual],
     ["Без событий",h.no_event],...Object.entries(h.skipped||{}).map(([k,v])=>["Пропуск · "+skips[k],v]),
     ["Ошибки",h.errors],["Эпизоды с ошибкой разбора",h.failed_episodes],["Полезные циклы",h.useful],["Нет подтверждения",h.unconfirmed],
     ["Последний полезный цикл",when(h.last_useful_cycle)]]}/>
   </Check>
   <Check name="Ops Watch" src={o} now={now} label={`Активных ${o.active} · завершено ${o.resolved}`}>
    <p>Открытые эпизоды и восстановления за сутки. Квитанция подтверждает запись о получении уведомления.</p>
    {!o.complete&&<p>История переходов неполная.</p>}
    {o.episodes_truncated&&<p>Список эпизодов сокращён.</p>}
    {o.episodes.map(e=><Episode key={e.opening??e.code} item={e}/>)}
   </Check>
   <Check name="Commander" src={c} now={now} label={c.plan?
    `${c.required_online} из ${c.required} · по плану отключено ${c.planned}`:"План не подтверждён"}>
    <Facts rows={[["План",c.plan],["Источник","Проверенный снимок BRC"],["Состояние",statuses[c.status]],
     ["Профили онлайн",c.plan?`${c.online} из ${c.total}`:unknown],["Действует до",when(c.expires_at)],
     ["Потеряны",c.lost?.join(", ")??unknown],["Отсутствуют",c.missing?.join(", ")??unknown],
     ["Вне плана",c.unexpected?.join(", ")??unknown]].filter(([,v])=>v!=="")}/>
   </Check>
   <details><summary>Выпуск и откат<em>{r.status==="incomplete"&&!progressExpired?phases[r.phase]:expired(r,now)||pairExpired||progressExpired?freshness.stale:phases[r.phase]}</em></summary>
    <Facts rows={[["Исходники",expired(r,now)?unknown:r.source_sha],
     ["Версия BRC",pairExpired?unknown:r.brc],["Версия WSS",pairExpired?unknown:r.wss],
     ["Проверка пары",when(r.pair_observed_at)],["Предыдущий выпуск доступен",expired(r,now)?unknown:yn(r.previous_available)],
     ["Восстановление проверено",restoreExpired?unknown:yn(r.restore_verified)],
     ["Свободно",expired(d,now)||d.free_bytes==null?unknown:(Math.floor(d.free_bytes*100/2**30)/100).toLocaleString("ru-RU",{maximumFractionDigits:2})+" ГиБ"],
     ["Резерв",d.reserve_bytes/2**30+" ГиБ"]]}/>
   </details>
  </div>
  <details className="oi-diag-coverage"><summary>Источники и время проверки</summary>
   <Facts rows={entries.map(([key,label])=>{const s=data.sources[key];return [label,
    [key==="release"&&releaseExpired?freshness.stale:tag(s,now),!expired(s,now)&&!(key==="release"&&releaseExpired)&&statuses[s.status],when(s.observed_at)].filter(Boolean).join(" · ")];})}/>
   {g.freshness==="fresh"&&!expired(g,now)&&<p>GitHub Observe · проверено запусков {g.inspected}.
    Канал PR — {g.pr==="failed"?"сбой":g.pr==="observed"?"есть наблюдение":"нет подтверждения"}.
    Комментарии — {g.comments?"есть наблюдение":"нет подтверждения"}.</p>}
  </details>
 </section>;
}

export default function OperatorDiagnostics({data}){
 if(!data)return null;
 if(data.schema!=="hermes-diagnostics-v1"||data.actions_enabled!==false||!data.coverage||
  !Array.isArray(data.issues)||data.issues.length>12||!data.issues.every(i=>i&&names[i.source]&&
   typeof i.reason==="string"&&typeof i.action==="string")||
  !Object.keys(names).every(k=>freshness[data.sources?.[k]?.freshness])||!Array.isArray(data.sources.ops.episodes)){
  return <p className="oi-notice" role="status">Не удалось проверить сводку. Журнал доступен ниже.</p>;
 }
 return <Summary key={data.checked_at} data={data}/>;
}
