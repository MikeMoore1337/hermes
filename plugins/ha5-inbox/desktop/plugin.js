// HA-5.2 v1. Only the lab intercepts this reserved origin. Never follow a URL in a snapshot.
import {host, useValue, ROUTES_AREA, SIDEBAR_NAV_AREA} from '@hermes/plugin-sdk'
import {createElement as h, useEffect, useRef, useState} from 'react'

const DETAILS = 'https://panel.invalid/#inbox'
const VERSION = '1.0.0'
const styles = `
.ha5-inbox{height:100%;overflow:auto;container-type:inline-size;color:#f1f5fa;font:16px/1.45 "Segoe UI",sans-serif}
.ha5-inbox *{box-sizing:border-box}
.ha5-inbox article{margin:24px auto;max-width:min(510px,calc(100% - 32px));background:#171f2c;border:1px solid #334053;border-radius:16px;padding:20px;overflow-wrap:anywhere}
.ha5-inbox .meta,.ha5-inbox footer{display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap}
.ha5-inbox .meta{font-variant-numeric:tabular-nums;color:#afbed1;font-size:14px}
.ha5-inbox h2{display:flex;align-items:center;gap:10px;font-weight:650;font-size:21px;letter-spacing:-.35px;margin:12px 0 7px;line-height:1.25}
.ha5-inbox svg{width:22px;height:22px;flex:none;stroke:currentColor;fill:none;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}
.ha5-inbox p{margin:0}
.ha5-inbox .step{color:#bccbde;margin:5px 0 18px;font-size:15px}
.ha5-inbox footer{border-top:1px solid #303d50;padding-top:12px;gap:4px}
.ha5-inbox :is(button,a){color:#f2f6ff;background:#26344a;border:1px solid #435570;font:600 15px "Segoe UI",sans-serif;cursor:pointer;border-radius:9px;min-height:44px;padding:8px 13px;display:flex;align-items:center;gap:8px;white-space:normal;text-decoration:none}
.ha5-inbox footer svg{width:18px;height:18px}
.ha5-inbox a{color:#90bdff;background:transparent;border-color:transparent;padding-inline:5px}
.ha5-inbox :is(button,a):focus-visible{outline:3px solid #89bcff;outline-offset:3px}
.ha5-inbox :is(button:enabled,a):hover{background:#364968}
.ha5-inbox button[aria-disabled=true]{opacity:.68;cursor:wait}
@container(max-width:500px){.ha5-inbox article{padding:16px;max-width:calc(100% - 20px)}.ha5-inbox h2{font-size:20px}}
@container(max-width:365px){.ha5-inbox :is(button,a){width:100%;justify-content:center}}
`
const icons = {
  ok:'M22 11v1a10 10 0 1 1-6-9 M22 4 12 14l-3-3',
  warn:'M12 3 2 21h20L12 3Z M12 10v4 M12 17v.1',
  wait:'M21 12a9 9 0 1 1-9-9 M12 7v5l3 2',
  error:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0 M9 9l6 6m0-6-6 6',
  refresh:'M21 4v6h-6 M3 20v-6h6 M4 8a9 9 0 0 1 16 1 M20 16a9 9 0 0 1-16-1',
  open:'M15 3h6v6 M21 3 10 14 M17 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V9a2 2 0 0 1 2-2h6'
}
const icon = name => h('svg', {'aria-hidden':true,viewBox:'0 0 24 24'}, h('path',{d:icons[name]}))
const clock = value => new Intl.DateTimeFormat('ru-RU', {
  timeZone:'Europe/Moscow',hour:'2-digit',minute:'2-digit'
}).format(new Date(value))

// The backend owns health and freshness. A failed refresh never leaves an old green card.
function present(data) {
  const {status, coverage, checked_at, issues, recovered_at} = data
  if (data.schema !== 'hermes-diagnostics-v1' || !['attention','ok'].includes(status)
      || !Number.isInteger(coverage.total) || !Number.isInteger(coverage.fresh)
      || coverage.total < 1 || coverage.fresh < 0 || coverage.fresh > coverage.total
      || !Array.isArray(issues) || (status === 'attention') !== Boolean(issues.length)
      || issues.some(i => typeof i.reason !== 'string' || typeof i.action !== 'string')) {
    throw Error('unavailable')
  }
  const checked = Date.parse(checked_at)
  const {sources} = data
  const release = sources.release
  const deadlines = [checked + 60000]
  for (const fact of [...Object.values(sources),...issues]) {
    if (fact.freshness === 'fresh' && fact.expires_at) deadlines.push(Date.parse(fact.expires_at))
  }
  if (release.pair_freshness === 'fresh' && release.pair_expires_at) {
    deadlines.push(Date.parse(release.pair_expires_at))
  }
  if (release.progress_expires_at) deadlines.push(Date.parse(release.progress_expires_at))
  const until = Math.min(...deadlines)
  const now = Date.now()
  if (!(checked <= now && now < until)) throw Error('expired')
  const time = 'Проверено в ' + clock(checked_at) + ' МСК'
  const facts = 'Свежие данные ' + coverage.fresh + ' из ' + coverage.total
  if (status === 'ok') {
    return {until,sign:'ok',color:'#5ee1b3',time,facts,
      title:recovered_at ? 'Работа восстановлена' : 'Всё в порядке',
      lines:[[recovered_at ? 'В ' + clock(recovered_at) + ' Ops Watch зафиксировал восстановление.'
                           : 'Открытых инцидентов нет.',
              recovered_at ? 'Открытых инцидентов нет. Действий не требуется.' : 'Действий не требуется.']]}
  }
  const incomplete = issues.every(i => !i.confirmed)
  return {until,sign:'warn',color:incomplete ? '#ffcf80' : '#ffb676',time,facts,
    title:incomplete ? 'Данные неполные' : 'Нужно вмешательство',
    lines:issues.map(i => [i.reason + (i.confirmed ? '' : ' · ' + i.label), i.action])}
}

const loading = {sign:'wait',color:'#89baff',time:'Идёт проверка',facts:'Время пока неизвестно',
  title:'Получаем сводку',lines:[['Ждём ответ от Gateway.','Можно вернуться в чат или открыть «Входящие».']]}
const unavailable = {sign:'error',color:'#ff978f',facts:'Данные устарели',title:'Сводка недоступна',
  lines:[['Текущее состояние неизвестно.','Обновите сводку или откройте «Входящие».']]}

function Card({ctx,connected}) {
  const [view,setView] = useState(loading)
  const pending = useRef(false)
  const epoch = useRef(0)
  const last = useRef('Время проверки неизвестно')
  async function openInbox(event) {
    // Desktop denies new windows. The SDK also opens the Webapp tab, so cancel the link first.
    event.preventDefault()
    if (!await ctx.os.openExternal(DETAILS)) {
      host.notify({kind:'error',message:'Не удалось открыть «Входящие».'})
    }
  }
  async function refresh() {
    if (pending.current || document.hidden) return
    const request = epoch.current
    pending.current = true
    setView(loading)
    try {
      if (!connected) throw Error('offline')
      const next = present(await ctx.rest('/summary?revision=' + VERSION, {timeoutMs:8000}))
      if (request === epoch.current && !document.hidden) {
        last.current = next.time.replace('Проверено','Последняя проверка')
        setView(next)
      }
    } catch {
      if (request === epoch.current) setView({...unavailable,time:last.current,
        title:connected ? 'Сводка недоступна' : 'Gateway недоступен'})
    } finally {
      pending.current = false
    }
  }
  useEffect(() => {
    // Defer one task so React's development mount/unmount cycle cannot issue two reads.
    const start = setTimeout(refresh,0)
    // One expiry, no timer-driven reads. A new read requires a user gesture or remount.
    const hide = () => {
      if (document.hidden) {
        epoch.current++
        setView({...unavailable,time:last.current})
      }
    }
    document.addEventListener('visibilitychange',hide)
    return () => {
      clearTimeout(start)
      epoch.current++
      document.removeEventListener('visibilitychange',hide)
    }
  },[])
  useEffect(() => {
    if (view === loading || view.sign === 'error') return
    const id = setTimeout(() => setView({...unavailable,time:last.current}),Math.max(0,view.until-Date.now()))
    return () => clearTimeout(id)
  },[view])
  return h('div',{className:'ha5-inbox',lang:'ru'},
    h('style',null,styles),
    h('article',{'aria-label':'Control Center · Сводка','data-version':VERSION},
      h('div',{'aria-live':'polite','aria-busy':view === loading},
        h('div',{className:'meta'},h('span',null,view.time),h('span',null,view.facts)),
        h('h2',{style:{color:view.color}},icon(view.sign),view.title),
        ...view.lines.map(([reason,step],i) => h('div',{key:i},h('p',null,reason),h('p',{className:'step'},step)))),
      h('footer',null,
        h('button',{type:'button',onClick:refresh,'aria-disabled':view === loading},
          icon('refresh'),view === loading ? 'Обновляем' : 'Обновить'),
        h('a',{href:DETAILS,target:'_blank',rel:'noopener noreferrer',onClick:openInbox},
          'Во «Входящие»',icon('open')))))
}

function Summary({ctx}) {
  const profile = useValue(host.state.profile)
  const gateway = useValue(host.state.gatewayProfile)
  const state = useValue(host.state.gateway)
  const connected = state === 'open' && profile === gateway
  return h(Card,{ctx,connected,key:JSON.stringify([profile,gateway,connected])})
}

export default {
  id:'ha5-inbox', defaultEnabled:true,
  register(ctx) {
    const path = '/ha5-inbox'
    ctx.registerMany([
      {id:'page',area:ROUTES_AREA,data:{path},render:() => h(Summary,{ctx})},
      {id:'nav',area:SIDEBAR_NAV_AREA,data:{path,label:'Control Center',codicon:'pulse'}}
    ])
  }
}
