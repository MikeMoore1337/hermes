// Real Webapp. The separate Control Center build uses only intercepted synthetic owner responses.
const {chromium} = require('/tmp/package')
const fs = require('node:fs')
const {execFileSync} = require('node:child_process')
const assert = require('node:assert/strict')
const {origin,password,snapshots} = JSON.parse(fs.readFileSync(0,'utf8'))
assert.equal(__dirname,'/tmp/bundle/scripts/ha5')
assert.equal(process.env.HERMES_HOME,'/tmp/owner')
assert.equal(origin,'http://127.0.0.1:9120')
const report = {screens:{},errors:0,overflow:0}
const panel = 'https://panel.invalid'
const widths = [1440,390,320]
const entry = process.env.HERMES_HOME + '/desktop-plugins/ha5-inbox/plugin.js'
const original = fs.readFileSync(entry,'utf8')
const summary = r => new URL(r.url()).pathname === '/api/plugins/ha5-inbox/summary'
const read = file => fs.readFileSync('/tmp/bundle/control_center/web/'+file,'utf8')

function stage(name) {
  assert.ok(Object.hasOwn(snapshots,name))
  execFileSync('python3',['-B','-c','import sys;from scripts.ha4.diagnostics import stage;stage(sys.argv[1])',name],
               {cwd:'/tmp/bundle',stdio:'pipe'})
}

async function run(versions) {
  const b = await chromium.launch({
    executablePath:fs.readFileSync('/etc/hermes/chromium-executable-path','utf8').trim(),
    args:['--disable-dev-shm-usage','--disable-background-networking','--disable-gpu',
          '--disable-software-rasterizer','--disable-back-forward-cache','--disk-cache-size=1048576']
  })
  try {
    report.chromium = b.version()
    const ctx = await b.newContext({serviceWorkers:'block',reducedMotion:'reduce',hasTouch:true,
                                    viewport:{width:1440,height:900}})
    let current = 'normal', owner = true, inboxReads = 0, leak = false
    ctx.on('page',p => p.on('pageerror',() => report.errors++))
    await ctx.route('**/*',async route => {
      const req = route.request()
      const {origin:target,pathname:path} = new URL(req.url())
      if(target === origin) return route.continue()
      if(target !== panel || req.method() !== 'GET') return route.abort()
      const headers = await req.allHeaders()
      if(headers.cookie || headers.authorization || (headers.referer && new URL(headers.referer).origin !== panel)) leak = true
      if(path === '/') return route.fulfill({contentType:'text/html; charset=utf-8',body:read('index.html')})
      if(path === '/app.js') return route.fulfill({contentType:'text/javascript; charset=utf-8',body:read('app.js')})
      if(path === '/style.css') return route.fulfill({contentType:'text/css',body:read('style.css')})
      if(path === '/api/auth/session') return route.fulfill({json:{mode:'github',authenticated:owner}})
      if(path === '/api/operator/inbox' && owner) {
        inboxReads++
        return route.fulfill({json:snapshots[current]})
      }
      return route.fulfill({status:503,json:{}})
    })
    await ctx.addInitScript(({panel,at}) => {
      if(location.origin === panel) Date.now = () => Date.parse(at)
    },{panel,at:snapshots.normal.diagnostics.checked_at})
    const response = await ctx.request.post(origin+'/auth/password-login',{
      headers:{Origin:origin,'Sec-Fetch-Site':'same-origin'},
      data:{provider:'basic',username:'fixture',password}
    })
    assert.equal(response.status(),200)
    const page = await ctx.newPage()
    page.setDefaultTimeout(9000)
    const calls = new Set(), summaries = []
    page.on('response', r => {
      const path = new URL(r.url()).pathname
      if(summary(r)) summaries.push([new URL(r.url()).searchParams.get('revision'),r.status()])
      if(path.startsWith('/api/desktop-plugins/')) calls.add(path.split('/').pop()+':'+r.status())
    })
    await page.goto(origin)
    const chat = page.getByRole('button',{name:'desktop-start',exact:true}).first()
    const splash = page.locator('.discovery-welcome-action:visible').last()
    await Promise.race([splash.waitFor(),chat.waitFor()])
    await page.keyboard.press('Escape')
    if(await splash.isVisible()) await splash.click()
    await chat.click()
    const ack = page.getByText('webapp-ack',{exact:true}).first()
    await page.getByText('accepted-3',{exact:true}).first().waitFor()
    report.previous = true
    if (!versions) {
      const input = page.locator('[data-slot="composer-root"] [contenteditable="true"]:visible').first()
      await input.click()
      await input.pressSequentially('webapp-live',{delay:35})
      await page.getByRole('button',{name:'Send',exact:true}).click()
      await ack.waitFor()
      report.sent = true
    } else await ack.waitFor()
    // Same controlled clock as the independent panel and the server-side snapshots.
    await page.clock.setFixedTime(new Date(snapshots.normal.diagnostics.checked_at))
    report.loader = [...calls]
    const nav = page.getByRole('button',{name:'Control Center',exact:true}).first()
    const card = page.locator('.ha5-inbox article')
    const refresh = card.locator('button'), details = card.getByRole('link',{name:'Во «Входящие»'})
    const see = s => card.getByText(s,{exact:true}).first().waitFor()
    const size = width => page.setViewportSize({width,height:900})
    async function capture(name) {
      for(const width of widths) {
        await size(width)
        await card.waitFor()
        const bounds = await card.evaluate(c => {
          const r=c.getBoundingClientRect()
          return [c.scrollWidth-c.clientWidth,document.documentElement.scrollWidth-innerWidth,
                  r.right-innerWidth,-r.left]
        })
        report.overflow = Math.max(report.overflow,...bounds)
        assert.ok(report.overflow <= 1)
        report.screens[width+'-'+name]=(await card.screenshot({animations:'disabled'})).toString('base64')
      }
      await size(1440)
    }

    async function checkDetails(reason) {
      // A bare target=_blank also works in Chromium, but Desktop denies it.
      // Observe calls at the Webapp end of ctx.os.openExternal.
      const external = await page.evaluateHandle(() => {
        const bridge = window.hermesDesktop
        const open = bridge.openExternal
        const state = {calls:[],unavailable:false,restore:()=>{bridge.openExternal=open}}
        bridge.openExternal = async (...args) => {
          state.calls.push(args)
          if(state.unavailable) throw Error('fixture unavailable')
          return open.apply(bridge,args)
        }
        return state
      })
      const target = panel+'/#inbox'
      const opened = {}
      let tabs = 0
      const count = () => tabs++
      ctx.on('page',count)
      try {
        for(const [action,activate] of [['click',()=>details.click()],['enter',()=>details.press('Enter')]]) {
          owner=true
          const before = inboxReads, previous = tabs
          const [child] = await Promise.all([ctx.waitForEvent('page',{timeout:8000}),activate()])
          await child.locator('.oi-diag').waitFor({timeout:8000})
          assert.equal(child.url(),target)
          assert.equal(await child.evaluate(()=>Boolean(window.opener)),false)
          assert.ok((await child.locator('.oi-diag').innerText()).includes(reason))
          owner=false
          await child.reload()
          await child.locator('.orbit-github-cta').first().waitFor({timeout:8000})
          assert.equal(await child.locator('.oi-diag').count(),0)
          assert.equal(leak,false)
          assert.equal(inboxReads,before+1)
          opened[action] = tabs-previous
          await child.close()
          await page.bringToFront()
          await card.waitFor()
        }
        const previous = tabs
        await external.evaluate(state=>{state.unavailable=true})
        await details.click()
        await page.getByText('Не удалось открыть «Входящие».',{exact:true}).first().waitFor()
        opened.unavailable = tabs-previous
        assert.deepEqual(opened,{click:1,enter:1,unavailable:0})
        assert.deepEqual(await external.evaluate(state=>state.calls),[[target],[target],[target]])
        assert.equal(ctx.pages().length,1)
        report.details = 'owner_then_signed_out'
        report.details_opened = opened
      } finally {
        ctx.off('page',count)
        await external.evaluate(state=>state.restore())
        await external.dispose()
      }
    }

    await nav.click()
    await see('Всё в порядке')
    report.loaded = true
    assert.deepEqual(summaries,[['1.0.0',200]])
    if(versions) {
      async function returnToChat() {
        await page.keyboard.press('Escape')
        await card.waitFor({state:'hidden',timeout:1200}).catch(async () => {
          await page.getByRole('button',{name:'Chats',exact:true}).first().click()
          await card.waitFor({state:'hidden'})
        })
        if(!await ack.isVisible()) await chat.click()
        await ack.waitFor()
      }
      await returnToChat()
      // Reopen the contribution after each reload, via native UI only.
      async function cycle(version) {
        const before = summaries.length
        // Release the previous heavy renderer within HA-1's memory limit. Keep the same signed-in context.
        await page.goto('about:blank')
        await page.goto(origin)
        await ack.waitFor()
        if(version) {
          await nav.click()
          await see('Всё в порядке')
          assert.equal(await card.getAttribute('data-version'),version)
          assert.deepEqual(summaries.slice(before),[[version,200]])
          if(version !== '1.0.0') await returnToChat()
        } else {
          assert.equal(await nav.count(),0)
          assert.equal(await card.count(),0)
        }
        return summaries.length-before
      }
      const reads=[1]
      fs.writeFileSync(entry,original.replace("VERSION = '1.0.0'","VERSION = '1.0.1'"))
      reads.push(await cycle('1.0.1'))
      fs.renameSync(entry,entry+'.disabled')
      reads.push(await cycle(null))
      fs.renameSync(entry+'.disabled',entry)
      fs.writeFileSync(entry,original)
      reads.push(await cycle('1.0.0'))
      assert.deepEqual(reads,[1,1,0,1])
      report.sdk_reads = reads
      assert.equal(report.errors,0)
      return
    }
    await capture('normal')
    const path = '**/api/plugins/ha5-inbox/summary*'
    // Hold one real GET while the owner presses refresh twice.
    let release
    const held = new Promise(resolve => {release=resolve})
    await page.route(path,async route => {await held;await route.continue()},{times:1})
    await details.focus()
    await page.keyboard.press('Shift+Tab')
    assert.ok(await refresh.evaluate(x => x.matches(':focus-visible') && getComputedStyle(x).outlineStyle==='solid'))
    await page.keyboard.press('Enter')
    await see('Получаем сводку')
    await page.keyboard.press('Enter')
    await capture('loading')
    release()
    await see('Всё в порядке')
    assert.equal(summaries.length,2)
    report.focus = true
    // Finish a delayed, previously authorized read after the tab was hidden and shown.
    let resume, notifyRead
    const readComplete = new Promise(resolve => {notifyRead=resolve})
    const late = new Promise(resolve => {resume=resolve})
    await page.route(path,async route => {
      const authorized = await route.fetch()
      assert.equal(authorized.status(),200)
      notifyRead()
      await late
      await route.fulfill({response:authorized})
    },{times:1})
    await refresh.click()
    await see('Получаем сводку')
    await readComplete
    await page.evaluate(() => {
      Object.defineProperty(document,'hidden',{value:true,configurable:true})
      document.dispatchEvent(new Event('visibilitychange'))
      delete document.hidden
      document.dispatchEvent(new Event('visibilitychange'))
    })
    await see('Сводка недоступна')
    const completed = page.waitForResponse(summary)
    resume()
    await (await completed).finished()
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))))
    await see('Сводка недоступна')
    assert.equal(await card.getByText('Всё в порядке').count(),0)
    report.late_response_hidden = true
    // The pair deadline is earlier than the general one-minute maximum. No automatic GET.
    await page.route(path,async route => {
      const response = await route.fetch()
      const json = await response.json()
      json.sources.release.pair_expires_at = new Date(Date.parse(json.checked_at)+900).toISOString()
      await route.fulfill({json})
    },{times:1})
    await refresh.click()
    await see('Всё в порядке')
    await see('Данные устарели')
    assert.equal(summaries.length,4)
    report.early_expiry = true
    const titles = {incident:'Нужно вмешательство',missing:'Данные неполные',stale:'Данные неполные',
                    partial:'Нужно вмешательство',recovery:'Работа восстановлена'}
    for(const [name,title] of Object.entries(titles)) {
      if(name === 'recovery') {
        await page.route(path,r=>r.fulfill({status:503,json:{}}),{times:1})
        await refresh.click()
        await see('Сводка недоступна')
        await see('Данные устарели')
        await capture('error')
      }
      current = name
      stage(name)
      const before = summaries.length
      await size(390)
      const [r] = await Promise.all([page.waitForResponse(summary),refresh.tap()])
      const source = snapshots[name].diagnostics
      const actual = await r.json()
      assert.equal(actual.status,source.status)
      await see(title)
      await see('Свежие данные '+source.coverage.fresh+' из '+source.coverage.total)
      const text = await card.innerText()
      for(const issue of source.issues) {
        assert.ok(text.includes(issue.reason) && text.includes(issue.action))
      }
      await capture(name)
      assert.equal(summaries.length,before+1)
      if(name === 'incident') await checkDetails(source.issues[0].reason)
    }
    await size(320)
    await card.locator('.step').evaluate(x=>x.textContent='Подробности проверки последнего подтверждённого переключения компонентов и восстановления доступа к журналу оператора'.repeat(3))
    assert.ok(await card.evaluate(c=>c.scrollWidth<=c.clientWidth && document.documentElement.scrollWidth<=innerWidth))
    report.narrow = true
    report.reads_before_version_check = summaries.length
    assert.equal(summaries.length,10)
    await size(1440)
    assert.equal(report.errors,0)
    stage("normal")
  } finally {await b.close()}
}
run(false).then(()=>run(true)).catch(e=>{
  report.failure = e.name
  report.line = e.stack.match(/browser.cjs:\d+/g)
  process.exitCode = 1
}).finally(()=>console.log(JSON.stringify(report)))
