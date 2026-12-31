import {test,expect} from "@playwright/test";
import {mkdirSync} from "node:fs";
import {resolve} from "node:path";

test.use({serviceWorkers:"block"});
const screenshots=resolve(".artifacts/468");
mkdirSync(screenshots,{recursive:true});

function inbox(events=[],sources=null){
 const available=sources||{
  systemd:{status:"SUPPORTED",label:"Службы и Ops Watch",details:"Снимок systemd"},
  scheduler:{status:"PARTIAL",label:"Планировщик задач",details:"Счётчики без квитанций"},
  brc:{status:"NOT_AVAILABLE",label:"Hermes BRC",details:"Нет подключённого источника"},
  delivery:{status:"NOT_AVAILABLE",label:"Подтверждение доставки",details:"Нет отдельной квитанции"},
  ops_incidents:{status:"NOT_AVAILABLE",label:"События Ops Watch",details:"Журнал недоступен"}
 };
 return {schema:1,mode:"read_only",actions_enabled:false,completeness:"PARTIAL",
  generated_at:new Date().toISOString(),events,sources:available,
  summary:{total:events.length,critical:events.filter(x=>x.severity==="critical").length,
   review:events.filter(x=>x.category==="needs_review").length,
   blocked:events.filter(x=>x.category==="blocked").length,
   available_sources:Object.values(available).filter(x=>["SUPPORTED","PARTIAL"].includes(x.status)).length,
   source_count:Object.keys(available).length},
  note:"Отсутствие событий не доказывает отсутствие неисправностей."};
}
const incidents=[
 {source:"systemd",event_id:"systemd:ops",status:"failure",category:"failure",
  severity:"critical",title:"Ops Watch",detail:"Наблюдаемое состояние: failed",
  observed_at:new Date().toISOString(),last_verified_at:new Date().toISOString(),
  action_hint:"Проверить состояние службы в реестре; запуск недоступен.",
  evidence_link:"/api/overview",scope:"owner_read_only"},
 {source:"scheduler",event_id:"scheduler:blocked",status:"blocked",category:"blocked",
  severity:"warning",title:"Заблокированные задания",detail:"Заданий: 2. Время отдельных задач не подтверждено.",
  observed_at:null,last_verified_at:null,action_hint:"Проверить причину блокировки в планировщике.",
  evidence_link:"/api/codex/tasks",scope:"owner_read_only"},
 {source:"systemd",event_id:"systemd:qa",status:"needs_review",category:"needs_review",
  severity:"warning",title:"QA Advisor",detail:"Наблюдаемое состояние: unknown",
  observed_at:new Date().toISOString(),last_verified_at:new Date().toISOString(),
  action_hint:"Проверить состояние службы в реестре.",
  evidence_link:"/api/overview",scope:"owner_read_only"}
];
async function safeSynthetic(page,response=inbox(incidents),status=200){
 const violations=[];
 await page.route("**/*",route=>{
  const req=route.request(),url=new URL(req.url());
  const local=url.hostname==="127.0.0.1"&&url.port==="9133";
  if(!local||url.pathname.startsWith("/auth/")){
   violations.push(local?"oauth":"external");return route.abort("blockedbyclient");
  }
  if(url.pathname==="/api/operator/inbox"){
   if(req.method()!=="GET"){violations.push("mutation");return route.abort("blockedbyclient");}
   return route.fulfill({status,contentType:"application/json",
                        body:status===200?JSON.stringify(response):'{"error":"synthetic_unavailable"}'});
  }
  if(url.pathname==="/api/overview"){
   return route.fulfill({status:200,contentType:"application/json",
    body:JSON.stringify({schema:1,mode:"read_only",generated_at:new Date().toISOString(),
    services:[],agent_policy:"Mock-only"})});
  }
  if(url.pathname.startsWith("/api/")){
   // Optional existing dashboard widgets have no synthetic evidence here.
   return route.fulfill({status:503,contentType:"application/json",
                         body:'{"error":"synthetic_not_available"}'});
  }
  return route.continue();
 });
 return violations;
}
async function openInbox(page){
 await page.goto("/");
 // Navigation is part of existing authenticated Atlas app.
 const width=page.viewportSize()?.width||1280;
 if(width<=700)await page.locator(".orbit-app-mobilebar").getByRole("button",{name:"Входящие"}).click();
 else await page.locator(".atlas-section-nav").getByRole("button",{name:"Operator Inbox"}).click();
 await expect(page.getByRole("heading",{name:"Operator Inbox"})).toBeVisible();
}
async function noOverflow(page,width){
 const actual=await page.evaluate(()=>document.documentElement.scrollWidth);
 expect(actual,`No horizontal overflow at ${width}px`).toBeLessThanOrEqual(width+1);
}
for(const width of [320,393,768,1440]){
 test(`approved mixed Atlas Operator Inbox, ${width}px and read-only evidence`,async({page})=>{
  await page.setViewportSize({width,height:width<768?844:900});
  await page.emulateMedia({reducedMotion:"reduce"});
  const leaks=await safeSynthetic(page);
  await openInbox(page);
  await expect(page.getByRole("region",{name:"Общая сводка"})).toBeVisible();
  await expect(page.getByRole("heading",{name:"Источники данных"})).toBeVisible();
   await page.locator(".oi-sources > summary").click();
  await expect(page.getByRole("button",{name:/Ops Watch/}).last()).toBeVisible();
  await expect(page.getByText("Нет данных",{exact:true}).first()).toBeVisible();
  if(width<=1150){
    await page.getByRole("button",{name:/Ops Watch/}).last().click();
    await expect(page.getByRole("dialog",{name:"Сведения об обнаружении"})).toBeVisible();
    await expect(page.getByRole("link",{name:/Открыть исходные сведения/})).toHaveAttribute("href","/api/overview");
    await page.getByRole("button",{name:"К событиям"}).click();
   }else{
    await expect(page.locator(".oi-detail-drawer")).toBeVisible();
    await expect(page.getByRole("link",{name:/Открыть исходные сведения/})).toHaveAttribute("href","/api/overview");
   }
  await page.getByRole("button",{name:"Заблокировано",exact:true}).click();
  await expect(page.getByRole("button",{name:/Заблокированные задания/})).toBeVisible();
  await expect(page.getByRole("button",{name:/Ops Watch/})).toHaveCount(0);
  await page.getByRole("button",{name:"Все"}).click();
  await page.getByRole("textbox",{name:"Поиск событий"}).fill("QA Advisor");
  await expect(page.getByRole("button",{name:/QA Advisor/})).toBeVisible();
  await noOverflow(page,width);
  await page.getByRole("textbox",{name:"Поиск событий"}).fill("");
  await page.screenshot({path:resolve(screenshots,`inbox-${width}.png`),fullPage:true,animations:"disabled"});
  expect(leaks).toEqual([]);
 });
}
test("stale/missing coverage does not render a healthy claim",async({page})=>{
 await page.setViewportSize({width:393,height:844});
 const stale=inbox([],{
  systemd:{status:"STALE",label:"Службы и Ops Watch",details:"Снимок устарел"},
  brc:{status:"NOT_AVAILABLE",label:"Hermes BRC",details:"Нет данных"},
  delivery:{status:"NOT_AVAILABLE",label:"Доставка",details:"Нет доказательств"}
 });
 const leaks=await safeSynthetic(page,stale);
 await openInbox(page);
 await expect(page.getByText("Нет подтверждённых сигналов")).toBeVisible();
 await expect(page.getByText(/Нулевая очередь не гарантирует/)).toBeVisible();
 await page.locator(".oi-sources > summary").click();
 await expect(page.getByText("Устарел",{exact:true})).toBeVisible();
 await page.screenshot({path:resolve(screenshots,"inbox-empty-stale-393.png"),fullPage:true});
 expect(leaks).toEqual([]);
});
test("API 503 shows error and never stale data as healthy",async({page})=>{
 await page.setViewportSize({width:393,height:844});
 const leaks=await safeSynthetic(page,inbox(incidents),503);
 await openInbox(page);
 await expect(page.getByRole("alert")).toContainText("Не удалось загрузить очередь");
 await expect(page.getByRole("button",{name:/Ops Watch/})).toHaveCount(0);
 await page.screenshot({path:resolve(screenshots,"inbox-error-393.png"),fullPage:true});
 expect(leaks).toEqual([]);
});
test("keyboard access and evidence links do not mutate state",async({page})=>{
 const leaks=await safeSynthetic(page);
 await openInbox(page);
 await page.getByRole("button",{name:/QA Advisor/}).click();
 await expect(page.getByRole("heading",{name:"QA Advisor"})).toBeVisible();
 await expect(page.getByText("Просмотр ничего не запускает")).toBeVisible();
 await page.getByRole("button",{name:"Заблокировано",exact:true}).focus();
 await page.keyboard.press("Enter");
 await expect(page.getByRole("button",{name:/Заблокированные задания/})).toBeVisible();
 expect(leaks).toEqual([]);
});

test("mobile event details are immediately visible and Escape restores row focus",async({page})=>{
 await page.setViewportSize({width:393,height:844});
 const leaks=await safeSynthetic(page);
 await openInbox(page);
 const row=page.getByRole("button",{name:/QA Advisor/}).last();
 await row.click();
 const modal=page.getByRole("dialog",{name:"Сведения об обнаружении"});
 await expect(modal).toBeVisible();
 await expect(modal.getByRole("heading",{name:"QA Advisor"})).toBeVisible();
 await expect(modal.getByText("Что проверить")).toBeVisible();
 await expect(page.locator(".oi-detail-drawer")).toBeInViewport();
 await page.keyboard.press("Escape");
 await expect(modal).toHaveCount(0);
 await expect(row).toBeFocused();
 await row.click();
 await modal.getByRole("button",{name:"К событиям"}).click();
 await expect(row).toBeFocused();
 expect(leaks).toEqual([]);
});
test("desktop selected event details appear in first viewport beside list",async({page})=>{
 await page.setViewportSize({width:1440,height:900});
 const leaks=await safeSynthetic(page);
 await openInbox(page);
 const details=page.locator(".oi-detail-drawer"),row=page.getByRole("button",{name:/Ops Watch/}).last();
 await expect(details).toBeVisible();
 await expect(details.getByRole("heading",{name:"Ops Watch"})).toBeVisible();
 const before=await details.boundingBox();
 expect(before).not.toBeNull();
 expect(before.y).toBeLessThan(700);
 const listBox=await page.locator(".oi-queue").boundingBox();
 expect(before.x).toBeGreaterThan(listBox.x);
 await page.getByRole("button",{name:/QA Advisor/}).last().click();
 await expect(details.getByRole("heading",{name:"QA Advisor"})).toBeVisible();
 expect(leaks).toEqual([]);
});

import {execFileSync} from "node:child_process";

// These are server results from the same clock and examples as the MCP tests.
const windows=process.platform==="win32";
const views=JSON.parse(execFileSync(windows?"py":"python3",
 [...(windows?["-3"]:[]),"-B","-m","tests.diagnostics_cases"],{cwd:resolve("../.."),encoding:"utf8"}));
for(const width of [320,393,768,1440]){
 for(const state of ["mixed","empty","stale","healthy","503"]){
  test(`owner diagnostics ${state} ${width}px`,async({page})=>{
   const errors=[];
   page.on("pageerror",error=>errors.push(error.message));
   await page.setViewportSize({width,height:width<=393?852:982});
   await page.emulateMedia({reducedMotion:"reduce",colorScheme:"dark"});
   await page.clock.setFixedTime(new Date(views.mixed.diagnostics.checked_at));
   const leaks=await safeSynthetic(page,views[state],state==="503"?503:200);
   await openInbox(page);
   const group=page.getByRole("region",{name:"Самодиагностика"});
   if(state==="503"){
    await expect(page.getByRole("alert")).toContainText("Не удалось загрузить очередь");
    await expect(group).toHaveCount(0);
   }else{
    await expect(group).toBeVisible();
    if(state==="mixed"){
     await expect(group.locator(".oi-finding").first()).toContainText("Критично");
     await expect(group).toContainText("Комментарии поступают");
     await expect(group).toContainText("40 из 40 · полезных 0");
     await expect(group).toContainText("9 из 9 · по плану отключено 2");
     await expect(group).toContainText("Только исходники");
    }else if(state==="healthy"){
     await expect(group).toContainText("вмешательство не требуется");
    }else{
     await expect(group).not.toContainText("вмешательство не требуется");
     await expect(group).not.toContainText("9 из 9");
     if(state==="empty")await expect(group).toContainText("Нет проверенных данных");
     if(state==="stale")await expect(group).toContainText("Снимок устарел");
    }
   }
   await noOverflow(page,width);
   await page.screenshot({path:resolve(screenshots,`inbox-p03-${state}-${width}.png`),animations:"disabled"});
   if(state==="mixed"){
    for(const [name,expected] of [["H-01","по нагрузке"],["Ops Watch","Квитанция восстановления"],
     ["Commander","h297-2026-12-28"],["Выпуск и откат","Версия WSS"],["Источники","Канал PR"]]){
     const summary=group.locator("summary").filter({hasText:name}).first();
     await summary.focus();await page.keyboard.press("Enter");
     await expect(summary).toBeFocused();
     await expect(group.getByText(expected,{exact:false}).first()).toBeVisible();
    }
    await noOverflow(page,width);
    // Keep the tested width and give the entire report room between the fixed bars.
    // The first screenshot above retains the device viewport and navigation.
    const height=Math.ceil((await group.boundingBox()).height)+600;
    await page.setViewportSize({width,height});
    await group.evaluate(element=>element.scrollIntoView({block:"center",behavior:"instant"}));
    await expect(group).toBeInViewport({ratio:0.99});
    await group.screenshot({path:resolve(screenshots,`inbox-p03-details-${width}.png`),
     animations:"disabled"});
   }
   expect(errors).toEqual([]);expect(leaks).toEqual([]);
  });
 }
}
test("owner diagnostics expire locally without extra polling or stale readiness",async({page})=>{
 const requests=[];
 page.on("request",r=>{if(new URL(r.url()).pathname==="/api/operator/inbox")requests.push(r.method());});
 const data=structuredClone(views.healthy);
 const start=new Date(data.diagnostics.checked_at);
 data.diagnostics.sources.commander.expires_at=new Date(+start+5000).toISOString();
 data.diagnostics.sources.release.pair_expires_at=new Date(+start+5000).toISOString();
 await page.clock.install({time:start});
 const leaks=await safeSynthetic(page,data);
 await openInbox(page);
 const group=page.getByRole("region",{name:"Самодиагностика"});
 await expect(group).toContainText("9 из 9");
 await page.clock.fastForward(6000);
 await expect(group).not.toContainText("9 из 9");
 const facts=group.locator("details").filter({hasText:"Версия WSS"}).locator("dl div");
 await expect(facts.filter({hasText:"Версия BRC"}).locator("dd")).toHaveText("Неизвестно");
 await expect(facts.filter({hasText:"Восстановление проверено"}).locator("dd")).toHaveText("Да");
 await expect(group).not.toContainText("вмешательство не требуется");
 await expect(group).toContainText("Снимок устарел");
 await group.locator(".oi-diag-coverage summary").click();
 const releaseRow=group.locator(".oi-diag-coverage dl div").filter({hasText:"Выпуск и откат"});
 await expect(releaseRow).toContainText("Снимок устарел");
 await expect(releaseRow).not.toContainText("В норме");
 expect(requests).toEqual(["GET"]);expect(leaks).toEqual([]);
});

test("owner diagnostics expire only the restore proof while versions stay fresh",async({page})=>{
 const data=structuredClone(views.healthy);
 const start=new Date(data.diagnostics.checked_at);
 const release=data.diagnostics.sources.release;
 release.restore_expires_at=new Date(+start+5000).toISOString();
 await page.clock.install({time:start});
 const leaks=await safeSynthetic(page,data);
 await openInbox(page);
 const group=page.getByRole("region",{name:"Самодиагностика"});
 const details=group.locator("details").filter({hasText:"Версия WSS"});
 await details.locator("summary").click();
 const value=label=>details.locator("dl div").filter({hasText:label}).locator("dd");
 await expect(value("Восстановление проверено")).toHaveText("Да");
 await page.clock.fastForward(6000);
 await expect(value("Восстановление проверено")).toHaveText("Неизвестно");
 await expect(value("Версия BRC")).toHaveText(release.brc);
 await expect(value("Версия WSS")).toHaveText(release.wss);
 await expect(group).not.toContainText("вмешательство не требуется");
 expect(leaks).toEqual([]);
});
