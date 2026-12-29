import {test,expect} from "@playwright/test";
import {execFileSync} from "node:child_process";
import {fileURLToPath} from "node:url";
// #455 approved C visual. Always synthetic API: never use live owner credentials.
test.use({serviceWorkers:"block"});
const projects=[
 ["Hermes Agent","hermes","main"],
 ["Your Fitness Coach","your-fitness-coach","master"],
 ["Second Brain","second-brain","main"],
 ["AI Development Toolkit","ai-development-toolkit","main"],
 ["Financial Horizon","financial-horizon","main"],
];
const devices=["H15 Windows permanent sandbox","H15 Hermes VPS sandbox","H15 YFC VPS sandbox"];
const snapshot=()=>({
 schema:1,source:"hermes_brc_mcp",status:"online",observed_at:new Date().toISOString(),
 execution_verified:false,native_host_access:false,onboarding_enabled:false,
 devices:devices.map(name=>({name,status:"online",last_seen_age_seconds:9,command_execution:"not_verified"})),
 workspaces:projects.map(([_,name,branch])=>({name,root:"/workspace/projects/"+name,
  branch,git_verified:false,state:"reachable_not_git_verified"}))
});
async function setup(page,packet=snapshot()){
 await page.route("**/api/providers/hermes-brc",route=>route.fulfill({
  status:200,contentType:"application/json",body:JSON.stringify(packet)
 }));
 await page.goto("/hermes-brc");
}
for(const width of [320,390,1440]){
 test("native device presence contributes to the total without attesting OS rights "+width,async({page},testInfo)=>{
  await page.setViewportSize({width,height:844});
  await page.emulateMedia({reducedMotion:"reduce"});
  const packet=snapshot();
  packet.personal_devices=["Windows","Hermes VPS","YFC VPS"].map(host=>({
   name:"H454 "+host+" personal Commander",status:"online",last_seen_age_seconds:1,
   agent_version:null,worker_settings_observed_at_ms:null,settings:[],operations:null
  }));
  packet.native_devices=[
   {name:"H454 Hermes VPS native read-only",status:"online",last_seen_age_seconds:1,configured_access:"read_only"},
   {name:"H454 YFC VPS native read-only",status:"online",last_seen_age_seconds:1,configured_access:"read_only"},
   {name:"H454 Windows SCM read-only",status:"offline",last_seen_age_seconds:3600,configured_access:"read_only"},
   {name:"H454 Windows native read-only",status:"online",last_seen_age_seconds:1,configured_access:"read_only"},
   {name:"H15 Windows native read-only",status:"paused",last_seen_age_seconds:3,configured_access:"read_only"}
  ];
  await setup(page,packet);
  await expect(page.locator("#brc-device-count")).toHaveText("9/11");
  await expect(page.locator("#brc-devices li")).toHaveCount(11);
  const scm=page.locator("#brc-devices li").filter({hasText:"H454 Windows SCM read-only"});
  await expect(scm).toContainText("ОФЛАЙН");
  await expect(scm).toContainText("Профиль: только чтение · права ОС не проверены");
  const online=page.locator("#brc-devices li").filter({hasText:"H454 Windows native read-only"});
  const paused=page.locator("#brc-devices li").filter({hasText:"H15 Windows native read-only"});
  const access=page.locator(".oc-access-list");
  await expect(online).toContainText("Профиль: только чтение · права ОС не проверены");
  await expect(online).toContainText("ОНЛАЙН");
  await expect(paused).toContainText("ПРИОСТАНОВЛЕНО");
  await expect(paused).toContainText("Профиль: только чтение · права ОС не проверены");
  await expect(access).toContainText("Права не проверены");
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width+1);
  for(const [name,target] of [["online",online],["paused",paused],["scm",scm],["access",access]]){
   await expect(target).toBeVisible();
   await target.evaluate(e=>e.scrollIntoView({block:"center"}));
   await page.screenshot({path:testInfo.outputPath(`fork-evidence-${width}-native-${name}.png`),animations:"disabled"});
  }
 });
}
test("Stage 2B displays the agent version and read-only personal settings and operations",async({page})=>{
 await page.setViewportSize({width:320,height:844});
 const packet=snapshot(),name="H454 Windows personal Commander";
 const stamp=Date.parse(packet.observed_at)-1000;
 packet.personal_devices=[{name,status:"online",last_seen_age_seconds:1,agent_version:"2.1.0",
  worker_settings_observed_at_ms:stamp,
  settings:[{key:"max_terminal_sessions",min:1,max:8,revision:1,configured_value:4,active_value:8,applies_after_reconnect:true}],
  operations:[{tool:"read_file",state:"unknown",updated_at_ms:stamp}]}];
 await setup(page,packet);
 await expect(page.locator("#brc-devices li").filter({hasText:name})).toContainText("Версия агента: 2.1.0");
 const activity=page.getByRole("region",{name:"Операции и настройки"});
 const summary=activity.locator("summary");
 await summary.focus();
 await summary.press("Enter");
 await expect(activity.getByText("Применится после переподключения",{exact:false})).toBeVisible();
 await expect(activity.getByText("Результат неизвестен")).toBeVisible();
 await expect(activity.getByRole("textbox")).toHaveCount(0);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(321);
 await page.unroute("**/api/providers/hermes-brc");
 await page.route("**/api/providers/hermes-brc",route=>route.fulfill({status:503,body:"{}"}));
 await page.getByRole("button",{name:"Обновить снимок"}).click();
 await expect(activity).toHaveCount(0);
});
for(const width of [320,390,1440]){
 test(`fork visual evidence and actual scrolling ${width}`,async({page},testInfo)=>{
  await page.setViewportSize({width,height:844});
  await page.emulateMedia({reducedMotion:"reduce"});
  const longName="project-"+"longname".repeat(11);
  const value={schema:2,source:"hermes_brc_fork",status:"partial",observed_at:new Date().toISOString(),
   execution_verified:false,native_host_access:"not_verified",onboarding_enabled:false,
   devices:["online","offline","paused"].map((status,i)=>({name:["Laptop","Server","Sandbox"][i],
    status,last_seen_age_seconds:1,command_execution:"not_verified"})),
   workspaces:[{name:longName,root:"/workspace/projects/long-name",branch:"main",device_name:"Laptop",
    git_verified:false,state:"reachable_not_git_verified"},
   {name:"offline-project",root:"/workspace/projects/offline",branch:"main",device_name:"Server",
    git_verified:false,state:"not_ready"}]};
  await setup(page,value);
  await expect(page.locator("#brc-selected-name")).toHaveText(longName);
  await expect(page.locator("#brc-devices")).toContainText("ОНЛАЙН");
  await expect(page.locator("#brc-devices")).toContainText("ОФЛАЙН");
  await expect(page.locator("#brc-devices")).toContainText("ПРИОСТАНОВЛЕНО");
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width+1);
  await page.screenshot({path:testInfo.outputPath(`fork-evidence-${width}-top.png`),animations:"disabled"});
  await page.locator("#brc-projects").evaluate(e=>e.scrollIntoView({block:"center"}));
  await page.screenshot({path:testInfo.outputPath(`fork-evidence-${width}-projects.png`),animations:"disabled"});
  await page.locator("#brc-selected-name").evaluate(e=>e.scrollIntoView({block:"center"}));
  await page.screenshot({path:testInfo.outputPath(`fork-evidence-${width}-selected.png`),animations:"disabled"});
  await page.locator("#brc-devices").evaluate(e=>e.scrollIntoView({block:"center"}));
  await page.screenshot({path:testInfo.outputPath(`fork-evidence-${width}-devices.png`),animations:"disabled"});
  await page.evaluate(()=>window.scrollTo(0,document.documentElement.scrollHeight));
  if(width<400){
   const bounds=await page.evaluate(()=>({footer:document.querySelector('.oc-footer').getBoundingClientRect().bottom,
    bar:document.querySelector('.orbit-app-mobilebar').getBoundingClientRect().top}));
   expect(bounds.footer,"footer obscured after scrolling to bottom").toBeLessThanOrEqual(bounds.bar+1);
  }
  await page.screenshot({path:testInfo.outputPath(`fork-evidence-${width}-bottom.png`),animations:"disabled"});
 });
}

test("fork visual evidence for empty, refreshing and unavailable states",async({page},testInfo)=>{
 await page.setViewportSize({width:390,height:844});
 let release;
 const waiting=new Promise(resolve=>{release=resolve;});
 let requests=0;
 await page.route("**/api/providers/hermes-brc",async route=>{
  if(++requests===1)return route.fulfill({status:200,contentType:"application/json",body:JSON.stringify({
   schema:2,source:"hermes_brc_fork",status:"unavailable",observed_at:new Date().toISOString(),
   execution_verified:false,native_host_access:"not_verified",onboarding_enabled:false,devices:[],workspaces:[]})});
  await waiting;
  return route.fulfill({status:503,contentType:"application/json",body:"{}"});
 });
 await page.goto("/hermes-brc");
 await expect(page.getByText("Нет доступных проектов").first()).toBeVisible();
 await page.locator("#brc-projects").evaluate(e=>e.scrollIntoView({block:"center"}));
 await page.screenshot({path:testInfo.outputPath("fork-evidence-390-empty.png"),animations:"disabled"});
 await page.getByRole("button",{name:"Обновить снимок"}).click();
 await expect(page.getByRole("button",{name:"Обновление…"})).toBeDisabled();
 await page.screenshot({path:testInfo.outputPath("fork-evidence-390-loading.png"),animations:"disabled"});
 release();
 await expect(page.locator("#brc-error")).toBeVisible();
 await page.screenshot({path:testInfo.outputPath("fork-evidence-390-error.png"),animations:"disabled"});
});
for(const width of [320,1440]){
 test("fork observation routes each project to its own device "+width,async({page},testInfo)=>{
  await page.setViewportSize({width,height:900});
  await page.route("**/api/auth/session",route=>route.fulfill({status:200,contentType:"application/json",body:'{"mode":"proxy","authenticated":true}'}));
  const packet={schema:2,source:"hermes_brc_fork",status:"partial",observed_at:new Date().toISOString(),
   execution_verified:false,native_host_access:"not_verified",onboarding_enabled:false,
   devices:[{name:"Laptop",status:"online",last_seen_age_seconds:1,command_execution:"not_verified"},
    {name:"Sandbox",status:"paused",last_seen_age_seconds:2,command_execution:"not_verified"}],
   workspaces:[{name:"alpha",root:"/workspace/projects/alpha",branch:"main",device_name:"Laptop",git_verified:false,state:"reachable_not_git_verified"},
    {name:"beta",root:"/workspace/projects/beta",branch:"dev",device_name:"Sandbox",git_verified:false,state:"not_ready"}]};
  await setup(page,packet);
  await expect(page.locator("#brc-device-count")).toHaveText("1/2");
  await expect(page.locator("#brc-project-count")).toHaveText("1/2");
  await expect(page.locator("#brc-projects button")).toHaveCount(2);
  await expect(page.locator("#brc-selected-state")).toHaveText("ОНЛАЙН");
  await page.locator('button[data-project="beta"]').click();
  await expect(page.locator("#brc-selected-state")).toHaveText("ПРИОСТАНОВЛЕНО");
  await expect(page.locator("#brc-path")).toHaveText("/workspace/projects/beta");
  await expect(page.locator(".brc-facts")).toContainText("Sandbox");
  await expect(page.locator(".oc-access-list > div").filter({hasText:"Доступ к хосту"}).locator("strong")).toHaveText("Не проверено");
  await expect(page.locator("body")).not.toContainText("deviceId");
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width+1);
  const screenshot=testInfo.outputPath("fork-observation-"+width+".png");
  await page.screenshot({path:screenshot,fullPage:true,animations:"disabled"});
  await testInfo.attach("fork-observation-"+width+".png",{path:screenshot,contentType:"image/png"});
  if(width===320){
   await page.unroute("**/api/providers/hermes-brc");
   await page.route("**/api/providers/hermes-brc",route=>route.fulfill({status:503,contentType:"application/json",body:'{}'}));
   await page.getByRole("button",{name:"Обновить снимок"}).click();
   await expect(page.locator("#brc-error")).toBeVisible();
   await expect(page.locator("#brc-projects button")).toHaveCount(0);
   await expect(page.getByRole("button",{name:"Скопировать запрос проверки"})).toBeDisabled();
  }
 });
}
test("concept C reads only sanitized source and switches five projects",async({page})=>{
 await page.setViewportSize({width:1440,height:900});await setup(page);
 await expect(page.getByRole("heading",{name:"Рабочие пространства"})).toBeVisible();
 await expect(page.locator("#brc-health")).toHaveText("План не подтверждён");
 await expect(page.locator("#brc-primary-count")).toHaveText("3/3");
 await expect(page.locator("#brc-required-count")).toHaveText("—");
 await expect(page.locator("#brc-device-count")).toHaveText("3/3");
 await expect(page.locator("#brc-project-count")).toHaveText("5/5");
 await expect(page.locator("#brc-devices li")).toHaveCount(3);
 for(const [title,repo,branch] of projects){
  const button=page.locator(`#brc-projects button[data-project="${repo}"]`);
  await button.click();
  await expect(button).toHaveAttribute("aria-pressed","true");
  await expect(page.locator("#brc-selected-name")).toHaveText(title);
  await expect(page.locator("#brc-path")).toHaveText("/workspace/projects/"+repo);
  await expect(page.locator("#brc-branch")).toHaveText(branch);
  for(const [_,cardRepo,cardBranch] of projects){
   await expect(page.locator(`#brc-projects button[data-project="${cardRepo}"] small`))
    .toHaveText(cardBranch+" · Git не проверен");
  }
 }
 await expect(page.locator(".brc-facts")).toContainText("Не проверено");
 await expect(page.getByRole("button",{name:"Скопировать запрос проверки"})).toBeEnabled();
 await expect(page.locator("body")).not.toContainText("D:\\Pet-projects");
});
for(const width of [320,390,768,1440]){
 test("C mobile/desktop overflow and unknown state "+width,async({page},testInfo)=>{
  await page.setViewportSize({width,height:width<400?844:900});
  await page.emulateMedia({reducedMotion:"reduce"});
  await page.route("**/api/providers/hermes-brc",route=>route.fulfill({status:503,
    contentType:"application/json",body:'{"error":"unavailable"}'}));
  await page.goto("/hermes-brc");
  await expect(page.locator("#brc-error")).toBeVisible();
  await expect(page.locator("#brc-device-count")).toHaveText("—");
  await expect(page.locator("#brc-selected-state")).toHaveText("НЕ ПРОВЕРЕНО");
  await expect(page.locator(".brc-state.online")).toHaveCount(0);
  await page.locator('button[data-project="second-brain"]').click();
  await expect(page.locator("#brc-path")).toHaveText("/workspace/projects/second-brain");
  const scroll=await page.evaluate(()=>({viewport:innerWidth,actual:document.documentElement.scrollWidth}));
  expect(scroll.actual,"unexpected horizontal scrolling").toBeLessThanOrEqual(scroll.viewport+1);
  await testInfo.attach("h455-concept-c-"+width+".png",{
   body:await page.screenshot({fullPage:true,animations:"disabled"}),contentType:"image/png"
  });
 });
}
test("C rejects forged capabilities, extra keys and expired snapshots",async({page})=>{
 for(const mutate of [
   v=>v.execution_verified=true,v=>v.native_host_access=true,v=>v.onboarding_enabled=true,
   v=>v.deviceId="SECRET_SENTINEL",
   v=>v.devices[1].command_execution="verified",
   v=>v.workspaces[0].root="/host-private",
   v=>v.observed_at="2020-01-01T00:00:00Z"
 ]){
  const bad=snapshot();mutate(bad);
  await setup(page,bad);
  await expect(page.locator("#brc-error")).toBeVisible();
  await expect(page.locator("#brc-health")).toContainText("недоступен");
  await expect(page.locator("body")).not.toContainText("SECRET_SENTINEL");
 }
});

test("C read-only diagnostics explain auth failure without granting tools",async({page})=>{
 await page.route("**/api/providers/hermes-brc",route=>route.fulfill({status:401,
  contentType:"application/json",body:'{"error":"authentication_required"}'}));
 await page.goto("/hermes-brc");
 await expect(page.locator("#brc-error")).toContainText("Войдите через GitHub");
 await expect(page.locator("#brc-diagnostic")).toContainText("Сессия");
 await expect(page.locator("#brc-device-count")).toHaveText("—");
 await expect(page.getByRole("button",{name:"Скопировать запрос проверки"})).toBeEnabled();
});
test("C corrects reported device recency by age of snapshot",async({page})=>{
 const valid=snapshot();valid.observed_at=new Date(Date.now()-90000).toISOString();
 await setup(page,valid);
 await expect(page.locator("#brc-devices li").first()).toContainText(/Последний сигнал: ~\d+ с назад/);
 await expect(page.locator("#brc-devices li").first()).not.toContainText("Последнее наблюдение: 9 с");
 await expect(page.locator("#brc-diagnostic")).toContainText("Доступность инструментов и Git не проверены");
});
test("C reports partial reachability without promoting devices to command ready",async({page})=>{
 const value=snapshot();value.devices[1].status="offline";value.status="partial";
 await setup(page,value);
 await expect(page.locator("#brc-diagnostic")).toContainText("часть устройств недоступна");
 await expect(page.locator("#brc-device-count")).toHaveText("2/3");
 await expect(page.getByRole("button",{name:"Скопировать запрос проверки"})).toBeEnabled();
});

test("owner source-check confirms snapshot only and never enables commands",async({page})=>{
 await page.setViewportSize({width:320,height:844});
 await setup(page);
 const checked={
  schema:1,source:"hermes_brc_validated_snapshot",check:"snapshot_validity_only",
  checked_at:new Date().toISOString(),snapshot_age_seconds:5,status:"online",
  devices:devices.map(name=>({name,status:"online",last_seen_age_seconds:14,
   command_execution:"not_verified"})),
  verification:{snapshot:"valid",relay:"not_probed",oauth:"not_probed",
   tools:"not_probed",git:"not_probed",onboarding:"disabled",native_host:"disabled"}
 };
 let calls=0;
 await page.route("**/api/providers/hermes-brc/source-check",route=>{
  calls++;return route.fulfill({status:200,contentType:"application/json",
   body:JSON.stringify(checked)});
 });
 await page.getByRole("button",{name:"Проверить источник"}).click();
 await expect(page.locator("#brc-source-result")).toContainText("онлайн 3/3");
 await expect(page.locator("#brc-source-result")).toContainText("не проверялись");
 expect(calls).toBe(1);
 await expect(page.getByRole("button",{name:"Скопировать запрос проверки"})).toBeEnabled();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(321);
});
test("source-check denies optimistic status on forged flags or missing auth",async({page})=>{
 await setup(page);
 const b=page.getByRole("button",{name:"Проверить источник"});
 await page.route("**/api/providers/hermes-brc/source-check",route=>
  route.fulfill({status:401,contentType:"application/json",body:"{}"}));
 await b.click();
 await expect(page.locator("#brc-source-result")).toContainText("Требуется авторизация");
 await page.unroute("**/api/providers/hermes-brc/source-check");
 await page.route("**/api/providers/hermes-brc/source-check",route=>
  route.fulfill({status:200,contentType:"application/json",
   body:JSON.stringify({schema:1,source:"hermes_brc_validated_snapshot",check:"snapshot_validity_only",
    checked_at:new Date().toISOString(),snapshot_age_seconds:1,status:"online",
    devices:devices.map(name=>({name,status:"online",last_seen_age_seconds:1,
     command_execution:"verified"})),verification:{snapshot:"valid",relay:"not_probed",oauth:"not_probed",
      tools:"not_probed",git:"not_probed",onboarding:"disabled",native_host:"disabled"}})}));
 await b.click();
 await expect(page.locator("#brc-source-result")).toContainText("Некорректный ответ");
 await expect(page.getByRole("button",{name:"Скопировать запрос проверки"})).toBeEnabled();
});

test("guided check copies canonical read-only prompt for selected project",async({page})=>{
 await page.addInitScript(()=>{
   Object.defineProperty(navigator,"clipboard",{configurable:true,
    value:{writeText:async text=>{window.__h455Copied=text;}}});
 });
 await setup(page);
 await page.locator('button[data-project="ai-development-toolkit"]').click();
 await page.getByRole("button",{name:"Скопировать запрос проверки"}).click();
 await expect(page.locator("#brc-client-check-status")).toContainText("скопирован");
 const value=await page.evaluate(()=>window.__h455Copied);
 expect(value).toContain("ai-development-toolkit");
 expect(value).toContain("/workspace/projects/ai-development-toolkit");
 expect(value).toContain("list_devices");
 expect(value).toContain("list_workspaces");
 expect(value).toContain("resolve_workspace");
 expect(value).toContain("list_directory");
 expect(value).toContain("get_file_info");
 expect(value).toContain("\n");
 expect(value).not.toContain("h15-win-05be");
 expect(value).not.toContain("D:\\Pet-projects");
 expect(value).not.toContain("start_process");
 expect(value).not.toContain("write_file");
});
test("guided check stays non-executing with offline API and clipboard denial",async({page})=>{
 await page.setViewportSize({width:320,height:844});
 await page.addInitScript(()=>{
  Object.defineProperty(navigator,"clipboard",{configurable:true,
   value:{writeText:async()=>{throw Error("denied");}}});
 });
 let otherCalls=0;
 await page.route("**/api/**",route=>{
  if(new URL(route.request().url()).pathname==="/api/providers/hermes-brc")
   return route.fulfill({status:503,contentType:"application/json",
    body:'{"error":"unavailable"}'});
  otherCalls++;return route.abort();
 });
 await page.goto("/hermes-brc");
 await page.getByRole("button",{name:"Скопировать запрос проверки"}).click();
 await expect(page.locator("#brc-client-check-status")).toContainText("Копирование недоступно");
 expect(otherCalls).toBe(0);
 await expect(page.locator("#brc-device-count")).toHaveText("—");
 const geometry=await page.evaluate(()=>({
  inner:window.innerWidth,scroll:document.documentElement.scrollWidth
 }));
 expect(geometry.scroll).toBeLessThanOrEqual(geometry.inner+1);
});

// Use the very same synthetic observations and owner reports as the Python and JS contracts.
const cases=JSON.parse(execFileSync("python3",["-B",
 fileURLToPath(new URL("../../../tests/commander_cases.py",import.meta.url)),"--reports"
],{encoding:"utf8"}));
const lostName="H454 YFC VPS personal Commander";
const observed=new Date(cases[0][1].observed_at);
const checkedAt=new Date(cases[0][4].checked_at);
async function showCase(page,name,{clock=false}={}){
 const [,packet,revision,,report]=structuredClone(cases.find(row=>row[0]===name));
 if(clock){
  await page.clock.install({time:new Date(observed)});
  await page.clock.pauseAt(checkedAt);
 }else await page.clock.setFixedTime(checkedAt);
 await page.route("**/api/auth/session",route=>route.fulfill({json:{mode:"proxy",authenticated:true}}));
 await page.route("**/api/overview",route=>route.fulfill({json:{
  schema:1,mode:"read_only",generated_at:checkedAt.toISOString(),services:[]
 }}));
 await page.route("**/api/providers/hermes-brc",route=>route.fulfill({
  headers:{"X-Hermes-BRC-Snapshot":report.snapshot_tag,...(revision?{"X-Hermes-BRC-Plan":revision}:{})},json:packet
 }));
 await page.route("**/api/providers/hermes-brc/source-check",route=>route.fulfill({json:report}));
 await page.goto("/hermes-brc");
 await expect(page.locator("#brc-time")).toContainText(observed.toLocaleDateString("ru-RU",{timeZone:"Europe/Moscow"}));
}
async function evidence(page,testInfo,width,state){
 const file="fork-evidence-"+width+"-commander-"+state+".png";
 const path=testInfo.outputPath(file);
 await page.screenshot({path,animations:"disabled"});
 await testInfo.attach(file,{path,contentType:"image/png"});
}
test.describe("Commander required profiles",()=>{
 test.use({timezoneId:"Europe/Moscow",colorScheme:"dark",reducedMotion:"reduce"});
 for(const width of [320,393,768,1440]){
  test("lost profile, exact signal age and coverage at "+width,async({page},testInfo)=>{
   const errors=[];
   page.on("pageerror",error=>errors.push(error.message));
   await page.setViewportSize({width,height:width<600?852:900});
   await showCase(page,"lost");
   await expect(page.locator("#brc-required-count")).toHaveText("8 из 9");
   await expect(page.locator("#brc-device-count")).toHaveText("8/11");
   await expect(page.locator("#brc-primary-count")).toHaveText("3/3");
   await expect(page.locator("#brc-project-count")).toHaveText("5/5");
   await expect(page.locator(".oc-summary")).toContainText("2 отключены по плану");
   const warning=page.locator("#brc-deviations");
   await expect(warning).toContainText("Нет связи с обязательным профилем");
   await expect(warning).toContainText(lostName);
   const accent=await warning.locator("strong").evaluate(node=>getComputedStyle(node).color);
   await expect(page.locator("#brc-required-count")).toHaveCSS("color",accent);
   await expect(page.locator("#brc-device-count")).not.toHaveCSS("color",accent);
   await expect(warning).toContainText("Последний сигнал 2 мин 17 с назад");
   await expect(page.locator(".oc-intro")).toContainText("MCP, Git и права ОС не проверены");
   await expect(page.locator("#brc-devices li").filter({hasText:lostName})).toContainText("137 с назад");
   expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width+1);
   await evidence(page,testInfo,width,"loss");
   const action=page.getByRole("button",{name:"Проверить источник"});
   await page.getByRole("button",{name:"Обновить снимок"}).focus();
   await page.keyboard.press("Tab");
   await expect(action).toBeFocused();
   const sent=page.waitForRequest("**/api/providers/hermes-brc/source-check");
   await page.keyboard.press("Enter");
   const req=await sent;
   expect(req.method()).toBe("GET");
   expect(await req.headerValue("x-hermes-brc-report")).toBe("1");
   const result=page.locator("#brc-source-result");
   await expect(result).toContainText("8 из 9");
   await expect(result).toContainText("8/11");
   await expect(result).toContainText("3/3");
   await expect(result).toContainText("не проверялись");
   expect(errors).toEqual([]);
  });
 }
 for(const width of [393,1440]){
  test("planned offline and paused are not losses at "+width,async({page},testInfo)=>{
   await page.setViewportSize({width,height:width===393?852:900});
   await showCase(page,"planned");
   await expect(page.locator("#brc-required-count")).toHaveText("9 из 9");
   await expect(page.locator("#brc-device-count")).toHaveText("9/11");
   await expect(page.locator("#brc-deviations")).toHaveCount(0);
   await expect(page.locator("#brc-diagnostic")).toContainText("Все обязательные профили на связи");
   await expect(page.locator("#brc-devices li").filter({hasText:"По плану"})).toHaveCount(2);
   await evidence(page,testInfo,width,"planned");
  });
 }
 test("replacement keeps total but cannot mask a loss",async({page})=>{
  await showCase(page,"substitution");
  await expect(page.locator("#brc-device-count")).toHaveText("9/11");
  await expect(page.locator("#brc-required-count")).toHaveText("8 из 9");
  await expect(page.locator("#brc-deviations")).toContainText(lostName);
  await expect(page.locator("#brc-deviations")).toContainText("H454 Windows SCM read-only");
  await expect(page.locator("#brc-diagnostic")).not.toContainText("Все обязательные профили на связи");
 });
 test("incomplete and unconfirmed plans never show success",async({page})=>{
  for(const name of ["unknown unconfirmed","incomplete","missing required","registry","legacy"]){
   await showCase(page,name);
   await expect(page.locator("#brc-required-count")).toHaveText("—");
   await expect(page.locator("#brc-health")).toHaveText(
    ["incomplete","missing required"].includes(name)?"Неполные данные":"План не подтверждён");
   await expect(page.locator("#brc-diagnostic")).not.toContainText("Все обязательные профили на связи");
   if(name==="missing required")await expect(page.locator("#brc-deviations")).toContainText(lostName);
   if(name==="registry")await expect(page.locator(".oc-summary")).not.toContainText("ИЗОЛИРОВАННЫЕ СРЕДЫ");
  }
 });
 test("legacy snapshots only offer the four observed projects",async({page})=>{
  await showCase(page,"legacy");
  await expect(page.locator("#brc-projects button")).toHaveCount(4);
  await expect(page.locator('button[data-project="financial-horizon"]')).toHaveCount(0);
  await expect(page.locator("#brc-project-count")).toHaveText("4/4");
 });
 for(const [before,after] of [["lost","no timestamp"],["lost","stale heartbeat"],["planned","expires personal_devices"]]){
  test("a newer observation with the same counts cannot confirm "+after,async({page})=>{
   await showCase(page,before);
   const report=structuredClone(cases.find(row=>row[0]===after)[4]);
   report.checked_at=checkedAt.toISOString();
   await page.route("**/api/providers/hermes-brc/source-check",route=>route.fulfill({json:report}));
   await page.getByRole("button",{name:"Проверить источник"}).click();
   await expect(page.locator("#brc-source-result")).toContainText("Данные изменились");
   await expect(page.locator("#brc-required-count")).toHaveText("—");
   await expect(page.locator("#brc-deviations")).toHaveCount(0);
  });
 }
 test("matching counts cannot replace a snapshot tag or a lost signal time",async({page})=>{
  for(const change of [
   report=>report.snapshot_tag="0".repeat(64),
   report=>report.presence.lost[0].last_seen_age_seconds=null,
   report=>report.presence.valid_for_ms=0
  ]){
   await showCase(page,"lost");
   const report=structuredClone(cases.find(row=>row[0]==="lost")[4]);
   change(report);
   await page.route("**/api/providers/hermes-brc/source-check",route=>route.fulfill({json:report}));
   await page.getByRole("button",{name:"Проверить источник"}).click();
   await expect(page.locator("#brc-source-result")).toContainText("Данные изменились");
   await expect(page.locator("#brc-required-count")).toHaveText("—");
  }
 });
 test("time spent before the check does not invalidate the same observation",async({page})=>{
  await showCase(page,"lost",{clock:true});
  await page.clock.runFor(2500);
  const check=structuredClone(cases.find(row=>row[0]==="lost")[4]);
  check.checked_at=new Date(checkedAt.getTime()+2500).toISOString();
  check.snapshot_age_seconds+=2;
  check.devices.forEach(row=>row.last_seen_age_seconds+=2);
  check.presence.lost[0].last_seen_age_seconds+=2;
  check.presence.valid_for_ms-=2500;
  await page.route("**/api/providers/hermes-brc/source-check",route=>route.fulfill({json:check}));
  await page.getByRole("button",{name:"Проверить источник"}).click();
  await expect(page.locator("#brc-source-result")).toContainText("Снимок проверен");
  await expect(page.locator("#brc-deviations")).toContainText("2 мин 19 с назад");
 });
 test("a mismatched source report invalidates the displayed counts",async({page})=>{
  await showCase(page,"lost");
  const check=structuredClone(cases.find(row=>row[0]==="planned")[4]);
  check.checked_at=checkedAt.toISOString();
  await page.route("**/api/providers/hermes-brc/source-check",route=>route.fulfill({json:check}));
  await page.getByRole("button",{name:"Проверить источник"}).click();
  await expect(page.locator("#brc-source-result")).toContainText("Данные изменились");
  await expect(page.locator("#brc-error")).toContainText("Обновите снимок");
  await expect(page.locator("#brc-required-count")).toHaveText("—");
  await expect(page.locator("#brc-devices-label")).toHaveText("Нет данных");
  await page.getByRole("button",{name:"Обновить снимок"}).click();
  await expect(page.locator("#brc-required-count")).toHaveText("8 из 9");
  await expect(page.locator("#brc-deviations")).toContainText(lostName);
 });
 test("a 503 on explicit check clears previously healthy data",async({page})=>{
  await showCase(page,"planned");
  await expect(page.locator("#brc-required-count")).toHaveText("9 из 9");
  await page.route("**/api/providers/hermes-brc/source-check",route=>route.fulfill({status:503,json:{}}));
  await page.getByRole("button",{name:"Проверить источник"}).click();
  await expect(page.locator("#brc-required-count")).toHaveText("—");
  await expect(page.locator("#brc-diagnostic")).toContainText("Нет свежего наблюдения");
  await expect(page.locator("#brc-source-result")).toContainText("устарел");
 });
 test("no invented signal time for a missing timestamp",async({page})=>{
  await showCase(page,"no timestamp");
  await expect(page.locator("#brc-deviations")).toContainText("Время последнего сигнала неизвестно");
  await expect(page.locator("#brc-devices li").filter({hasText:lostName})).not.toContainText("86400");
 });
 test("an open page expires both the summary and source check before the next refresh",async({page})=>{
  await showCase(page,"expires personal_devices",{clock:true});
  await expect(page.locator("#brc-required-count")).toHaveText("9 из 9");
  await page.getByRole("button",{name:"Проверить источник"}).click();
  await expect(page.locator("#brc-source-result")).toContainText("9 из 9");
  await page.clock.runFor(1);
  await expect(page.locator("#brc-error")).toBeVisible();
  await expect(page.locator("#brc-required-count")).toHaveText("—");
  await expect(page.locator("#brc-source-result")).not.toContainText("9 из 9");
 });
});
