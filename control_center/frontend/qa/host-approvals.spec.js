import {test,expect} from "@playwright/test";

test.use({serviceWorkers:"block"});
const item={id:"a".repeat(32),device:"hc4-acceptance",project:"hermes",action:"process",
 relative:"HC4 Acceptance",description:"echo Привет & exit /b 7",digest:"1".repeat(64),payload_sha256:"2".repeat(64)};
async function open(page,{fresh=true,seconds=60,fail=false,empty=false}={}){
 const posts=[];
 const pending=[{...item,expires_at:Math.floor(Date.now()/1000)+seconds}];
 await page.route("**/api/overview",route=>route.fulfill({json:{
  schema:1,mode:"read_only",generated_at:new Date().toISOString(),services:[]}}));
 await page.route("**/api/providers/hermes-brc",route=>route.fulfill({status:503,body:"{}"}));
 await page.route("**/api/host-approvals",async route=>{
  const request=route.request();
  if(request.method()==="POST"){
   posts.push(request.postDataJSON());
   expect(request.headers()["x-hermes-approval-intent"]).toBe("owner-interactive");
   if(fail)return route.abort();
   pending.length=0;
   return route.fulfill({json:{ok:true}});
  }
  if(empty){
   empty=false;
   return route.fulfill({json:{fresh,pending:[],history:[]}});
  }
  return route.fulfill({json:{fresh,pending,
   history:posts.map(p=>({...item,result:p.decision,at:Math.floor(Date.now()/1000)}))}});
 });
 await page.goto("/hermes-brc");
 await page.getByText("Подтверждение операций HC-2 и HC-4").click();
 await page.getByRole("button",{name:"Проверить запросы"}).click();
 await expect(page.getByText(item.description)).toBeVisible();
 return posts;
}

for(const width of [320,393,768,1440,1920]){
 test("exact owner decision "+width,async({page},info)=>{
  await page.setViewportSize({width,height:900});
  const posts=await open(page);
  expect(posts).toHaveLength(0);
  await page.getByText("ID и контрольные суммы").click();
  for(const key of ["id","digest","payload_sha256"])await expect(page.getByText(item[key])).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
  await info.attach("synthetic-owner-"+width+".png",{body:await page.locator(".oc-approvals").screenshot(),contentType:"image/png"});
  const allow=width!==393;
  await page.getByRole("button",{name:allow?"Разрешить один раз":"Отклонить",exact:true}).click();
  await expect(page.getByText("Нет запросов на подтверждение.")).toBeVisible();
  await page.locator(".oc-approvals ol summary").click();
  await expect(page.getByText(item.payload_sha256)).toBeVisible();
  expect(posts).toEqual([{id:item.id,digest:item.digest,decision:allow?"approve":"deny"}]);
 });
}
test("expired and old sessions cannot decide",async({page})=>{
 const posts=await open(page,{fresh:false,seconds:-10});
 await expect(page.getByText("Запрос истёк")).toBeVisible();
 await expect(page.getByRole("link",{name:/войдите через GitHub/})).toHaveAttribute("href","/auth/github/start");
 await expect(page.locator(".oc-decisions")).toHaveCount(0);
 expect(posts).toHaveLength(0);
});
test("no automatic retry after uncertain result",async({page})=>{
 const posts=await open(page,{fail:true});
 await page.getByRole("button",{name:"Разрешить один раз"}).click();
 await expect(page.getByText(/Решение не подтверждено/)).toBeVisible();
 await expect(page.locator(".oc-decisions")).toHaveCount(0);
 expect(posts).toHaveLength(1);
});
test("an empty active queue polls for new decisions without submission",async({page})=>{
 const posts=await open(page,{empty:true});
 expect(posts).toHaveLength(0);
});
