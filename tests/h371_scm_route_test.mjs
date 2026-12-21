import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {Readable} from 'node:stream';
import {once} from 'node:events';
import {ownerWindow} from '../scripts/h371_scm_route.mjs';

const route = ownerWindow();
const name = 'H454 Windows SCM read-only';
const start = {client_name:name};
const poll = {device_code:'x'.repeat(32),name,platform:'win32'};
let count = 0;
const server = createServer((req,res)=>{
  count++;
  req.resume();
  res.end(JSON.stringify(req.url==='/device/start'
    ? {user_code:'ABCD-EFGH',device_code:poll.device_code,interval:1,expires_in:100}
    : {device_id:'h454-win-scm-'+'a'.repeat(32),device_token:'brc_dev_'+'x'.repeat(48),
       token_type:'bearer',ws_url:'wss://mcp.mikemoore.top/ws'}));
});
server.listen(0,'127.0.0.1');
await once(server,'listening');
async function run(path,data,ip='127.0.0.1') {
  const b = Buffer.from(JSON.stringify(data));
  const req = Readable.from([b]);
  const headers = {host:'brc-agent.internal:3001','content-type':'application/json','content-length':String(b.length)};
  Object.assign(req,{headers,rawHeaders:Object.entries(headers).flat(),url:'/device/'+path,
    socket:{remoteAddress:ip,encrypted:true},method:'POST',httpVersion:'1.1'});
  let result;
  await route(req,{writeHead(n){result=n;},end(){}},server.address().port,'127.0.0.1');
  return result;
}
try {
  assert.equal(await run('start',start,'127.0.0.2'),403);
  assert.equal(await run('start',{client_name:'other'}),403);
  assert.equal(await run('start',start),200);
  assert.equal(await run('start',start),403);
  assert.equal(await run('poll',{...poll,device_id:'other'}),403);
  assert.equal(await run('poll',poll),200);
  assert.equal(await run('poll',poll),403);
  assert.equal(count,2);
} finally {server.close();}
