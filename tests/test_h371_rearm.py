"""Exercise the generated WSS listener and real handler against a disposable relay."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from scripts.h371_scm_proxy_candidate import build_rearmable


class Rearm(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node required")
    def test_expired_signal_only(self):
        src = Path(__file__).resolve().parents[1] / "scripts"
        proxy = build_rearmable((src / "h454_wss_relay_proxy.mjs").read_bytes().replace(b"\r\n", b"\n"))
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "proxy.mjs").write_bytes(proxy)
            shutil.copyfile(src / "h371_scm_route.mjs", Path(tmp) / "h371_scm_route.mjs")
            subprocess.run(["node", "--input-type=module", "-e", """
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {Readable} from 'node:stream';
import {once} from 'node:events';
import {createProxy} from './proxy.mjs';
let clock=0, calls=0;
Object.defineProperty(performance,'now',{value:()=>clock});
const relay=createServer((req,res)=>{
  calls++;
  req.resume();
  res.end(JSON.stringify({user_code:'ABCD-EFGH',device_code:'x'.repeat(32),interval:1,expires_in:300}));
});
relay.listen(0,'127.0.0.1');
await once(relay,'listening');
const wss=createProxy({upstreamPort:relay.address().port,allowedPeer:'127.0.0.1',registerSCM:'local-once'});
const request=wss.listeners('request')[0];
async function start(){
  const data=JSON.stringify({client_name:'H454 Windows SCM read-only'});
  const headers={host:'brc-agent.internal:3001','content-type':'application/json','content-length':String(data.length)};
  const req=Object.assign(Readable.from([Buffer.from(data)]),{headers,rawHeaders:Object.entries(headers).flat(),
    url:'/device/start',method:'POST',httpVersion:'1.1',socket:{remoteAddress:'127.0.0.1',encrypted:true}});
  let status;
  await request(req,{writeHead(n){status=n},end(){}});
  return status;
}
try {
  assert.equal(wss.maxConnections,32);
  process.emit('SIGUSR2');
  assert.equal(await start(),200);
  clock=299999;
  process.emit('SIGUSR2');
  assert.equal(await start(),403);
  clock=300001;
  assert.equal(await start(),403);
  process.emit('SIGUSR2');
  assert.equal(await start(),200);
  assert.equal(await start(),403);
  assert.equal(calls,2);
} finally {relay.close();wss.close();}
"""], cwd=tmp, timeout=15, check=True)
