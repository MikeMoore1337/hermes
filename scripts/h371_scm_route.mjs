// Private one-shot registration window. No listener or automatic activation.
import { request as send } from 'node:http';
import { performance } from 'node:perf_hooks';

export function ownerWindow() {
  const end = performance.now() + 300000;
  let code = null, busy = false, started = false, next = 0, polls = 0;
  const name = 'H454 Windows SCM read-only';
  return async function registration(req, res, port, peer) {
    const reply = (status, data = {}) => {
      if (!res.headersSent && !res.destroyed) {
        res.writeHead(status, {'Cache-Control':'no-store','Content-Type':'application/json',Connection:'close'});
        res.end(JSON.stringify(data));
      }
    };
    const start = req.url === '/device/start';
    const headers = req.rawHeaders.filter((_,i)=>!(i%2)).map(h=>h.toLowerCase());
    const length = Number(req.headers['content-length']);
    if (busy || performance.now() >= end || req.socket.remoteAddress !== peer ||
        !req.socket.encrypted || req.method !== 'POST' || req.httpVersion !== '1.1' ||
        (!start && req.url !== '/device/poll') || new Set(headers).size !== headers.length ||
        headers.some(h=>!['host','content-type','content-length','accept','connection'].includes(h)) ||
        req.headers.host !== 'brc-agent.internal:3001' || req.headers['content-type'] !== 'application/json' ||
        !Number.isInteger(length) || length < 1 || length > 1024) return reply(403);
    busy = true;
    try {
      const read = async (stream, limit) => {
        let n = 0;
        const chunks = [];
        for await (const chunk of stream) {
          n += chunk.length;
          if (n > limit) throw Error();
          chunks.push(chunk);
        }
        return Buffer.concat(chunks).toString('utf8');
      };
      const raw = await read(req,1024);
      const body = JSON.stringify(start ? {client_name:name} : {device_code:code,name,platform:'win32'});
      if (raw !== body || performance.now() >= end ||
          (start ? started : (!code || performance.now()<next || ++polls>90))) return reply(403);
      started = true;
      const upstream = await new Promise((resolve,reject)=>{
        const out = send({host:'127.0.0.1',port,method:'POST',agent:false,path:req.url,
          headers:{Host:'brc-agent.internal','Content-Type':'application/json','Content-Length':body.length},
          signal:AbortSignal.timeout(5000)},resolve);
        out.on('error',reject);
        out.end(body);
      });
      const data = JSON.parse(await read(upstream,2048));
      if (performance.now() >= end) throw Error();
      const interval = data.interval;
      const valid = Number.isInteger(interval) && interval>=1 && interval<=20;
      if (start && upstream.statusCode===200 && valid &&
          typeof data.device_code==='string' && /^[A-Za-z0-9_-]{24,256}$/.test(data.device_code) &&
          typeof data.user_code==='string' && /^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}$/.test(data.user_code) &&
          Number.isInteger(data.expires_in) && data.expires_in>=30 && data.expires_in<=900) {
        code = data.device_code;
        return reply(200,{device_code:code,user_code:data.user_code,interval,
          expires_in:Math.min(data.expires_in,Math.floor((end-performance.now())/1000)),
          verification_uri:'',verification_uri_complete:''});
      }
      if (!start && upstream.statusCode===400 && data.error==='authorization_pending' && valid) {
        next = performance.now()+interval*1000;
        return reply(400,{error:'authorization_pending',interval});
      }
      code = null;
      if (!start && upstream.statusCode===200 && data.token_type==='bearer' &&
          data.ws_url==='wss://mcp.mikemoore.top/ws' && typeof data.device_id==='string' &&
          /^h454-win-scm-[0-9a-f]{32}$/.test(data.device_id) && typeof data.device_token==='string' &&
          /^brc_dev_[a-zA-Z0-9_-]{40,256}$/.test(data.device_token)) {
        return reply(200,{device_id:data.device_id,device_token:data.device_token,
          token_type:data.token_type,ws_url:data.ws_url});
      }
      reply(403);
    } catch { code = null; reply(502); }
    finally { busy = false; }
  };
}
