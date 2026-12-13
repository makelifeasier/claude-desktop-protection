'use strict';
// The monitor passes the Cage secret only through the inherited stdin pipe.
const fs = require('node:fs');
const crypto = require('node:crypto');
const http = require('node:http');
const tls = require('node:tls');
const net = require('node:net');
const readline = require('node:readline');
const { performance } = require('node:perf_hooks');

function classify(body, plan) {
  const fields = new Map();
  for (const line of body.trim().split(/\r?\n/)) {
    const split = line.indexOf('=');
    if (split < 1 || fields.has(line.slice(0, split))) return 'InvalidResponse';
    fields.set(line.slice(0, split), line.slice(split + 1));
  }
  const address = fields.get('ip'), country = fields.get('loc');
  if (!net.isIP(address || '') || !/^[A-Z]{2}$/.test(country || '') ||
      fields.get('h') !== 'www.cloudflare.com' || !fields.get('tls')) return 'InvalidResponse';
  if (plan.country && country !== plan.country) return 'ExitMismatch';
  if (plan.ips.length && !plan.ips.some(ip => ip.toLowerCase() === address.toLowerCase())) return 'ExitMismatch';
  return 'Match';
}
class Gate {
  constructor(plan, drain, requestReview) {
    this.plan = plan;
    this.drain = drain;
    this.requestReview = requestReview;
    this.sequence = 0;
    this.pendingReview = 0;
    this.state = 'Checking';
    this.reason = 'Startup';
    this.streak = 0;
    this.last = null;
    this.valid = 0;
    this.accepting = false;
  }
  isolate(reason) {
    this.state = 'Isolated';
    this.reason = reason;
    this.streak = this.valid = 0;
    this.accepting = false;
    this.pendingReview = 0;
    this.drain();
  }
  tick(now) {
    if (this.valid && (now >= this.valid || Date.now() < this.last || Date.now() - this.last >= this.plan.validMs)) {
      this.isolate('Expired');
    }
  }
  sample(result, now) {
    this.tick(now);
    if (result === 'ExitMismatch' || result === 'CageFailure' || result === 'InvalidResponse') {
      this.isolate(result); return;
    }
    if (result !== 'Match') {
      this.state = this.valid ? 'Checking' : 'Isolated';
      this.reason = 'ProbeTimeout';
      this.streak = 0;
      // Only basic mode tolerates a transient failure. It allows established traffic only until the verified window ends.
      if (this.plan.strict || !this.valid || !this.accepting) this.isolate('ProbeTimeout');
      return;
    }
    this.last = Date.now();
    this.streak++;
    if (this.accepting) {
      this.state = 'Ready';
      this.reason = 'Verified';
      this.valid = now + this.plan.validMs;
    } else if (this.streak >= this.plan.recovery) {
      // The monitor may be stalled or still checking an older observation.
      // Only an explicit response to this request can enable forwarding.
      this.state = 'Checking';
      this.reason = 'AwaitingReview';
      this.valid = now + this.plan.validMs;
      if (!this.pendingReview) {
        this.pendingReview = ++this.sequence;
        this.requestReview(this.pendingReview);
      }
    } else {
      this.state = 'Checking';
      this.reason = 'Recovering';
    }
  }
  reviewed(sequence, now) {
    this.tick(now);
    if (!this.pendingReview || sequence !== this.pendingReview || this.streak < this.plan.recovery) return;
    this.pendingReview = 0;
    this.accepting = true;
    this.state = 'Ready';
    this.reason = 'Verified';
  }
  canConnect(now) { this.tick(now); return this.state === 'Ready' && this.accepting && now < this.valid; }
}

function tunnel(plan, host, done) {
  const auth = 'Basic ' + Buffer.from(plan.auth, 'utf8').toString('base64');
  const request = http.request({
    host: '127.0.0.1', port: plan.cagePort, method: 'CONNECT', path: host,
    headers: { Host: host, 'Proxy-Authorization': auth }, agent: false, timeout: 8000
  });
  request.once('timeout', () => request.destroy());
  request.once('error', () => done(null));
  request.once('connect', (response, upstream, head) => {
    if (response.statusCode !== 200) { upstream.destroy(); done(null); return; }
    done(upstream, head);
  });
  request.end();
  return request;
}

function probe(plan, accepting) {
  const host = 'www.cloudflare.com';
  return new Promise(resolve => {
    let settled = false, secure, request;
    // Cold connections can take longer while forwarding is already closed.
    const timer = setTimeout(() => finish('Timeout'), plan.strict && accepting ? 3000 : 7500);
    function finish(result) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (request) request.destroy();
      if (secure) secure.destroy();
      resolve(result);
    }
    request = tunnel(plan, host + ':443', (stream, head) => {
      if (!stream) return finish('CageFailure');
      if (settled || head.length) { stream.destroy(); return finish('InvalidResponse'); }
      secure = tls.connect({socket: stream, servername: host, rejectUnauthorized: true,
        minVersion: 'TLSv1.2', ALPNProtocols: ['http/1.1']});
      secure.once('error', () => finish('InvalidResponse'));
      secure.once('secureConnect', () => {
        if (settled || !secure.authorized) return finish('InvalidResponse');
        // Reuse this exact validated TLS connection. Never let Node resolve the observer directly.
        const check = http.request({host, path: '/cdn-cgi/trace', createConnection: () => secure,
          headers: { Host: host, Connection: 'close', 'Cache-Control': 'no-cache' }}, reply => {
          if (reply.statusCode !== 200 || reply.socket !== secure) return finish('InvalidResponse');
          let body = '';
          reply.setEncoding('ascii');
          reply.on('data', chunk => {
            body += chunk;
            if (body.length > 8192) finish('InvalidResponse');
          });
          reply.once('error', () => finish('InvalidResponse'));
          reply.once('end', () => finish(classify(body, plan)));
        });
        check.once('error', () => finish('InvalidResponse'));
        check.end();
      });
    });
  });
}

function start(plan, lines) {
  if (typeof plan.strict !== 'boolean' || !Number.isInteger(plan.pid) || plan.pid < 1 || !/^[a-f0-9]{64}$/.test(plan.hash) ||
      !/^[A-F0-9]{64}$/.test(plan.configHash) || !/^cage:[a-zA-Z0-9+_=/.-]+$/.test(plan.auth) ||
      ![plan.relayPort,plan.cagePort].every(n => Number.isInteger(n) && n >= 1024 && n <= 65535) ||
      plan.relayPort === plan.cagePort || !Array.isArray(plan.ips) || !plan.ips.every(x=>net.isIP(x)) ||
      (!plan.ips.length && !plan.country) || (plan.country && !/^[A-Z]{2}$/.test(plan.country)) ||
      !Number.isInteger(plan.recovery) || plan.recovery < 2 || plan.recovery > 10 ||
      !Number.isInteger(plan.intervalMs) || plan.intervalMs < 5000 || plan.intervalMs > 20000 ||
      !Number.isInteger(plan.validMs) || plan.validMs < 2*plan.intervalMs || plan.validMs > 3600000)
    throw new Error('Invalid relay configuration');
  if (plan.strict) plan.validMs = Math.min(plan.validMs,6000);
  const sockets = new Set();
  const pending = new Set();
  let heartbeat = performance.now(), heartbeatWall = Date.now(), closed = false;
  function drain() {
    for (const req of pending) req.destroy();
    for (const socket of sockets) socket.destroy();
  }
  function track(socket) {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  }
  function routeUnchanged() {
    try {
      process.kill(plan.pid,0);
      const stat = fs.statSync(plan.file);
      return stat.size < 16*1024*1024 && crypto.createHash('sha256').update(fs.readFileSync(plan.file)).digest('hex') === plan.hash;
    } catch {return false;}
  }
  const gate = new Gate(plan, drain, id => process.stdout.write('review:'+id+'\n'));
  const server = http.createServer((req,res) => {
    if (req.method !== 'GET' || req.url !== '/.well-known/cdp-v1') { res.writeHead(405).end(); return; }
    if (!healthy()) { res.writeHead(503).end(); return; }
    const body = JSON.stringify({SchemaVersion:1,State:gate.state,Reason:gate.reason,
      ConfigHash:plan.configHash,RouteHash:plan.hash,CagePid:plan.pid,
      CheckedUtc:gate.last ? new Date(gate.last).toISOString() : null,
      ValidUntilUtc:gate.valid ? new Date(gate.last + plan.validMs).toISOString() : null});
    res.writeHead(200,{'Content-Type':'application/json','Content-Length':Buffer.byteLength(body),
      'Cache-Control':'no-store',Connection:'close'}).end(body);
  });
  function halt(){
    if (closed) return;
    closed = true;
    gate.isolate('OwnerLost');
    server.close();
    process.exitCode=1;
    setImmediate(() => process.exit(1));
  }
  function healthy(){
    if (closed || performance.now()-heartbeat > 15000 || Math.abs(Date.now()-heartbeatWall) > 15000 || !routeUnchanged()) { halt(); return false; }
    gate.tick(performance.now());
    return true;
  }
  lines.on('line', line => {
    const review=/^reviewed:([1-9][0-9]{0,14})$/.exec(line);
    if ((line !== 'checked' && !review) || !healthy()) { halt();return; }
    if (review) gate.reviewed(Number(review[1]),performance.now());
    heartbeat=performance.now();
    heartbeatWall=Date.now();
  });
  lines.once('close',halt);
  server.on('connection',track);
  server.on('connect',async (req,client,head)=>{
    client.on('error',()=>client.destroy());
    if (!/^(?:[a-z0-9.-]{1,253}|\[[a-f0-9:]+\]):443$/i.test(req.url) ||
        !healthy() || !gate.canConnect(performance.now())) {client.destroy();return;}
    // No destination, CONNECT payload or buffered TLS data leaves before verification.
    if (plan.strict) {
      await check();
      if (client.destroyed || !healthy() || !gate.canConnect(performance.now())) {
        client.destroy();return;
      }
    }
    const request=tunnel(plan,req.url,(upstream,upstreamHead)=>{
      pending.delete(request);
      if(!upstream){client.destroy();return;}
      if (client.destroyed || !healthy() || !gate.canConnect(performance.now())) {
        upstream.destroy();client.destroy();return;
      }
      track(upstream);
      client.once('close',()=>upstream.destroy());
      upstream.once('close',()=>client.destroy());
      upstream.on('error',()=>client.destroy());
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstream.write(head);
      if (upstreamHead.length) client.write(upstreamHead);
      upstream.pipe(client).pipe(upstream);
    });
    pending.add(request);
    client.once('close',()=>{pending.delete(request);request.destroy();});
  });
  server.once('error',halt);
  // A burst of CONNECTs shares one outstanding observation. Serialize with
  // background probes so late results cannot undo a more recent isolation.
  let inFlight, timer;
  function check(){
    if (inFlight) return inFlight;
    if (timer) clearTimeout(timer);
    inFlight = observe().catch(halt).finally(()=>{inFlight=null;});
    return inFlight;
  }
  async function observe(){
    if(!healthy()) return;
    const result = await probe(plan, gate.accepting);
    if (!healthy()) return;
    gate.sample(result,performance.now());
    const cadence = plan.strict ? 2000 : Math.min(plan.intervalMs*2, plan.validMs/2, 20000);
    timer = setTimeout(check,gate.state==='Ready' ? cadence : 2000);
  }
  server.listen({host:'127.0.0.1',port:plan.relayPort,exclusive:true},check);
  setInterval(healthy,1000).unref();
}

if (require.main === module) {
  const lines=readline.createInterface({input:process.stdin,crlfDelay:Infinity});
  lines.once('line',line=>{
    try {start(JSON.parse(line.replace(/^\uFEFF/,'')),lines);}
    catch {process.exit(1);}
  });
} else { module.exports={ Gate,classify }; }
