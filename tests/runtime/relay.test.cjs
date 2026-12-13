'use strict';
// All sockets, file checks, timers and the Cage process are synthetic.
// Supplying a network or process module outside the whitelist is an error.
const test = require('node:test');
const assert = require('node:assert/strict');
const {EventEmitter} = require('node:events');
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto');
const {Gate,classify} = require('../../src/relay.cjs');
const source = fs.readFileSync(require.resolve('../../src/relay.cjs'),'utf8');
const digest = crypto.createHash('sha256').update('route').digest('hex');
const policy = {
  pid:99,file:'fixture.yaml',hash:digest,configHash:'A'.repeat(64),auth:'cage:fixture',
  cagePort:17896,relayPort:18447,strict:true,ips:['203.0.113.18'],country:'US',
  intervalMs:15000,validMs:60000,recovery:2
};
const trace='h=www.cloudflare.com\nip=203.0.113.18\nloc=US\ntls=TLSv1.3\n';
test('the HTTPS observer must return valid, unique fields and satisfy every configured constraint',()=>{
  assert.equal(classify(trace,policy),'Match');
  assert.equal(classify(trace.replace('US','JP'),policy),'ExitMismatch');
  assert.equal(classify(trace.replace('.18','.19'),policy),'ExitMismatch');
  assert.equal(classify(trace.replace('.18','.19'),{...policy,ips:[]}),'Match');
  assert.equal(classify(trace.replace('US','JP'),{...policy,country:''}),'Match');
  for(const bad of [trace+'loc=US\n',trace.replace('203.0.113.18','foo'),trace.replace('www.cloudflare.com','example.invalid'),''])
    assert.equal(classify(bad,policy),'InvalidResponse');
});
test('a transient timeout blocks new traffic, drains after expiry and requires consecutive recovery samples',()=>{
  let drains=0;
  const reviews=[];
  const gate=new Gate({...policy,strict:false},()=>drains++,id=>reviews.push(id));
  assert.equal(gate.canConnect(0),false);
  gate.sample('Match',1);
  gate.sample('Timeout',2);
  gate.sample('Match',3);
  assert.equal(gate.canConnect(3),false);
  gate.sample('Match',4);
  assert.equal(gate.canConnect(4),false);
  gate.reviewed(reviews.at(-1),4);
  assert.equal(gate.canConnect(4),true);
  const before=drains;
  gate.sample('Timeout',10000);
  assert.equal(gate.canConnect(10000),false);
  gate.tick(60003);
  assert.equal(drains,before);
  gate.tick(60004);
  assert.equal(drains,before+1);
  gate.sample('Match',62004);
  assert.equal(gate.canConnect(62004),false);
  gate.sample('Match',64004);
  assert.equal(gate.canConnect(64004),false);
  gate.reviewed(reviews.at(-1),64004);
  assert.equal(gate.canConnect(64004),true);
  for(const fail of ['ExitMismatch','CageFailure','InvalidResponse']){
    gate.sample(fail,65000);
    assert.equal(gate.state,'Isolated');
    assert.equal(gate.canConnect(65000),false);
    gate.sample('Match',65001);
    assert.equal(gate.canConnect(65001),false);
  }
});
class Socket extends EventEmitter {
  constructor(){super();this.destroyed=false;this.frames=[];}
  destroy(){if(!this.destroyed){this.destroyed=true;this.emit('close');}}
  write(data){this.frames.push(data);}
  pipe(s){return s;}
}
async function fixture(behaviour='Match', changes={},autoReview=true){
  let server, activeClock=0, health, destroyed=false, route='route', owner=true, outcome=behaviour;
  const stdin=new EventEmitter(), exited=[], timers=[], requests=[], tunnels=[], reviews=[];
  class Clock extends Date { static now(){return 1700000000000+activeClock;} }
  const network={
    createServer(handler){
      server=new EventEmitter();
      server.on('request',handler);
      server.close=()=>{destroyed=true;};
      server.listen=async (address,ready)=>{
        assert.equal(address.host,'127.0.0.1');
        assert.equal(address.port,policy.relayPort);
        assert.equal(address.exclusive,true);
        await ready();
      };
      return server;
    },
    request(options,response){
      const req=new Socket();
      requests.push(options);
      req.end=()=>queueMicrotask(()=>{
        if(options.method==='CONNECT'){
          assert.equal(options.host,'127.0.0.1');
          assert.equal(options.port,policy.cagePort);
          assert.equal(options.agent,false);
          assert.equal(options.headers['Proxy-Authorization'],'Basic '+Buffer.from(policy.auth).toString('base64'));
          const observer=options.path==='www.cloudflare.com:443';
          if(observer && outcome==='Timeout')return;
          if(observer && outcome==='CageFailure'){req.emit('error',new Error('fixture'));return;}
          const stream=new Socket();
          tunnels.push(stream);
          req.emit('connect',{statusCode:200},stream,Buffer.alloc(0));
        }else{
          assert.equal(options.host,'www.cloudflare.com');
          assert.equal(options.path,'/cdn-cgi/trace');
          assert.equal(options.headers['Proxy-Authorization'],undefined);
          const socket=options.createConnection();
          assert.ok(socket.authorized);
          const reply=new EventEmitter();
          reply.socket=outcome==='WrongSocket'?new Socket():socket;
          reply.statusCode=200;
          reply.setEncoding=()=>{};
          response(reply);
          reply.emit('data',outcome==='Mismatch'?trace.replace('US','JP'):trace);
          reply.emit('end');
        }
      });
      return req;
    }
  };
  const libraries={
    'node:http':network,
    'node:readline':{createInterface:()=>stdin},
    'node:tls':{connect(options){
      assert.equal(options.socket,tunnels.at(-1));assert.equal(options.rejectUnauthorized,true);
      assert.equal(options.servername,'www.cloudflare.com');
      const secure=new Socket();secure.authorized=outcome!=='InvalidTLS';
      queueMicrotask(()=>secure.emit('secureConnect'));return secure;
    }},
    'node:net':{isIP:require('node:net').isIP},
    'node:crypto':{createHash:crypto.createHash},
    'node:fs':{statSync:()=>({size:route.length}),readFileSync:()=>route},
    'node:perf_hooks':{performance:{now:()=>activeClock}}
  };
  const main={}, loader=name=>{if(!Object.hasOwn(libraries,name))throw Error('unexpected dependency');return libraries[name];};
  loader.main=main;
  const runtime={
    Date:Clock,Buffer,require:loader,module:main,
    process:{stdin,stdout:{write(command){
      assert.match(command,/^review:[1-9][0-9]*\n$/);
      const id=Number(command.slice(7));
      reviews.push(id);
      if(autoReview)queueMicrotask(()=>stdin.emit('line','reviewed:'+id));
    }},exit:n=>exited.push(n),kill(pid,sig){assert.equal(pid,policy.pid);assert.equal(sig,0);if(!owner)throw Error('gone');}},
    setTimeout(fn,delay){const t={fn,delay};timers.push(t);return t;},
    clearTimeout(t){t.cleared=true;},setImmediate:fn=>fn(),
    setInterval(fn,ms){assert.equal(ms,1000);health=fn;return {unref(){}};}
  };
  vm.runInNewContext(source,runtime);
  const flush=()=>new Promise(resolve=>setImmediate(resolve));
  stdin.emit('line',JSON.stringify({...policy,...changes}));
  await flush();
  return {
    requests,exited,tunnels,reviews,
    outcome(value){outcome=value;},
    heartbeat(){stdin.emit('line','checked');},
    reviewed(id){stdin.emit('line','reviewed:'+id);},
    status(){
      let data;
      server.emit('request',{method:'GET',url:'/.well-known/cdp-v1'},
        {writeHead(status){assert.equal(status,200);return this;},end(body){data=JSON.parse(body);}});
      assert.ok(!JSON.stringify(data).includes(policy.auth));
      return data;
    },
    async advance(what,delay){
      outcome=what;
      const next=timers.find(t=>!t.cleared&&!t.used);
      assert.equal(next.delay,delay);next.used=true;
      while(delay>5000){activeClock+=5000;delay-=5000;stdin.emit('line','checked');}
      activeClock+=delay;stdin.emit('line','checked');next.fn();await flush();
    },
    async connect(url='example.invalid:443'){
      const client=new Socket();server.emit('connection',client);
      server.emit('connect',{url},client,Buffer.alloc(0));await flush();
      return client;
    },
    lose(cause){
      if(cause==='route')route+='changed';
      if(cause==='process')owner=false;
      if(cause==='pipe')stdin.emit('close');
      if(cause==='watchdog')activeClock+=15001;
      health();assert.equal(destroyed,true);assert.deepEqual(exited,[1]);
    }
  };
}
test('after two real relay probe code paths, CONNECT is forwarded to Cage and drained on a mismatch',async()=>{
  const f=await fixture();
  assert.equal(f.status().State,'Checking');
  assert.equal((await f.connect()).destroyed,true);
  await f.advance('Match',2000);
  assert.equal(f.status().State,'Ready');
  await f.advance('Match',2000);
  for(const target of ['example.invalid:80','example.invalid:53','user@example.invalid:443','host:443\r\n'])
    assert.equal((await f.connect(target)).destroyed,true);
  const client=await f.connect();
  const upstream=f.tunnels.at(-1);
  assert.equal(client.destroyed,false);
  assert.match(client.frames[0],/200 Connection Established/);
  await f.advance('Mismatch',2000);
  assert.equal(client.destroyed,true);assert.equal(upstream.destroyed,true);
  assert.equal(f.status().State,'Isolated');
  assert.equal((await f.connect()).destroyed,true);
  await f.advance('Match',2000);
  assert.equal((await f.connect()).destroyed,true);
  await f.advance('Match',2000);
  assert.equal((await f.connect()).destroyed,false);
});
test('simultaneous CONNECTs share only the pending probe, never the previous answer',async()=>{
  const f=await fixture();
  await f.advance('Match',2000);
  const count=()=>f.requests.filter(r=>r.path==='www.cloudflare.com:443').length;
  const initial=count();
  const clients=await Promise.all([f.connect(),f.connect()]);
  assert.equal(count(),initial+1);
  assert.ok(clients.every(c=>!c.destroyed && c.frames.length===1));
  await f.connect();
  assert.equal(count(),initial+2);
});
test('a strict timeout drains existing connections on the first failure',async()=>{
  const f=await fixture();
  await f.advance('Match',2000);
  const client=await f.connect();
  assert.equal(client.destroyed,false);
  await f.advance('Timeout',2000);
  await f.advance('Timeout',3000);
  assert.equal(f.status().State,'Isolated');
  assert.equal(f.status().ValidUntilUtc,null);
  assert.equal(client.destroyed,true);
});
test('a new CONNECT detects a changed exit before the next timer and never submits the target',async()=>{
  const f=await fixture();
  await f.advance('Match',2000);
  const old=await f.connect();
  f.outcome('Mismatch');
  const client=await f.connect('private.invalid:443');
  assert.equal(f.requests.some(r=>r.path==='private.invalid:443'),false);
  assert.equal(client.destroyed,true);
  assert.equal(old.destroyed,true);
  assert.equal(f.status().State,'Isolated');
});
for(const reason of ['InvalidTLS','WrongSocket','CageFailure']){
  test('untrusted observer response is refused for '+reason,async()=>{
    const f=await fixture(reason);
    assert.equal(f.status().State,'Isolated');
    assert.equal((await f.connect()).destroyed,true);
  });
}
for(const reason of ['route','process','pipe','watchdog']){
  test('active streams close on loss of '+reason,async()=>{
    const f=await fixture();
    await f.advance('Match',2000);
    const client=await f.connect(),upstream=f.tunnels.at(-1);
    f.lose(reason);
    assert.equal(client.destroyed,true);assert.equal(upstream.destroyed,true);
  });
}
test('a heartbeat or stale review cannot reopen the listener on startup or after isolation',async()=>{
  const f=await fixture('Match',{},false);
  await f.advance('Match',2000);
  assert.equal(f.status().Reason,'AwaitingReview');
  assert.deepEqual(f.reviews,[1]);
  f.heartbeat();
  assert.equal((await f.connect()).destroyed,true);
  f.reviewed(1);
  const client=await f.connect();
  assert.equal(client.destroyed,false);
  await f.advance('Mismatch',2000);
  assert.equal(client.destroyed,true);
  await f.advance('Match',2000);
  await f.advance('Match',2000);
  assert.deepEqual(f.reviews,[1,2]);
  f.reviewed(1);
  f.heartbeat();
  assert.equal((await f.connect()).destroyed,true);
  await f.advance('Mismatch',2000);
  f.reviewed(2);
  assert.equal(f.status().State,'Isolated');
  await f.advance('Match',2000);
  await f.advance('Match',2000);
  f.reviewed(3);
  assert.equal((await f.connect()).destroyed,false);
});
test('a timed out probe invalidates an outstanding review',async()=>{
  const f=await fixture('Match',{},false);
  await f.advance('Match',2000);
  await f.advance('Timeout',2000);
  await f.advance('Timeout',7500);
  f.reviewed(1);
  assert.equal((await f.connect()).destroyed,true);
  assert.equal(f.status().State,'Isolated');
});
test('the strict startup probe cannot forward new traffic while awaiting a slow observer',async()=>{
  const f=await fixture('Timeout',{intervalMs:5000,validMs:10000});
  assert.equal((await f.connect()).destroyed,true);
  await f.advance('Timeout',7500);
  assert.equal(f.status().State,'Isolated');
  assert.equal(f.status().Reason,'ProbeTimeout');
  assert.ok(f.requests.every(request=>request.path==='www.cloudflare.com:443'));
});
test('malformed configuration cannot start the listener',async()=>{
  for(const changes of [{ips:[],country:''},{recovery:1},{strict:'false'},{pid:0},{relayPort:policy.cagePort},{intervalMs:21000}]){
    const f=await fixture('Match',changes);
    assert.deepEqual(f.exited,[1]);assert.equal(f.requests.length,0);
  }
});
