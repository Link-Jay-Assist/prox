import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import test from 'node:test';

const js = readFileSync(new URL('../src/index.js',import.meta.url),'utf8');
const withoutImports = s => s.replace(/^import .*;$/gm,'');
const routes = new Map(), logs = [], calls = [];
const dummy = 'local-fixture-not-a-production-key';
const quiet = { log: (...args)=>logs.push(args), error: (...args)=>logs.push(args) };
const nothing = () => {};
const app = {get:(path,...handlers)=>routes.set(path,handlers),post:nothing,listen:nothing,
  use:nothing,set:nothing,disable:nothing};
const express = Object.assign(()=>app,{json:nothing});
const tokens = {};
const morgan = Object.assign(()=>{}, {token:(key,cb)=>tokens[key]=cb});
const runtime = { console:quiet, AbortController, setTimeout, clearTimeout, URL, Response, Request };
vm.runInNewContext(withoutImports(js), {
  ...runtime, Buffer, crypto, express, helmet:nothing, cors:nothing, morgan,
  setGlobalDispatcher:nothing, Agent:class {}, RateLimiterMemory:class {},
  process:{env:{API_SECRET:dummy, FM_USER:'local',FM_PASS:'local',FM_DB:'local',FM_HOST:'https://mock.invalid'}},
  ureq:async url=>{
    calls.push(url);
    const response=url.endsWith('/sessions')?{token:'test-fm'}:
      {data:[{fieldData:{debiteurNummer:'101',productNummerIntern:'101'},recordId:'101',portalData:{}}]};
    return {statusCode:200,body:{text:async()=>JSON.stringify({messages:[{code:'0'}],response})}};
  }
});
const cases = {debiteur:'/debiteur/search',debiteurAddress:'/debiteur/address',
  servicebon:'/servicebon/search', product:'/product/search'};
async function runRoute(path,auth) {
  const handlers=routes.get(path);
  const req={header:k=>k==='Authorization'?auth:undefined,query:{q:'proef',debiteurNummer:'101'}};
  const res={headers:{},code:200,set(k,v){this.headers[k]=v;return this;},
    status(c){this.code=c;return this;},json(data){this.data=data;return this;}};
  let index=0;
  const next=()=>handlers[index++](req,res,next);
  await next();
  return res;
}
for(const path of Object.values(cases)){
  for(const [label,auth] of [['ontbrekende sleutel',undefined],['verkeerde sleutel','Bearer invalid']]) {
    test(path+' weigert '+label+' vóór FileMaker', async()=>{
      const n=calls.length;
      const res=await runRoute(path,auth);
      assert.equal(res.code,401); assert.equal(calls.length,n);
      assert.equal(res.headers['Cache-Control'],'no-store');
    });
  }
  test(path+' accepteert de gedeelde testsleutel',async()=>{
    const n=calls.length;
    const res=await runRoute(path,'Bearer '+dummy);
    assert.equal(res.code,200);assert.ok(calls.length>n);
    assert.equal(res.headers['Cache-Control'],'no-store');
  });
}
test('Route zonder zoekterm in toegangslog',()=>{
  assert.equal(tokens['route-only']({route:{path:cases.product},url:cases.product+'?q=proef'}),cases.product);
  assert.ok(!js.includes('morgan("tiny")'));
});
test('Geen zoekterm of tokens in de testlogs',()=>{
  for(const value of ['proef',dummy,'user-session']) assert.ok(!JSON.stringify(logs).includes(value));
});
