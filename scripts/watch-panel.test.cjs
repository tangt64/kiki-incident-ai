const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const source=fs.readFileSync(path.join(__dirname,'../web/watch-panel.js'),'utf8').split('function watchElement')[0];
const ctx=vm.createContext({});vm.runInContext(source,ctx);
test('old healthy observations are shown as stale instead of current normal',()=>{
 const now=Date.now();assert.equal(ctx.watchState({at:new Date(now-240000).toISOString(),status:'normal'},{interval_seconds:60},now),'stale');
 assert.equal(ctx.watchState({at:new Date(now-10000).toISOString(),status:'critical'},{interval_seconds:60},now),'critical');
 assert.equal(ctx.watchState({status:'normal'},{interval_seconds:60},now),'stale');
});
test('missing measurements remain unknown and a measured zero stays valid',()=>{
 for(const value of [null,undefined,NaN,Infinity,-1,'0'])assert.equal(ctx.watchMetric(value),null);
 assert.equal(ctx.watchMetric(0),0);assert.equal(ctx.watchMetric(42.5),42.5);
});
