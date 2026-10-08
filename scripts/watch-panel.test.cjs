const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const source=fs.readFileSync(path.join(__dirname,'../web/watch-panel.js'),'utf8').split('function watchElement')[0];
const ctx=vm.createContext({});vm.runInContext(source,ctx);

test('500 nodes remain reachable through pages and active/fault nodes come first',()=>{
 const at=new Date().toISOString(),rows=Array.from({length:500},(_,i)=>({host:'node-'+i,at,status:i===499?'critical':'normal'}));
 const works=new Map([['node-400',{active:true}]]),seen=new Set();
 for(let page=0;page<42;page++){const r=ctx.watchFleetPage(rows,{},{page,works});assert.ok(r.items.length<=12);for(const x of r.items)seen.add(x.host)}
 assert.equal(seen.size,500);const first=ctx.watchFleetPage(rows,{},{page:0,works});assert.equal(first.items[0].host,'node-400');assert.equal(first.items[1].host,'node-499');
 const selected=ctx.watchFleetPage(rows,{},{selectedHost:'node-499',page:41,works});assert.equal(selected.items.length,1);assert.equal(selected.page,0);
 assert.equal(ctx.watchState({status:'unknown',at:'0001-01-01T00:00:00Z'},{}),'unknown');
});
test('old healthy observations are shown as stale instead of current normal',()=>{
 const now=Date.now();assert.equal(ctx.watchState({at:new Date(now-240000).toISOString(),status:'normal'},{interval_seconds:60},now),'stale');
 assert.equal(ctx.watchState({at:new Date(now-10000).toISOString(),status:'critical'},{interval_seconds:60},now),'critical');
 assert.equal(ctx.watchState({status:'normal'},{interval_seconds:60},now),'stale');
});
test('missing measurements remain unknown and a measured zero stays valid',()=>{
 for(const value of [null,undefined,NaN,Infinity,-1,'0'])assert.equal(ctx.watchMetric(value),null);
 assert.equal(ctx.watchMetric(0),0);assert.equal(ctx.watchMetric(42.5),42.5);
});
