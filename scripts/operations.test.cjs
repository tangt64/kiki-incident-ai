const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
function elem(){return {children:[],dataset:{},append(...n){this.children.push(...n)},setAttribute(){},addEventListener(){}}}
test('100-node groups, saved favorites, and paging preserve every matching node',()=>{
 const filters={'fleet-dimension':{value:'role'},'fleet-value':{value:'web'}};
 const ctx=vm.createContext({document:{addEventListener(){},getElementById:k=>filters[k]},localStorage:{getItem:()=>JSON.stringify(['node-2'])}});
 vm.runInContext(fs.readFileSync('web/watch-panel.js','utf8').split('function watchElement')[0],ctx);vm.runInContext(fs.readFileSync('web/operations.js','utf8'),ctx);
 vm.runInContext("fleetProfiles=Object.fromEntries(Array.from({length:100},(_,i)=>['node-'+i,{role:i%2?'app':'web'}]))",ctx);
 const rows=Array.from({length:100},(_,i)=>({host:'node-'+i,status:'normal',at:new Date().toISOString()}));const found=new Set();for(let page=0;page<5;page++){const r=ctx.watchFleetPage(rows,{},{page});for(const n of r.items)found.add(n.host)}assert.equal(found.size,50);assert.equal(ctx.fleetMatches('node-2','favorite','yes'),true);assert.equal(ctx.fleetMatches('node-3','favorite','yes'),false);
});
test('AI evidence panel links the original incident and preserves limits',()=>{
 const ctx=vm.createContext({document:{addEventListener(){},createElement:()=>elem()},localStorage:{getItem:()=>null},window:{}});vm.runInContext(fs.readFileSync('web/operations.js','utf8'),ctx);const row=elem();ctx.renderAnswerGrounding(row,{grounding:{as_of:new Date().toISOString(),incident_ids:['inc-1'],evidence_ids:['ev-1'],limits:['복구 검증 기록 없음']}});const box=row.children[0];assert.equal(box.children[1].href,'#incidents');assert.match(box.children[2].textContent,/ev-1/);assert.match(box.children[2].textContent,/복구 검증 기록 없음/);
});
test('blocked autopilot renders its actionable link without breaking activity rows',()=>{
 const list=elem();const ctx=vm.createContext({document:{createElement:()=>elem(),addEventListener(){}},window:{addEventListener(){}},setInterval(){},$:()=>({value:'all'}),partialRegion:()=>list,commitPartial(){},conversationRoles:{}});vm.runInContext(fs.readFileSync('web/autopilot-dashboard.js','utf8'),ctx);vm.runInContext("autopilotData={decisions:[{id:'inc-1',host:'node-1',state:'blocked',reason:'SSH 확인 필요',next:'접속 정보 저장',action_url:'#nodes',action_label:'노드 접속 설정 확인'}]};renderAutopilotDecisions()",ctx);assert.ok(list.children[0].children.some(n=>n.href==='#nodes'));assert.ok(!fs.readFileSync('web/autopilot-dashboard.js','utf8').split('function renderAutopilotDecisions')[0].includes('if(v.action_url)'));
});
test('new UI files are loaded, and @ selection has a bounded summary request',()=>{
 const html=fs.readFileSync('web/index.html','utf8');for(const asset of ['operations.js','operations.css'])assert.match(html,new RegExp(asset.replace('.','\\.')));assert.match(fs.readFileSync('web/incident-mentions.js','utf8'),/\/reference/);assert.match(fs.readFileSync('web/operations.js','utf8'),/view=summary/);assert.match(fs.readFileSync('web/operations.js','utf8'),/daybreak\/workflow\?limit=20/);
});
