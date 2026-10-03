const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
test('goal bubble reflects real active burst work and clears on pause or unknown state',()=>{
 const classes=new Set();const bubble={textContent:'',title:'',dataset:{},classList:{toggle(k,on){on?classes.add(k):classes.delete(k)},remove(k){classes.delete(k)}}};
 const ctx={document:{addEventListener(){},getElementById(){return null},querySelector(){return bubble},querySelectorAll(){return []}}};
 vm.createContext(ctx);vm.runInContext(fs.readFileSync('web/team-map.js','utf8'),ctx);
 const data={policy:{burst:true,enabled:true,paused:false,mode:'autonomous'},active_tasks:[{host:'node-1'}]};
 ctx.updateBurstBubble(data);assert.equal(bubble.textContent,'0% 목표로 자동 운행중');assert.ok(classes.has('burst-driving'));
 data.policy.paused=true;ctx.updateBurstBubble(data);assert.ok(!classes.has('burst-driving'));assert.ok(!bubble.textContent.includes('자동 운행중'));
 data.policy.paused=false;data.active_tasks=[];ctx.updateBurstBubble(data);assert.ok(!bubble.textContent.includes('자동 운행중'));
 data.active_tasks=[{host:'node-1'}];ctx.updateBurstBubble(data);ctx.teamActivityUnavailable();assert.equal(bubble.textContent,'상태 확인 불가');assert.ok(!classes.has('burst-driving'));
});
