const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');

test('task selection reaches older pages, loads code once, and polls without overwriting output',async()=>{
 const elements=new Map(),listeners=new Map(),timers=[],requests=[];
 class Element {
  constructor(tag='div'){this.tagName=tag;this.children=[];this.dataset={};this.value='';this.hidden=false;this.textContent='';this.disabled=false;this.parentElement=this;}
  set id(value){this._id=value;elements.set(value,this)}get id(){return this._id}
  append(...items){this.children.push(...items)}before(){}after(){}scrollIntoView(){}
  setAttribute(){}replaceChildren(...items){this.children=[...items]}
  addEventListener(name,fn){this[name]=fn}
  get childElementCount(){return this.children.length}
 }
 const document={hidden:false,createElement:tag=>new Element(tag),getElementById:id=>{if(!elements.has(id)){const e=new Element();e.id=id}return elements.get(id)}};
 const tasks=Array.from({length:65},(_,i)=>({id:'task-'+i,incident_id:'i-'+i,host:'n',unit:'x.service',engine:'shell',created_at:new Date(100000-i).toISOString(),status:'pending',kind:'repair',outcome:'ready',executable:true,fingerprint:'fingerprint',approved_by:'operator',runs:[],events:[]}));
 const context={document,location:{hash:'#tasks'},URLSearchParams,CustomEvent:class{constructor(type,init){this.type=type;this.detail=init.detail}},console,Date,setTimeout,clearTimeout,setInterval:fn=>timers.push(fn),loadIncidentActor:async()=>{},incidentActorName:()=> 'Operator',changedRender:()=>true,
  window:{addEventListener:(name,fn)=>listeners.set(name,fn),dispatchEvent:event=>listeners.get(event.type)?.(event)},
  call:async path=>{requests.push(path);const u=new URL(path,'http://example.test');if(u.pathname==='/api/tasks'){
   const selected=u.searchParams.get('selected');let offset=Number(u.searchParams.get('offset'));if(selected){const i=tasks.findIndex(t=>t.id===selected);offset=Math.floor(i/50)*50}
   return {items:tasks.slice(offset,offset+50).map(t=>({...t,code:''})),total:65,stored:65,counts:{pending:65},offset};
  }
  const t=tasks.find(t=>'/api/tasks/'+t.id===u.pathname);assert.ok(t,path);const full=!u.searchParams.has('view');return {task:{...t,code:full?'echo reviewed':''},incident:{title:'Incident',status:'approved',evidence:[]},messages:[]};}
 };
 vm.runInNewContext(fs.readFileSync('web/tasks.js','utf8'),context);
 const settle=async()=>{await new Promise(setImmediate)};await settle();
 assert.equal(elements.get('tasks-list').children.length,50);
 context.window.dispatchEvent(new context.CustomEvent('select-generated-task',{detail:'task-64'}));await settle();
 assert.equal(elements.get('task-detail').hidden,false);
 assert.equal(elements.get('tasks-list').children.length,15);
 assert.ok(elements.get('task-code'),elements.get('tasks-status').textContent+' '+requests.join(' '));
 assert.equal(elements.get('task-code').textContent,'echo reviewed');
 assert.equal(elements.get('task-run').disabled,false);
 elements.get('task-output').textContent='preserved command output';tasks[64].activity='verifying';tasks[64].outcome='verifying';
 await timers[0]();await settle();
 assert.equal(elements.get('task-output').textContent,'preserved command output');
 assert.equal(elements.get('task-run').disabled,true);
 assert.match(elements.get('task-meta').textContent,/복구 확인 중/);
 assert.equal(requests.filter(p=>p==='/api/tasks/task-64').length,1);
 assert.ok(requests.includes('/api/tasks/task-64?view=summary'));
});
