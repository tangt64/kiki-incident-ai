// Loaded only in the sandboxed console. No operating credential or server URL is used here.
(()=>{
 const {account,expiry}=document.currentScript.dataset
 const me={id:account,label:account,role:'demo',authenticated:true,expires_at:new Date(+expiry).toISOString()}
 const routes=['nodes','incidents','agent','history']
 // Scope the menu before the shared navigation builds its search index and counts.
 document.addEventListener('DOMContentLoaded',()=>{
  for(const a of document.querySelectorAll('#app-navigation a[data-view]')){
   if(!routes.includes(a.dataset.view))a.removeAttribute('data-view')
  }
 },{once:true})
 const el=id=>document.getElementById(id)
 let scenario=demoScenarios[1],pos=0,held=false,started=Date.now(),stage
 const current=()=>scenario.steps[pos]
 const at=()=>new Date(started).toISOString()
 const resolved=()=>['resolved','saved'].includes(current().state)
 const execution=()=>scenario.steps.slice(0,pos+1).find(s=>s.role==='executor'&&s.state==='start')
 function data(path){
  const host=scenario.host, done=resolved(),step=current()
  const node={host,registered:true,status:done?'정상':'장애',active_incidents:+!done,last_seen:at(),last_collected:at(),collection_state:'fresh'}
  const incident={id:scenario.id,host,title:scenario.name,status:done?'resolved':'open',first_seen:at(),last_seen:at(),
   evidence:scenario.steps.slice(0,pos+1).map(s=>({message:s.proof,source:'simulation',time:at()})),
   diagnosis:pos?scenario.steps[1].text:'',action_proposal:pos>=5?scenario.plan:'',
   runbook_runs:execution()?[{target:host,runbook:'simulation',mode:'execute',at:at(),exit_code:0,output:execution().text}]:[]}
  switch(path){
   case '/api/auth/status':case '/api/session':return me
   case '/api/nodes':return [node]
   case '/api/incidents':return [incident]
   case '/api/agent/status':return {last_run:at(),interval_seconds:60,ai_configured:false,last_count:1}
   case '/api/watch/nodes':case '/api/inspections':return [{host,at:at(),status:done?'normal':'critical',summary:step.proof,metrics:{}}]
   case '/api/collectors/gatewayd':return {targets:[]}
   case '/api/incident-capabilities':return {non_systemd:false}
   case '/api/agents':return {agents:[],activities:[],executions:[]}
   case '/api/experience/options':return {live:false,simulation:false}
   default:return []
  }
 }
 window.fetch=async(input,opts={})=>{
   const path=new URL(input.url||input,document.baseURI).pathname
   if((opts.method||input.method||'GET')!=='GET'||!path.startsWith('/api/'))return new Response('데모 계정은 조회 전용입니다.',{status:403})
   return Response.json(data(path))
 }
 function show(route){
   if(!routes.includes(route))return
   location.hash=route
 }
 function draw(){
  const step=current(),waiting=step.state==='ready'&&!scenario.blocked&&!held
  el('trialStep').textContent=held?'실행 보류 · 미해결':(pos+1)+' / '+scenario.steps.length+' · '+step.phase
  el('trialNext').textContent=waiting?'모의 승인 후 실행':'다음 단계'
  el('trialNext').disabled=held||pos===scenario.steps.length-1
  el('trialHold').hidden=!waiting
  el('trialNarration').textContent=held?'실행을 보류했습니다. 복구 이력은 생성되지 않습니다.':step.narration
  const list=el('trialDialog')
  list.replaceChildren()
  for(const s of scenario.steps.slice(0,pos+1).reverse()){
   const row=document.createElement('p'),who=document.createElement('strong')
   const name=botStudio.names[botStudio.roles.indexOf(s.role)]||s.role
   who.textContent=s.phase===name?name:s.phase+' · '+name
   row.append(who,document.createElement('br'),s.text)
   list.append(row)
  }
  const next=scenario.steps[pos+1]?.role
  stage.present({event:{Role:step.role,Next:next,State:step.state,Text:step.text,Seq:pos,Incident:scenario.id},speaker:step.role,next,
   participants:step.participants,discussion:!!step.participants.length,id:scenario.id,active:true,connected:true,
   status:el('trialStep').textContent,speech:step.text,working:!held&&!waiting&&pos<scenario.steps.length-1})
  incidentView=resolved()?'done':'open'
  refresh()
  if(location.hash==='#history')loadHistory()
 }
 window.addEventListener('load',async()=>{
  await authReady
  const allowed=new Set(routes)
  for(const a of document.querySelectorAll('#app-navigation .nav-link'))if(!allowed.has(a.dataset.view))a.remove()
  for(const g of document.querySelectorAll('#app-navigation .tl-nav-group')){
   const count=g.querySelectorAll('.nav-link').length
   if(!count)g.remove()
   else g.querySelector('.tl-nav-count').textContent=count
  }
  el('node-form')?.closest('details')?.removeAttribute('open')
  el('node-form')?.closest('details')?.classList.add('trialHidden')
  el('node-select-visible')?.closest('.node-selection-toolbar')?.classList.add('trialHidden')
  const bar=document.createElement('section')
  bar.id='trialBar'
  bar.innerHTML='<div><strong>임시 데모 계정</strong> · <span id="trialClock"></span> · 가상 데이터 · 운영 변경 불가</div><button id="trialExit" class="secondary">체험 종료</button><div class="trialControls"><select id="trialScenario" aria-label="장애 시나리오"></select><strong id="trialStep"></strong><button id="trialNext">다음 단계</button><button id="trialHold" class="secondary">보류</button><button id="trialReset" class="secondary">처음부터</button></div><span id="trialNarration"></span>'
  document.querySelector('.workspace main').prepend(bar)
  el('account-link').hidden=true
  el('account-role').textContent='임시 계정 · 조회 전용'
  const office=document.createElement('section')
  office.id='trialOffice'
  office.innerHTML='<div class="bot-room" data-view="office"><div class="room-label"><strong>KIKI AI Office</strong><span></span></div><div class="room-scene" hidden></div></div><h2>에이전트 대화</h2><div id="trialDialog"></div>'
  el('view-agent').prepend(office)
  stage=botStudio.office(office.querySelector('.bot-room'),{presentation:true})
  demoScenarios.forEach((s,i)=>el('trialScenario').add(new Option(s.name,i)))
  el('trialScenario').value='1'
  el('trialScenario').onchange=el('trialReset').onclick=()=>{
    scenario=demoScenarios[+el('trialScenario').value];started=Date.now();pos=0;held=false;show('agent');draw()
  }
  el('trialNext').onclick=()=>{if(!held&&pos<scenario.steps.length-1){pos++;draw()}}
  el('trialHold').onclick=()=>{held=true;draw()}
  el('trialExit').onclick=()=>parent.postMessage('trial-exit','*')
  function tick(){
   const n=Math.max(0,Math.ceil((expiry-Date.now())/1000))
   el('trialClock').textContent=Math.floor(n/60)+':'+String(n%60).padStart(2,'0')
  }
  tick();setInterval(tick,1000)
  document.addEventListener('click',e=>{
   const a=e.target.closest('a')
   if(!a)return
   e.preventDefault()
   const route=a.getAttribute('href')?.slice(1)
   if(allowed.has(route))show(route)
  },true)
  window.addEventListener('hashchange',()=>{
   if(!allowed.has(location.hash.slice(1)))show('agent')
   if(location.hash==='#agent')el('page-subtitle').textContent='시연 센터의 가상 장애를 조사하고 복구 여부를 결정하세요.'
   if(location.hash==='#history')loadHistory()
   el('account-role').textContent='임시 계정 · 조회 전용'
   document.querySelector('.workspace').scrollTop=0
  })
  show('agent');draw()
  parent.postMessage('trial-ready','*')
 })
})()
