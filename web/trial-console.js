// Loaded only in the sandboxed console. No operating credential or server URL is used here.
(()=>{
 const {account,expiry}=document.currentScript.dataset
 const me={id:account,label:account,role:'demo',authenticated:true,expires_at:new Date(+expiry).toISOString()}
 const routes=['nodes','incidents','agent','history']
 const el=id=>document.getElementById(id)
 let scenario=demoScenarios[1],pos=0,held=false,started=Date.now(),times=[started]
 const current=()=>scenario.steps[pos]
 const at=()=>new Date(started).toISOString()
 const resolved=()=>['resolved','saved'].includes(current().state)
 const execution=()=>scenario.steps.slice(0,pos+1).find(s=>s.role==='executor'&&s.state==='start')
 function feed(){
  const events=scenario.steps.slice(0,pos+1).map((s,i)=>({
    At:new Date(times[i]).toISOString(),Seq:i+1,Incident:scenario.id,Role:s.role,
    Next:scenario.steps[i+1]?.role||'',State:s.state,Text:s.text
  }))
  const step=current()
  const messages=events.map(e=>({id:scenario.id+'-'+started+'-'+e.Seq,host:scenario.host,
    role:e.Role,at:e.At,text:e.Text,source:'simulation',incident_id:e.Incident}))
  const active=!held&&!resolved()&&pos<scenario.steps.length-1
  return {events,messages,reset:true,cursor:String(pos),active:0,limit:1,waiting:0,
    status:{running:false,interval_seconds:60},tokens:{},deferred:{},queued_roles:{},
    discussion:active&&step.participants.length?[{speaker:step.role,participants:step.participants}]:[],
    activity:active?[{role:step.role,host:scenario.host,state:'running',action:step.phase,mode:'simulation',started_at:events.at(-1).At}]:[],
    gpu:{at:events.at(-1).At,percent:step.gpu}}
 }
 function data(path){
  const host=scenario.host, done=resolved(),step=current()
  const node={host,registered:true,status:done?'정상':'장애',active_incidents:+!done,last_seen:at(),last_collected:at(),collection_state:'fresh'}
  const incident={id:scenario.id,host,title:scenario.name,status:done?'resolved':'open',first_seen:at(),last_seen:at(),
   evidence:scenario.steps.slice(0,pos+1).map(s=>({message:s.proof,source:'simulation',time:at()})),
   diagnosis:pos?scenario.steps[1].text:'',action_proposal:pos>=5?scenario.plan:'',
   runbook_runs:execution()?[{target:host,runbook:'simulation',mode:'execute',at:at(),exit_code:0,output:execution().text}]:[]}
  switch(path){
   case '/api/agent/feed':return feed()
   case '/api/agent/messages':return feed().messages
   case '/api/auth/status':case '/api/session':return me
   case '/api/nodes':return [node]
   case '/api/incidents':return [incident]
   case '/api/agent/status':return {last_run:at(),interval_seconds:60,ai_configured:false,last_count:1}
   case '/api/watch/nodes':case '/api/inspections':return [{host,at:at(),status:done?'normal':'critical',summary:step.proof,metrics:{cpu_percent:done?24:76,memory_percent:done?42:69,disk_percent:done?54:72}}]
   case '/api/collectors/gatewayd':return {targets:[]}
   case '/api/incident-capabilities':return {non_systemd:false}
   case '/api/agents':return {agents:[],activities:feed().activity,executions:[]}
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
  el('trialStep').title=step.narration
  window.dispatchEvent(new Event('trial-step'))
  loadConversation(true)
  loadAgent()
  loadAgentDefinitions()
  incidentView=resolved()?'done':'open'
  refresh()
  if(location.hash==='#history')loadHistory()
 }
 window.addEventListener('load',async()=>{
  await authReady
  Object.assign(conversationRoles,{librarian:['지식 검색','◇'],investigator:['조사','◇'],verifier:['검증','✓'],curator:['기록','◇']})
  for(const button of document.querySelectorAll('#agent-run,#agent-ask')){
   button.disabled=true
   button.title='데모에서는 상단의 다음 단계로 진행하세요.'
   button.addEventListener('click',event=>event.stopImmediatePropagation(),true)
  }
  const allowed=new Set(routes)
  for(const link of document.querySelectorAll('#app-navigation a[data-view]')){
   if(allowed.has(link.dataset.view))continue
   link.setAttribute('aria-disabled','true')
   link.title='체험 계정에서는 사용할 수 없습니다.'
   link.removeAttribute('href')
  }
  for(const id of ['node-form','ssh-profile-form','conversation-question-form']){
   for(const input of el(id)?.querySelectorAll('input,textarea,select,button')||[])input.disabled=true
  }
  const bar=document.createElement('section')
  bar.id='trialBar'
  bar.innerHTML='<strong>데모 · <span id="trialClock"></span></strong><select id="trialScenario" aria-label="가상 장애 선택"></select><span id="trialStep"></span><button id="trialNext">다음 단계</button><button id="trialHold" class="secondary">보류</button><button id="trialReset" class="secondary">처음부터</button><button id="trialExit" class="secondary">종료</button>'
  document.querySelector('.workspace main').prepend(bar)
  el('account-link').hidden=true
  demoScenarios.forEach((s,i)=>el('trialScenario').add(new Option(s.name,i)))
  el('trialScenario').value='1'
  el('trialScenario').onchange=el('trialReset').onclick=()=>{
    scenario=demoScenarios[+el('trialScenario').value];started=Date.now();times=[started];pos=0;held=false;show('agent');draw()
  }
  el('trialNext').onclick=()=>{if(!held&&pos<scenario.steps.length-1){pos++;times[pos]=Date.now();draw()}}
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
   if(location.hash==='#agent')el('page-subtitle').textContent='가상 장애 · 대화와 복구는 시연용입니다.'
   if(location.hash==='#history')loadHistory()
   el('account-role').textContent='임시 계정 · 조회 전용'
   document.querySelector('.workspace').scrollTop=0
  })
  show('nodes');draw()
  parent.postMessage('trial-ready','*')
 })
})()
