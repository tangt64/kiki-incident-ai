(()=>{
const {roles,names,art,preferences,crewFrames}=window.botStudio
const name=r=>r==='daybreak'?'Daybreak':names[roles.indexOf(r)]||'에이전트'
// 세 자리는 콘솔, 중앙, 랙 순서. 실제 발언자와 인계 대상이 항상 우선한다.
const homes={observer:0,investigator:0,librarian:0,daybreak:1,autopilot:1,auditor:1,proposer:1,executor:2,verifier:2,curator:2}
const idle=['investigator','daybreak','executor']
function cast(speaker,next,participants,workers){
 const seats=[null,null,null]
 for(const role of new Set([speaker,next,...participants,...workers])){
  if(!roles.includes(role))continue
  const i=homes[role]
  const slot=[i,1,0,2].find(j=>!seats[j])
  if(slot==null)break
  seats[slot]=role
 }
 return seats.map((role,i)=>role||idle[i])
}
// 좌석을 고정해 발언자가 바뀌어도 같은 구성원은 같은 자리에서 대화한다.
const pods=[['observer','librarian'],['investigator','proposer'],['autopilot','auditor'],['executor','daybreak'],['verifier','curator']]
const desks=[[199,401],[358,365],[547,267],[870,398],[698,441]]
const demoTable=[[287,449],[423,395],[610,395],[750,449],[523,566]]
const table=[[335,430],[412,351],[571,346],[693,391],[558,523]]
function studioCast(priority){
 const slots=Array(5)
 for(const role of new Set(priority)){
  if(!roles.includes(role))continue
  let i=pods.findIndex(pair=>pair.includes(role))
  if(slots[i])i=slots.findIndex(x=>!x)
  if(i<0)break
  slots[i]=role
 }
 return pods.map(([fallback],i)=>slots[i]||fallback)
}
function office(room,{presentation=false}={}){
 const q=s=>room.querySelector(s)
 const monitor=document.createElement('div')
 monitor.className='office-monitor'
 q('.room-scene').after(monitor)
 q('.room-label').insertAdjacentHTML('afterend',`<div class="office-tools"><div role="group" aria-label="협업 보기"><button data-view="office">사무실</button><button data-view="flow">업무 흐름</button><button data-view="table">회의실</button><button data-view="mini">간소화</button></div><label><input type="checkbox"> 저사양</label><button class="expand-office">전체 화면</button></div>`)
 const tools=q('.office-tools'),light=q('.office-tools input'),full=q('.expand-office')
 for(const b of tools.querySelectorAll('button'))b.type='button'
 let redraw=()=>{}
 function changeView(mode){
  room.dataset.view=mode
  room.classList.toggle('economy',light.checked)
  q('.room-label strong').textContent=({flow:'업무 흐름',office:'KIKI AI Office',mini:'협업 요약',table:'작전 회의실'})[mode]
  for(const b of tools.querySelectorAll('[data-view]'))b.setAttribute('aria-pressed',String(b.dataset.view===mode))
  redraw()
 }
 function save(){
  try{localStorage.setItem('kiki.office',JSON.stringify([room.dataset.view,light.checked]))}catch{}
 }
 let prefs
 try{prefs=JSON.parse(localStorage.getItem('kiki.office'))}catch{}
 if(presentation)prefs=null
 light.checked=prefs?.[1]===true
 changeView(['flow','table','mini'].includes(prefs?.[0])?prefs[0]:'office')
 document.addEventListener('kiki-office-select',()=>{changeView('office');save()})
 light.onchange=()=>{changeView(room.dataset.view);save()}
 for(const b of tools.querySelectorAll('[data-view]'))b.onclick=()=>{changeView(b.dataset.view);save()}
 full.hidden=!document.fullscreenEnabled
 full.onclick=async()=>{
  try{if(document.fullscreenElement===room)await document.exitFullscreen();else await room.requestFullscreen()}
  catch{full.textContent='전체 화면 불가'}
 }
 room.onfullscreenchange=()=>{full.textContent=document.fullscreenElement===room?'전체 화면 종료':'전체 화면'}

 function metrics(live,entry){
   monitor.hidden=!live
   if(!live){monitor.textContent='';return}
   const gpu=live.gpu,age=Date.now()-Date.parse(gpu?.at)
   const notice=live.analysis_notice
   const values=typeof watchSnapshot==='undefined'||!watchSnapshot?.items?[]:watchSnapshot.items
    .filter(i=>!['unknown','stale'].includes(watchState(i,watchSnapshot.status)))
    .map(i=>i.metrics?.cpu_percent).filter(Number.isFinite)
   const cpu=values.length?Math.max(...values).toFixed(1)+'%':'—'
   const usage=age>=0&&age<45000&&Number.isFinite(gpu.percent)?gpu.percent+'%':'—'
   monitor.textContent='노드 CPU 최고 '+cpu+'　 GPU '+usage+(live.gpu_pressure?' · 고부하':'')+'　추론 대기 '+(live.waiting||0)+'건　'+(entry?.Incident?'장애 '+entry.Incident:'진행 작업 '+(live.activity||[]).filter(a=>a.state==='running').length+'건')
   const locked=live.activity?.filter(a=>a.state==='queued').length
   if(locked)monitor.textContent+=' · 노드 잠금 대기 '+locked+'건'
   if(notice)monitor.textContent+=' · '+(notice.kind==='node'?'노드 진단':'토론')+' '+notice.reason+' ('+new Date(notice.at).toLocaleTimeString('ko-KR')+')'
  }
 const scene=document.createElement('div')
 scene.className='ko-scene'
 scene.innerHTML=`<div class="ko-stage">
  <svg class="ko-art" preserveAspectRatio="none" viewBox="0 0 800 368" aria-hidden="true"></svg>
  <svg class="ko-pass" preserveAspectRatio="none" aria-hidden="true" viewBox="0 0 800 368"><path class="ko-stream"/><path class="ko-tip"/></svg>
  <div class="ko-cast"></div><div class="ko-say" role="status"><strong></strong><span></span></div>
 </div><div class="ko-info"><b></b><span></span><time></time><button type="button" class="ko-expand" hidden aria-expanded="false" aria-controls="office-transcript">전문</button></div>
 <div id="office-transcript" hidden></div>`
 monitor.before(scene)
 const stage=q('.ko-stage'),bubble=q('.ko-say'),status=q('.room-label span')
 const set=(el,value)=>{if(el.textContent!==value)el.textContent=value}
 const expand=q('.ko-expand'),transcript=q('#office-transcript'),message=q('.ko-say span')
 function disclose(on){
  transcript.hidden=!on
  expand.setAttribute('aria-expanded',String(on))
  set(expand,on?'접기':'전문')
 }
 function measure(){
  expand.hidden=message.scrollHeight<=message.clientHeight+1
  if(expand.hidden)disclose(false)
 }
 expand.onclick=()=>disclose(transcript.hidden)
 new ResizeObserver(measure).observe(message)
 const actors=new Map()
 let last=null,skin='',previousEvent=null
 function build(){
  const {officeTheme,style,colors}=preferences()
  const retro=officeTheme==='hercules'
  if(scene.dataset.palette!==officeTheme){
   scene.dataset.palette=officeTheme
   q('.ko-art').setAttribute('viewBox',retro?'0 0 800 368':'0 0 1040 680')
   q('.ko-art').innerHTML=art.room(retro)
  }
  const nextSkin=officeTheme+style+colors.join('')
  if(skin===nextSkin)return
  skin=nextSkin
  q('.ko-cast').replaceChildren()
  actors.clear()
  for(const [i,role] of roles.entries()){
   const el=document.createElement('div')
   el.className='ko-person';el.dataset.actor=role
   el.innerHTML='<svg viewBox="-64 -119 128 135" aria-hidden="true"><ellipse rx="53" ry="9" fill="#010816" opacity=".55"/><ellipse class="ko-ring" rx="58" ry="11" fill="currentColor" fill-opacity=".14" stroke="currentColor" stroke-width="2"/>'+art.bot(role,style,retro)+'</svg><b></b>'
   el.querySelector('b').textContent=name(role)
   el.style.setProperty('--role-color',colors[i])
   actors.set(role,el)
  }
 }
 function pass(from,to){
  const arrow=q('.ko-pass')
  arrow.style.display=to==null?'none':'block'
  if(to==null)return
  const dir=Math.sign(to-from),start=from+dir*58,end=to-dir*58
  const height=Math.abs(to-from)>300?117:174
  q('.ko-stream').setAttribute('d',`M${start} 216 Q${(start+end)/2} ${height} ${end} 216`)
  q('.ko-tip').setAttribute('d',`M${end-dir*4} 201L${end} 216L${end-dir*16} 217`)
 }
 function paint(view){
  last=view
  const {live,replay,filtered,active,connected,discussion,participants,pending}=view
  const showEvent=replay||filtered||active
  const event=showEvent?view.event:null
  const speaker=view.event&&!showEvent?null:view.speaker
  const next=event?view.next:null
  const running=(live?.activity||[]).filter(a=>a.state==='running'&&roles.includes(a.role)).map(a=>a.role)
  const waiting=r=>live?.queued_roles?.[r]>0
  const alert=!!event&&['failed','error','critical','security'].includes(event.State)
  const stale=!event&&!speaker&&!filtered&&!replay
  const state=stale?(connected?'대기 중':'연결 확인 중'):view.status
  const label=speaker?name(speaker)+(next?' → '+name(next):''):'KIKI AI Office'
  const speech=event||speaker?view.speech:!connected?'활동 정보를 기다립니다.':filtered?'선택한 기록이 없습니다.':'새 활동을 기다리고 있습니다.'
  const key=event&&JSON.stringify([event.At,event.Seq,event.Incident,event.Role,event.Next,event.State,event.Text,replay?.n])
  const arrived=key&&key!==previousEvent
  previousEvent=key
  const animated=!filtered&&!pending&&!replay?.finished
  const working=r=>animated&&!waiting(r)&&(running.includes(r)||(discussion||view.working)&&r===speaker)
  const studio=preferences().officeTheme!=='hercules'
  const seats=studio?studioCast(discussion&&participants.length<=5&&participants.includes(speaker)?[...participants,...running]:[speaker,next,...participants,...running]):cast(speaker,next,participants,running)
  const meeting=studio&&discussion&&!pending
  scene.classList.toggle('ko-meeting',!!meeting)
  const positions=new Map(),points=new Map()
  build()
  const players=q('.ko-cast')
  for(const person of [...players.children])if(!seats.includes(person.dataset.actor))person.remove()
  for(const [i,role] of seats.entries()){
   const el=actors.get(role),talking=role===speaker,peer=role===next
   const workingNow=working(role)
   const attending=meeting&&(talking||participants.includes(role))
   let [sx,sy]=(attending?table:desks)[i]
   if(presentation&&attending)[sx,sy]=demoTable[i]
   if(presentation&&workingNow&&!meeting&&role==='executor'){sx=909;sy=351}
   if(presentation&&workingNow&&!meeting&&role==='observer'){sx=225;sy=373}
   points.set(role,[sx,sy])
   const x=studio?sx*800/1040:workingNow&&!discussion?[162,400,638][i]:[209,400,591][i]
   positions.set(role,x)
   el.style.left=(x/8)+'%'
   el.style.top=studio?(sy/6.8)+'%':''
   if(studio&&el.parentNode!==players&&attending&&animated){
    el.style.left=desks[i][0]/10.4+'%'
    el.style.top=desks[i][1]/6.8+'%'
    players.append(el)
    void el.offsetWidth
    el.style.left=x/8+'%'
    el.style.top=sy/6.8+'%'
   }
   el.classList.toggle('ko-speaker',talking)
   el.classList.toggle('ko-peer',peer)
   el.classList.toggle('ko-listen',!!discussion&&participants.includes(role)&&!talking)
   el.classList.toggle('ko-working',workingNow)
   if(el.parentNode!==players)players.append(el)
   if(arrived&&animated&&talking&&!workingNow){
    el.classList.remove('ko-gesture')
    void el.offsetWidth
    el.classList.add('ko-gesture')
   }else if(!talking||!animated||workingNow)el.classList.remove('ko-gesture')
  }
  scene.dataset.state=event?.State||''
  scene.dataset.speaker=speaker||''
  scene.classList.toggle('ko-alert',alert)
  scene.classList.toggle('ko-console',seats.some(r=>working(r)&&['investigator','observer'].includes(r)))
  scene.classList.toggle('ko-rack',seats.includes('executor')&&working('executor'))
  if(arrived&&next){
   scene.classList.remove('ko-passing')
   void stage.offsetWidth
  }
  scene.classList.toggle('ko-passing',!!next&&!!animated)
  scene.classList.toggle('ko-wait',!!pending)
  pass(positions.get(speaker),positions.has(speaker)?positions.get(next):null)
  if(studio&&points.has(next)&&points.has(speaker)){
   const coords=r=>points.get(r).map((v,i)=>v*(i?368/680:800/1040))
   const [a,b]=coords(speaker),[c,d]=coords(next),dir=Math.sign(c-a)
   const start=a+dir*43,end=c-dir*43
   q('.ko-stream').setAttribute('d',`M${start} ${b-24} C${start} ${b-94} ${end} ${d-94} ${end} ${d-24}`)
   q('.ko-tip').setAttribute('d',`M${end-7} ${d-36}l7 12 7 -12`)
  }
  if(presentation&&meeting)q('.ko-pass').style.display='none'
  stage.style.setProperty('--speaker-x',((positions.get(speaker)??400)/8)+'%')
  bubble.dataset.stance=event?.State==='llm'?speech.match(/\[(동의|합의|이견|반박|판단 유보|보류)\]/)?.[1]||'':''
  bubble.classList.toggle('ko-quiet',!speaker)
  set(status,state)
  set(q('.ko-say strong'),label)
  if(message.textContent!==speech){
   disclose(false)
   set(message,speech)
   set(transcript,speech)
   measure()
  }
  bubble.title=speech
  set(q('.ko-info b'),alert&&event.State==='security'?'보안 알림':state)
  set(q('.ko-info span'),[speaker?label:'',view.id&&!stale?view.id:''].filter(Boolean).join(' · ')||'에이전트 협업')
  set(q('.ko-info time'),event?.At?new Date(event.At).toLocaleTimeString('ko-KR'):'')
  metrics(live,event)
 }
 if(presentation)return {present:paint}
 const frames=crewFrames(room,paint)
 function refreshSkin(){
  if(last)paint(last)
 }
 document.addEventListener('kiki-bot-change',refreshSkin)
 new IntersectionObserver(([entry])=>scene.classList.toggle('ko-visible',entry.isIntersecting)).observe(scene)
 return {
  bind(fn){redraw=fn},
  update:frames.update,
  stop(){
   if(!last)return
   last=null;previousEvent=null;frames.stop()
   for(const key of ['.ko-say strong','.ko-say span','.ko-info b','.ko-info span','.ko-info time'])set(q(key),'')
   bubble.removeAttribute('title')
   set(transcript,'');disclose(false)
   metrics(null)
  }
 }
}
window.botStudio.office=office
})()
