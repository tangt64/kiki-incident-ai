(()=>{
const {roles,names,cast}=window.botStudio
const pictures={observer:0,investigator:1,librarian:2,proposer:3,daybreak:4,auditor:5,executor:6,verifier:7,autopilot:8,curator:9}
const name=r=>r==='daybreak'?'DAYBREAK':names[roles.indexOf(r)]||r||'에이전트'
const hand=e=>!!e?.Next&&roles.includes(e.Next)&&e.Role!==e.Next
const stamp=e=>JSON.stringify([e.At,e.Seq,e.Incident,e.Role,e.Next,e.State,e.Text])
const time=e=>e?.At?new Date(e.At).toTimeString().slice(0,8):''
const states={llm:'Local LLM',rules:'규칙 판단',resolved:'검증 후 종결',failed:'실패',hold:'보류',saved:'지식 등록',start:'시작',ready:'인계',sim:'모의 훈련',coordination:'정책 조율',verification:'검증 기록'}
Object.assign(states,{assessed:'SSH 점검 완료',observed:'관측',cached:'기존 결과 재사용',review:'종결 검토',excluded:'대상 제외',closed:'종결',blocked:'차단',unsupported:'지원 범위 밖'})
Object.assign(states,{security:'보안 알림',error:'오류',critical:'심각'})
const label=e=>states[e?.State]||'기록'
const route=e=>name(e.Role)+(hand(e)?' → '+name(e.Next):'')
const arrow=`<svg viewBox="0 0 60 24" class="cf-arrow" aria-hidden="true" fill="none" stroke="#a2adc1" stroke-width="3" stroke-linejoin="round" stroke-linecap="round">
 <path d="M10 12H48M40 4l8 8-8 8"/><g stroke="#6d99fe"><path d="M3 12H52M44 5l8 7-8 7"/><g class="cf-spark" stroke="none"><circle r="11" fill="#4388ff20"/><circle r="7" fill="#619bff66"/><circle r="4.8" fill="#286aff"/><circle r="2.3" fill="#edfeff"/></g></g></svg>`
function el(tag,txt){
 const node=document.createElement(tag)
 node.textContent=txt
 return node
}
// 한 번에 도착한 기록은 같은 장애 안에서만 재생한다. 실행 성공과 검증 성공은 구분한다.
function context(data,replay,events,filtered,focus){
 const live=!filtered&&!replay&&data
 const discussion=live?.discussion?.find(d=>roles.includes(d.speaker))
 const latest=events.at(-1)
 const fresh=e=>e&&Date.now()-Date.parse(e.At)>=-3000&&Date.now()-Date.parse(e.At)<11000
 const work=live?.activity?.find(a=>a.state==='running'&&roles.includes(a.role))
 const waiting=Object.keys(live?.queued_roles||{}).find(r=>roles.includes(r)&&live.queued_roles[r]>0)
 const queued=live?.activity?.find(a=>a.state==='queued'&&roles.includes(a.role))
 const newerWork=!hand(latest)&&Date.parse((work||queued)?.started_at)>Date.parse(latest?.At)
 const globalWork=!discussion&&!focus&&(!fresh(latest)||newerWork)&&(work||queued||waiting)
 const id=focus?.Incident??discussion?.incident_id??(discussion||globalWork?'':latest?.Incident||'')
 const list=events.filter(e=>(e.Incident||'')===id)
 const edge=focus?list.indexOf(focus):list.length-1
 const shown=list.slice(0,edge+1)
 const recent=shown.at(-1)
 const terminal=shown.findLast(e=>['start','ready','resolved','failed','hold'].includes(e.State))
 const resolved=terminal?.State==='resolved'&&['resolved','saved','verification','rules'].includes(recent?.State)&&
    Date.parse(recent.At)-Date.parse(terminal.At)<10000
 const failure=terminal?.State==='failed'&&recent?.State==='rules'&&Date.parse(recent.At)-Date.parse(terminal.At)<2000
 const entry=!replay&&(failure||resolved&&recent.State!=='saved')?terminal:recent
 const active=!!(replay||live&&fresh(entry))
 const talking=!focus&&discussion
 const event=talking||globalWork?null:entry
 const author=roles.includes(event?.Role)?event.Role:null
 const speaker=talking?.speaker||(event?author:work?.role||queued?.role||waiting)
 const nodeWait=!event&&!talking&&!work&&!!queued
 const pending=nodeWait||!!speaker&&!!live?.queued_roles?.[speaker]&&!event
 const next=speaker&&hand(event)?event.Next:null
 const task=live?.activity?.find(a=>a.state==='running'&&a.role===speaker)
 const moving=!!speaker&&!pending&&!replay?.finished&&(event?active&&(!resolved||!!focus||!!replay):!!(talking||task))
 const status=!data&&!replay?'연결 확인 중':replay?.sim?'모의 훈련':replay?'기록 재생':filtered?'선택한 기록':
   nodeWait?'노드 잠금 대기':pending?(live.gpu_pressure?'GPU 대기':'추론 대기'):talking?'토론 중':task?.mode==='ssh'?'SSH 확인 중':task?.role==='verifier'?'복구 검증 중':task?.mode==='analysis'?'추론 중':globalWork?'작업 중':
   resolved?'검증 후 종결':!active?'대기 중':event?.State==='failed'?'실패 · 재검토':event?.State==='hold'?'보류':next?'작업 인계':label(event)
 const speech=nodeWait?queued.action:pending?status:talking?task?.action||'의견을 정리하고 있습니다.':event?.Text||task?.action||''
 const participants=talking?.participants?.filter(r=>roles.includes(r))||[]
 // 같은 토론 중에는 자리를 유지하고, 인계 때는 실제 발신자와 수신자를 나란히 둔다.
 const recentRoles=shown.slice(-12).reverse().flatMap(e=>[e.Next,e.Role]).filter(r=>roles.includes(r))
 const previous=[...new Set(recentRoles)].slice(0,4).reverse()
 const chain=[...new Set([...participants,...previous,...roles])]
 const line=next?[speaker,next]:speaker?[speaker]:[]
 const before=chain.slice(0,Math.max(0,chain.indexOf(speaker))).filter(r=>!line.includes(r))
 const after=chain.filter(r=>!line.includes(r)&&!before.includes(r))
 const count=Math.min(before.length,Math.max(1,4-line.length-after.filter(r=>previous.includes(r)).length))
 const team=talking&&chain.indexOf(speaker)<4?chain.slice(0,4):
   [...before.slice(before.length-count),...line,...after,...before.slice(0,before.length-count)].slice(0,4)
 return {id,shown,event,speaker,next,team,line,status,speech,pending,moving,participants,resolved:!!event&&resolved,
  live,replay,filtered,active,connected:!!data,discussion:!!talking}
}
function flow(room,panel){
 const root=document.createElement('div')
 root.className='crew-flow'
 root.innerHTML=cast.defs()+`<div class="cf-top"><b></b><span></span><time></time></div>
 <div class="cf-cast"></div>
 <div class="cf-pass" role="status"></div>
 <div class="cf-info"><div class="cf-timeline"><div class="cf-head"><strong>활동 기록</strong><button type="button">전체 보기</button></div><ol></ol></div>
 <div class="cf-proof"><div class="cf-head"><strong>조치 근거</strong><button type="button" hidden>현재로</button></div><dl></dl><p></p></div></div>`
 room.append(root)
 const q=s=>root.querySelector(s)
 const set=(node,s)=>{if(node.textContent!==s)node.textContent=s}
 const title=room.querySelector('.room-label span')
 const detail=panel.querySelector('details')
 q('.cf-timeline button').onclick=()=>{detail.open=true;detail.querySelector('summary').focus();detail.scrollIntoView({block:'nearest'})}
 let selected='',current=null,compact=false,onScreen=false,lastFrame=0,frame=0,oldLog=''
 const actors={}
 for(const role of roles){
  const node=el('button',''),i=pictures[role]
  node.type='button'
  node.className='cf-person'
  node.dataset.actor=role
  node.innerHTML='<span class="cf-speech"><span></span></span>'+cast.mascot(i)+'<strong></strong><span class="cf-status"></span>'+arrow
  node.querySelector('strong').textContent=name(role)
  actors[role]={node,i,bubble:node.querySelector('.cf-speech'),state:node.querySelector('.cf-status'),parts:cast.partsOf(node)}
  node.onclick=()=>{selected=selected===role?'':role;paint()}
 }
 q('.cf-proof button').onclick=()=>{selected='';paint()}
 function evidence(){
  const {event,speaker,shown,speech,resolved,status}=current
  const item=selected?shown.findLast(e=>e.Role===selected):event
  const heading=q('.cf-proof strong')
  set(heading,selected?name(selected)+' · 최근 발언':'조치 근거')
  q('.cf-proof button').hidden=!selected
  const check=shown.findLast(e=>e.State==='resolved')
  const saved=shown.findLast(e=>e.State==='saved')
  const run=shown.findLast(e=>e.Role==='executor'&&e.MS>0)
  const rows=[['담당',item?route(item):name(selected||speaker)],['구분',item?label(item):status]]
  if(run)rows.push(['실행 소요',(run.MS/1000).toFixed(2)+'초'])
  if(resolved&&check)rows.push(['종결 확인',time(check)])
  if(resolved&&saved&&Date.parse(saved.At)>=Date.parse(check.At))rows.push(['검증 지식','등록 확인'])
  q('dl').replaceChildren(...rows.flatMap(([k,v])=>[el('dt',k),el('dd',v)]))
  set(q('.cf-proof p'),(selected?item?.Text:speech)||'표시할 발언이 없습니다.')
 }
 function log(){
  const history=current.shown.slice(-3)
  const key=JSON.stringify(history)
  if(key===oldLog)return
  oldLog=key
  const rows=history.map(e=>{
   const li=el('li','')
   li.dataset.state=e.State
   const icon=window.botStudio.bot(e.Role)
   icon.classList.add('cf-face')
   li.append(icon)
   const text=el('div',''),body=el('span',e.Text)
   body.title=e.Text
   text.append(el('b',route(e)),el('small',label(e)),body)
   li.append(text,el('time',time(e)))
   return li
  })
  q('ol').replaceChildren(...rows)
  if(!rows.length)q('ol').textContent='새 활동을 기다리고 있습니다.'
 }

 function enabled(){
  return current&&current.moving&&onScreen&&!document.hidden&&room.isConnected&&!room.classList.contains('closed')&&!room.classList.contains('economy')&&document.documentElement.dataset.botMotion==='on'
 }
 function animate(now){
  frame=0
  if(!enabled())return
  if(now-lastFrame>=45){
   lastFrame=now
   const {i,parts}=actors[current.speaker]
   cast.motion(parts,i,true,false,now/1000,false,false)
  }
  frame=requestAnimationFrame(animate)
 }
 function resume(){
  cancelAnimationFrame(frame)
  if(enabled())frame=requestAnimationFrame(animate)
 }
 function paint(){
  if(!current)return
  const {speaker,next,id,team,event,status,moving,pending,participants,speech,resolved}=current
  const visible=compact?[...new Set([...current.line,...team])].slice(0,2):team
  if(!visible.includes(selected))selected=''
  set(title,status)
  set(q('.cf-top b'),id||'전체 활동')
  set(q('.cf-top span'),event?label(event):status)
  set(q('.cf-top time'),time(event))
  root.dataset.phase=event?.State||''
  const stage=q('.cf-cast')
  for(const child of [...stage.children])if(!visible.includes(child.dataset.actor))child.remove()
  visible.forEach((role,index)=>{
   const {node,i,parts,bubble,state}=actors[role]
   if(stage.children[index]!==node)stage.insertBefore(node,stage.children[index]||null)
   const talking=role===speaker,receiving=role===next
   const last=current.shown.findLast(e=>e.Role===role)
   const pass=talking&&!!next
   node.classList.toggle('cf-from',pass)
   node.classList.toggle('cf-speaker',talking)
   node.classList.toggle('cf-receiver',receiving)
   node.setAttribute('aria-pressed',String(selected===role))
   const done=!!last&&['resolved','saved','ready'].includes(last.State)&&!(talking&&!event)
   const received=receiving&&resolved&&last?.State==='saved'
   const note=talking?speech:receiving&&!received?'':last?.Text||''
   set(bubble.firstElementChild,note);bubble.title=note
   const activity=talking?(pending?status:resolved?label(event):pass?'인계'+(moving?' 중':' 기록'):moving?status:'최근 발언'):
    received?'등록 완료':receiving?(moving?'인계받는 중':'인계 대상'):participants.includes(role)?'토론 참여':done&&last.State==='ready'?'전달 완료':done?label(last):last?'발언 기록':'대기'
   set(state,activity)
   node.dataset.state=talking&&pending?'wait':done?'done':talking||receiving?'focus':''
   cast.motion(parts,i,talking&&moving,done,0,true,pending)
  })
  root.classList.toggle('cf-moving',!!moving)
  set(q('.cf-pass'),(event?route(event):speaker?name(speaker):'에이전트 협업')+' · '+status)
  evidence();log();resume()
 }
 new ResizeObserver(([entry])=>{
  const small=entry.contentRect.width<600
  if(compact!==small){compact=small;paint()}
 }).observe(room)
 new IntersectionObserver(([entry])=>{onScreen=entry.isIntersecting;resume()}).observe(root)
 const prefs=new MutationObserver(paint)
 prefs.observe(document.documentElement,{attributes:true,attributeFilter:['data-bot-motion']})
 prefs.observe(room,{attributes:true,attributeFilter:['class']})
 const frames=crewFrames(room,view=>{
  if(current?.id!==view.id)selected=''
  current=view;paint()
 })
 function stop(){
  frames.stop()
  cancelAnimationFrame(frame)
  if(!current)return
  current=null;selected='';oldLog=''
  for(const key of ['.cf-cast','.cf-top b','.cf-top span','.cf-top time','.cf-pass','ol','dl','.cf-proof p'])q(key).replaceChildren()
 }
 return {update:frames.update,stop}
}
// 사무실과 업무 흐름이 같은 시각·장애·인계 기준을 사용한다.
function crewFrames(room,show){
 let seen=null,timers=[]
 function clearTimers(){timers.forEach(clearTimeout);timers=[]}
 function update(data,replay,events,filtered){
  clearTimers()
  const live=data&&!replay&&!filtered
  const arrivals=live&&seen?events.filter(e=>!seen.has(stamp(e))&&Math.abs(Date.now()-Date.parse(e.At))<10000):[]
  seen=live?new Set(events.map(stamp)):null
  const latest=context(data,replay,events,filtered)
  const related=arrivals.filter(e=>(e.Incident||'')===latest.id)
  const transfers=related.filter(hand)
  const passes=(transfers.length?transfers:related.filter(e=>e!==latest.event&&roles.includes(e.Role))).slice(-3)
  if(latest.resolved||!passes.length||!latest.event||latest.discussion||room.classList.contains('closed')||document.hidden||
     room.classList.contains('economy')||document.documentElement.dataset.botMotion!=='on'){
   show(latest);return
  }
  // 갱신 주기 안에서 같은 장애의 인계 또는 발언을 짧게 이어 보여 준 뒤 최신 상태로 복귀한다.
  passes.forEach((e,i)=>{
   const display=()=>show(context(data,replay,events,filtered,e))
   if(!i)display()
   else timers.push(setTimeout(display,i*850))
  })
  timers.push(setTimeout(()=>show(latest),passes.length*850))
 }
 return {update,stop(){clearTimers();seen=null}}
}
window.botStudio.crewFrames=crewFrames
window.botStudio.flow=flow
})();
