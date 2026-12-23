(()=>{
// 발언자의 실제 상태와 기록 재생을 구분한다. 원문은 텍스트로만 표시한다.
function meeting(panel){
 const {roles,names,bot}=window.botStudio
 const name=r=>names[roles.indexOf(r)]||'에이전트'
 const room=document.createElement('div')
 room.className='bot-room'
 room.innerHTML=`<div class="room-label"><strong>작전 회의실</strong><span></span><button type="button" aria-expanded="true">접기</button></div>
 <div class="room-scene">
 <svg class="room-art" aria-hidden="true" viewBox="0 0 760 300" preserveAspectRatio="none">
 <defs>
 <linearGradient id="sky" x2="0" y2="1"><stop stop-color="#8cbdff"/><stop offset="1" stop-color="#e4f4ff"/></linearGradient>
 <linearGradient id="floor" x2="0" y2="1"><stop stop-color="#bfcaee"/><stop offset="1" stop-color="#e9eaff"/></linearGradient>
 <linearGradient id="table" x2="0" y2="1"><stop stop-color="#fbfeff"/><stop offset="1" stop-color="#cbddff"/></linearGradient>
 <pattern id="windows" width="14" height="17" patternUnits="userSpaceOnUse"><rect width="7" height="9" fill="#cee9ff"/></pattern>
 <g id="planter"><path d="M0 0Q-42-14-29-44Q-5-45 0 0M0 0Q-20-53 4-70Q25-49 0 0M0 0Q9-48 33-39Q38-14 0 0" fill="#289e9a" stroke="#137984" stroke-width="3"/><path d="M-22-6H22L15 30H-15Z" fill="#fff" stroke="#687cb8" stroke-width="3"/><path d="M-17 4H18" stroke="#8da9e7" stroke-width="6"/></g>
 <g id="laptop" stroke="#233b74" stroke-width="2"><path d="M-24-12H20L24 9H-20Z" fill="#5473ba"/><path d="M-23 10H32" stroke-width="4" stroke-linecap="round"/><circle cx="0" cy="-1" r="3" fill="#cceaff" stroke="none"/></g>
 </defs>
 <rect width="760" height="300" fill="#d2ddfd"/>
 <rect x="30" y="12" width="700" height="156" rx="12" fill="url(#sky)"/>
 <circle cx="640" cy="54" r="24" fill="#ffedb2"/>
 <path d="M30 90H85V54H125V133H157V102H196V135H239V86H291V105H455V72H515V132H562V110H616V85H651V114H690V60H730V170H30Z" fill="#98b9ea"/>
 <path d="M30 107H77V130H133V92H178V130H230V106H285V120H500V105H542V85H572V130H640V122H672V90H730V166H30Z" fill="url(#windows)"/>
 <path d="M29 15H731V167H29ZM197 14V166M565 14V166" stroke="#f6fbff" stroke-width="9" fill="none"/>
 <path d="M0 177H760V300H0Z" fill="url(#floor)"/>
 <path d="M0 177H760M0 240H760M218 177L90 300M542 177L670 300M380 177V300" stroke="#a4b7e2" stroke-width="2"/>
 <rect x="284" y="37" width="192" height="109" rx="9" fill="#183463" stroke="#6383bd" stroke-width="5"/>
 <path d="M301 112L331 112 345 83 361 128 382 101 409 101 424 81 445 111H461" stroke="#6dede6" stroke-width="4" fill="none" stroke-linejoin="round"/>
 <use href="#planter" x="54" y="190"/><use href="#planter" x="706" y="190"/>
 <ellipse cx="380" cy="246" rx="200" ry="40" fill="#596eb9" opacity=".23"/>
 <path d="M260 198V237Q380 282 500 237V198" fill="#526da7" stroke="#233b74" stroke-width="3"/>
 <ellipse cx="380" cy="208" rx="193" ry="45" fill="#809ed2" stroke="#30477d" stroke-width="3"/>
 <ellipse cx="380" cy="196" rx="193" ry="45" fill="url(#table)" stroke="#30477d" stroke-width="3"/>
 <use href="#laptop" x="287" y="192"/><use href="#laptop" x="463" y="192"/>
 <path d="M345 204L383 199 403 217 363 222Z" fill="#fff" stroke="#718dd4" stroke-width="2"/>
 <path d="M355 207L380 204M360 212L385 209" stroke="#7192d6" stroke-width="2"/>
 </svg>
 <div class="room-cast"></div>
 <div class="room-speech" role="status"><strong></strong><span></span></div>
 <div class="room-pass" aria-hidden="true">✉</div></div>
 <div class="room-caption"></div>`
 panel.querySelector('.crew-roster').before(room)
 const q=s=>room.querySelector(s),toggle=q('button')
 toggle.onclick=()=>{
  const hide=room.classList.toggle('closed')
  toggle.setAttribute('aria-expanded',String(!hide));toggle.textContent=hide?'펼치기':'접기'
 }
 const office=window.botStudio.office(room)
 const flow=window.botStudio.flow(room,panel)
 const actors=new Map()
 for(const r of roles){
  const a=document.createElement('div'),label=document.createElement('b')
  a.className='room-bot';a.dataset.role=r;label.textContent=name(r)
  a.append(bot(r),label,document.createElement('i'));actors.set(r,a);q('.room-cast').append(a)
 }
 let lastKey='',lastTime=0,lastSpeaker='',side=false
 let snapshot
 office.bind(()=>{if(snapshot)update(...snapshot)})
 function render(data,replay,events,filtered){
  const canMove=!document.hidden&&!room.classList.contains('closed')&&!room.classList.contains('economy')&&room.dataset.view!=='mini'&&document.documentElement.dataset.botMotion==='on'
  const now=Date.now()
  let recent=events.at(-1)
  // 같은 종결 직후의 부가 안내가 검증 결과를 덮지 않도록 한다.
  if(!replay&&recent&&['rules','saved','verification'].includes(recent.State)){
   const terminal=events.findLast(e=>e.Incident===recent.Incident&&['failed','resolved','ready','start'].includes(e.State))
   if(terminal?.State==='resolved'&&Date.parse(recent.At)-Date.parse(terminal.At)<2000&&now-Date.parse(terminal.At)<12000)recent=terminal
  }
  const key=recent&&JSON.stringify([recent.At,recent.Seq,recent.Role,recent.Text,replay?.n,replay?.sim])
  const fresh=recent&&now-Date.parse(recent.At)>=-3000&&now-Date.parse(recent.At)<12000
  const change=key!==lastKey
  if(change){lastKey=key;lastTime=now}
  const event=replay||data&&!filtered&&fresh&&now-lastTime<12000?recent:null
  const live=!replay&&!filtered&&data
  const discussion=live?.discussion?.find(d=>actors.has(d.speaker))
  const work=live?.activity?.filter(a=>a.state==='running'&&actors.has(a.role))||[]
  const speaker=discussion?.speaker||event?.Role||work[0]?.role||Object.keys(live?.queued_roles||{}).find(r=>actors.has(r))
  const entry=event?.Role===speaker?event:null
  const next=entry?.Next||discussion?.participants?.find(r=>r!==speaker&&actors.has(r))
  const queued=live?.queued_roles||{}
  const blocked=speaker&&queued[speaker]>0
  const state=blocked?(live.gpu_pressure?'GPU 부하로 대기':'추론 대기'):replay?(replay.sim?'모의 훈련':'기록 재생'):!data?'연결 확인 중':filtered?'기록 필터':discussion?'토론 중':entry?.State==='resolved'?'복구 확인':entry?'최근 인계·발언':speaker?'작업 중':'대기 중'
  const text=blocked?(live.gpu_pressure?'GPU 사용량이 낮아지면 분석을 시작합니다.':'추론 순서를 기다리고 있습니다.'):entry?.Text||work.find(a=>a.role===speaker)?.action||(discussion?'발언 중…':!data?'활동 정보를 기다립니다.':filtered?'선택한 기록을 다시 재생할 수 있습니다.':'새로운 논의가 시작되면 이곳에 표시합니다.')
  const label=speaker?name(speaker)+(next?' → '+name(next):''):'에이전트 협업'
  const set=(sel,value)=>{if(q(sel).textContent!==value)q(sel).textContent=value}
  set('.room-label span',state)
  set('.room-speech strong',label)
  set('.room-speech span',text)
  q('.room-speech').title=text
  set('.room-caption',entry?[entry.Incident,entry.At&&new Date(entry.At).toLocaleTimeString('ko-KR'),entry.State==='llm'?'Local LLM':replay?.sim?'실행 없는 훈련':'협업 기록'].filter(Boolean).join(' · '):discussion?'실시간 발언 상태 · 본문은 기록 수신 후 표시':work.length?'진행 중인 작업 '+work.length+'건':recent?'최근 기록은 아래 대화 목록에서 확인하세요.':'')
  if(speaker&&speaker!==lastSpeaker){side=!side;lastSpeaker=speaker}
  room.dataset.side=side?'left':'right'
  room.dataset.status=entry?.State||''
  room.classList.toggle('speaking',!!speaker);room.classList.toggle('is-idle',!speaker)
  room.classList.toggle('passing',!!entry?.Next&&!!change)
  if(change&&entry?.Next)q('.room-pass').getAnimations().forEach(a=>{a.currentTime=0})
  const others=[...new Set([...(discussion?.participants||[]),...work.map(a=>a.role),...roles])].filter(r=>r!==speaker&&r!==next&&actors.has(r))
  for(const [role,a] of actors){
   const focus=role===speaker,peer=role===next&&!focus,index=others.indexOf(role)
   const old=a.style.left;
   const running=work.some(w=>w.role===role)
   const waiting=queued[role]>0||live?.activity?.some(w=>w.role===role&&['waiting','pending'].includes(w.state))
   const icon=a.querySelector(':scope > i')
   const mark=entry?.State==='resolved'&&peer?'🙌':!speaker&&live&&!waiting?'☕':''
   if(icon.textContent!==mark)icon.textContent=mark
   a.classList.toggle('at-work',!waiting&&(running||focus))
   const x=focus?(side?25:75):peer?(side?75:25):[10,90,39,61][index]
   if(old&&old!==x+'%'&&x!=null&&!a.classList.contains('offstage')&&canMove){
    for(const foot of a.querySelectorAll('.left-shoe,.right-shoe')){
     foot.animate([{translate:'-3px -4px'},{translate:'3px 1px'}],{duration:130*parseFloat(document.documentElement.style.getPropertyValue('--beat')),iterations:6,direction:foot.classList.contains('left-shoe')?'alternate':'alternate-reverse'})
    }
    a.animate([{transform:'translateY(0) rotate(0)'},{transform:'translateY(-6px) rotate(-6deg)',offset:.24},
     {transform:'translateY(1px) rotate(4deg)',offset:.45},{transform:'translateY(-5px) rotate(-3deg)',offset:.68},
     {transform:'translateY(0) rotate(0)'}],{duration:780*parseFloat(document.documentElement.style.getPropertyValue('--beat')),easing:'ease-in-out'})
   }
   a.style.left=(x??50)+'%';a.style.top=(focus||peer?54:index<2?76:82)+'%'
   a.classList.toggle('offstage',x==null)
   a.classList.toggle('lead',focus);a.classList.toggle('peer',peer)
   a.classList.toggle('working',running&&!waiting)
   a.classList.toggle('talk',focus&&!blocked&&!!(entry||discussion));a.classList.toggle('listening',!!discussion?.participants?.includes(role)&&!focus)
  }
 }
 // 한 번의 조회에 여러 기록이 들어오면 최신 세 건을 순서대로 보여준다.
 let seen=null,timers=[]
 const identity=e=>JSON.stringify([e.Seq,e.At,e.Incident,e.Role,e.Text])
 return update
 function update(data,replay,events,filtered){
  snapshot=[data,replay,events,filtered]
  timers.forEach(clearTimeout);timers=[]
  if(room.dataset.view==='office'){
   seen=null
   flow.stop()
   office.update(data,replay,events,filtered)
   return
  }
  office.stop()
  if(room.dataset.view==='flow'){
   seen=null
   flow.update(data,replay,events,filtered)
   return
  }
  flow.stop()
  const ids=new Set(events.map(identity))
  let burst=data&&seen&&!filtered&&!replay&&!data.discussion?.some(d=>d.speaker)
   ?events.filter(e=>!seen.has(identity(e))&&Math.abs(Date.now()-Date.parse(e.At))<8000):[]
  if(burst.length>1){
   const end=burst.findLast(e=>e.State==='resolved')
   if(end)burst=burst.filter(e=>e===end||e.Incident!==end.Incident||Date.parse(e.At)<Date.parse(end.At)||!['saved','rules','verification'].includes(e.State))
   burst=burst.slice(-3)
  }
  seen=data&&!filtered&&!replay?ids:null
  if(burst.length<2){render(data,replay,events,filtered);return}
  render(data,null,[burst[0]],false)
  burst.slice(1).forEach((event,i)=>timers.push(setTimeout(()=>{
   if(panel.isConnected&&!document.hidden)render(data,null,[event],false)
  },950*(i+1))))
 }
}
window.botStudio.meeting=meeting
})();
