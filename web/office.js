(()=>{
const seats=[[33,39],[67,39],[37,72],[63,72],[50,35],[50,78],[27,55],[73,55],[34,87],[66,87]]
const home=i=>[i%2?84:16,29+15*Math.floor(i/2)]
function art(){
 return `<svg class="office-art" viewBox="0 0 800 500" preserveAspectRatio="none" aria-hidden="true">
 <defs>
 <pattern id="tilesAI" width="110" height="56" patternUnits="userSpaceOnUse"><path d="M0 28L55 0L110 28L55 56Z" fill="none" stroke="#c1cfea"/></pattern>
 <linearGradient id="wallAI" x2="0" y2="1"><stop stop-color="#83c7ff"/><stop offset="1" stop-color="#fff3cc"/></linearGradient>
 <g id="deskAI" stroke="#455e92" stroke-width="2" stroke-linejoin="round">
 <path fill="#8ba0cd" opacity=".36" stroke="none" d="M-12 29L59 4L125 26L58 53Z"/>
 <path fill="#829ed2" d="M0 0V26L46 44V16M105 0V22L85 30V0"/>
 <path fill="#c0885e" d="M-7-7V3L49 25L116 1V-9"/>
 <path fill="#ffdda6" d="M-7-7L59-31L116-9L49 16Z"/>
 <path fill="#303e72" d="M5-42L43-28V0L5-14Z"/><path fill="#275485" d="M9-37L39-26V-6L9-17Z"/>
 <path stroke="#6df5de" d="M13-29L33-22M13-23L25-19"/>
 <path fill="#fff" d="M32 0L54-8L68-3L46 5Z"/>
 <path fill="white" d="M79-19v11q7 5 13 0v-11Z"/><ellipse cx="85" cy="-19" rx="6" ry="2" fill="#914e38"/>
 </g>
 <g id="fernAI" stroke="#286a79" stroke-width="2"><path fill="#48c59e" d="M0 0Q-37-13-23-34Q-6-30 0 0Q-17-45 1-54Q18-33 0 0Q6-34 25-31Q30-13 0 0"/><path d="M-16-5H16L12 16H-12Z" fill="#fff"/></g>
 </defs>
 <rect width="800" height="500" fill="#e6edff"/><rect width="800" height="106" fill="url(#wallAI)"/>
 <circle cx="700" cy="33" r="21" fill="#fff1a1"/>
 <path fill="#9bbdeb" d="M0 47H42V70H78V37H118V81H165V60H649V76H692V62H730V48H761V68H800V106H0Z"/>
 <path stroke="#fff" stroke-width="8" d="M0 102H800M55 0V100M745 0V100M148 0V100M652 0V100"/>
 <rect y="106" width="800" height="394" fill="url(#tilesAI)"/>
 <path d="M0 107H800" stroke="#849ac7" stroke-width="6"/>
 <rect x="205" y="136" width="390" height="305" rx="130" fill="#afc2f1"/>
 <rect x="213" y="144" width="374" height="289" rx="124" fill="#cedcff" stroke="#eff6ff" stroke-width="3" stroke-dasharray="6 5"/>
 <ellipse cx="400" cy="301" rx="119" ry="48" fill="#91a6d6"/>
 <g stroke="#374f83" stroke-width="3">
 <ellipse cx="400" cy="285" rx="113" ry="47" fill="#89a2d4"/><ellipse cx="400" cy="274" rx="113" ry="47" fill="#fffaf1"/>
 <path fill="#4e6aa4" d="M318 255h36l7 23h-36zM446 255h36l-7 23h-36z"/>
 <path d="M322 279h49M429 279h49"/><path fill="#fff" d="M381 286l27-7 13 16-27 6z"/>
 </g>
 <use href="#fernAI" x="27" y="95"/><use href="#fernAI" x="773" y="95"/>
 <use href="#fernAI" x="235" y="464"/>
 <g transform="translate(490 441)" stroke="#5f5778" stroke-width="2"><rect width="86" height="51" rx="4" fill="#cb946c"/>
 ${['#3e72bd','#f79a6f','#4bb8ab','#f4d487','#658add','#fff'].map((c,i)=>`<path fill="${c}" d="M${6+i*12} 6h11v25h-11z"/>`).join('')}<path d="M1 32h84"/></g>
 <text x="400" y="478" text-anchor="middle" fill="#45669f" font-size="16" font-weight="800" letter-spacing="3">KIKI AI OFFICE</text>
 ${Array.from({length:10},(_,i)=>`<use href="#deskAI" transform="translate(${i%2?778:22} ${151+75*Math.floor(i/2)}) scale(${i%2?-1:1} .88)"/>`).join('')}
 </svg>`
}
function office(room){
 const q=s=>room.querySelector(s)
 const monitor=document.createElement('div')
 monitor.className='office-monitor'
 q('.room-scene').after(monitor)
 q('.room-scene').insertAdjacentHTML('afterbegin',art())
 q('.room-label').insertAdjacentHTML('afterend',`<div class="office-tools"><div role="group" aria-label="협업 보기"><button data-view="office">사무실</button><button data-view="table">회의실</button><button data-view="mini">간소화</button></div><label><input type="checkbox"> 저사양</label><button class="expand-office">전체 화면</button></div>`)
 const tools=q('.office-tools'),light=q('.office-tools input'),full=q('.expand-office')
 for(const b of tools.querySelectorAll('button'))b.type='button'
 let redraw=()=>{}
 function update(mode){
  room.dataset.view=mode
  room.classList.toggle('economy',light.checked)
  q('.room-label strong').textContent=mode==='office'?'KIKI AI Office':mode==='mini'?'협업 요약':'작전 회의실'
  for(const b of tools.querySelectorAll('[data-view]'))b.setAttribute('aria-pressed',String(b.dataset.view===mode))
  redraw()
 }
 function save(){
  try{localStorage.setItem('kiki.office',JSON.stringify([room.dataset.view,light.checked]))}catch{}
 }
 let prefs
 try{prefs=JSON.parse(localStorage.getItem('kiki.office'))}catch{}
 light.checked=prefs?.[1]===true
 update(['table','mini'].includes(prefs?.[0])?prefs[0]:'office')
 light.onchange=()=>{update(room.dataset.view);save()}
 for(const b of tools.querySelectorAll('[data-view]'))b.onclick=()=>{update(b.dataset.view);save()}
 full.hidden=!document.fullscreenEnabled
 full.onclick=async()=>{
  try{if(document.fullscreenElement===room)await document.exitFullscreen();else await room.requestFullscreen()}
  catch{full.textContent='전체 화면 불가'}
 }
 room.onfullscreenchange=()=>{full.textContent=document.fullscreenElement===room?'전체 화면 종료':'전체 화면'}
 return {
  bind(fn){redraw=fn},
  metrics(live,entry){
   monitor.hidden=!live
   if(!live){monitor.textContent='';return}
   const gpu=live.gpu,age=Date.now()-Date.parse(gpu?.at)
   const values=typeof watchSnapshot==='undefined'?[]:watchSnapshot.items
    .filter(i=>!['unknown','stale'].includes(watchState(i,watchSnapshot.status)))
    .map(i=>i.metrics?.cpu_percent).filter(Number.isFinite)
   const cpu=values.length?Math.max(...values).toFixed(1)+'%':'—'
   const usage=age>=0&&age<45000&&Number.isFinite(gpu.percent)?gpu.percent+'%':'—'
   monitor.textContent='노드 CPU 최고 '+cpu+'　 GPU '+usage+(live.gpu_pressure?' · 고부하':'')+'　추론 대기 '+(live.waiting||0)+'건　'+(entry?.Incident?'장애 '+entry.Incident:'진행 작업 '+(live.activity||[]).filter(a=>a.state==='running').length+'건')
  },
  place(role,i,group,side,entry,running,waiting){
   const index=group.indexOf(role)
   let [x,y]=index<0?home(i):seats[index]
   if(index<2&&index>=0&&!side)x=100-x
   const state=index===0?entry?.State:''
   let sign=''
   if(state==='resolved'&&group.length>1)sign='🙌'
   else if(['error','failed','critical'].includes(state))sign='❗'
   else if(state==='hold'&&entry.Text?.includes('승인'))sign='🕒'
   else if(state==='hold'||state==='conflict')sign='❓'
   else if(waiting||state==='approval')sign='🕒'
   else if(running||index===0){
    sign=({observer:'📡',investigator:'🔎',librarian:'📖',executor:'🔧',curator:'📚',verifier:'🔍',daybreak:'🛡️'})[role]||'⌨️'
    if(index<0){
     if(role==='curator'||role==='librarian'){x=59;y=89}
     if(role==='investigator'){x=29;y=53}
     if(role==='executor'){x=72;y=58}
    }
   }
   return {x,y,sign}
  }
 }
}
window.botStudio.office=office
})();
