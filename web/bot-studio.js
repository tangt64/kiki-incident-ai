// 모든 아이콘은 로컬 벡터로 그린다. 사용자 색은 검증한 6자리 값만 허용한다.
(()=>{
 const roles=['autopilot','observer','investigator','librarian','proposer','daybreak','auditor','executor','verifier','curator']
 const names=['지휘','감시','조사','검색','설계','보안','감사','실행','검증','지식']
 const modes=['로봇형','픽셀아트형','추상형']
 const hues=['#8653e7','#2773e7','#028bbb','#00877c','#e87521','#db394f','#d19300','#4656bf','#0c9a61','#d24c9b']
 const glyphs=['M-9 4v-5a9 9 0 0118 0v6H5v-6h4M-9-1h4v6h-4zM9 5q0 5-8 5','M0-9a9 9 0 109 9M0-5a5 5 0 105 5M0 0l8-8','M4 4l6 6M5-2a7 7 0 11-14 0 7 7 0 1114 0','M-9-6Q0-13 9-6V6Q0 13-9 6ZM-9-6Q0 1 9-6M-9 0Q0 7 9 0','M-9 9l2-7L5-10l5 5L-2 7zM2-7l5 5','M0-10l9 4v6q-1 6-9 10-8-4-9-10v-6zM0-4v5M0 5v.3','M-8-9h16V9H-8ZM-4-3l2 2 5-5M-4 4h8','M-9 6l8-8q-2-8 6-8L2-5l3 3 5-3q0 8-8 7l-8 8z','M-9 0l6 6 12-13','M0-6q-5-4-10-2V7q5-2 10 2 5-4 10-2V-8q-5-2-10 2zM0-6V9']

 function avatar(i,m){
 const c=options.colors[i],ink='#102445'
 const icon=`<path d="${glyphs[i]}" fill="none" stroke="white" stroke-width="${i===8?4:2.7}" stroke-linecap="round" stroke-linejoin="round"/>`
 let head=[`<path d="M16 50V38a24 24 0 0148 0v12" fill="none" stroke="${ink}" stroke-width="6"/>`,`<path d="M40 24V11M31 9q9-7 18 0M34 14q6-5 12 0" fill="none" stroke="${c}" stroke-width="3.5"/>`,`<path d="M22 24l6-12h24l6 12" fill="${c}" stroke="${ink}" stroke-width="3"/>`,`<rect x="26" y="10" width="28" height="14" rx="6" fill="${c}"/><path d="M30 16h20" stroke="white" stroke-width="3"/>`,`<path d="M17 28Q40-4 62 28Z" fill="${c}" stroke="${ink}" stroke-width="3"/>`,`<path d="M15 33Q17 11 40 11T65 33Z" fill="${c}" stroke="${ink}" stroke-width="3"/><path d="M40 12v13" stroke="white" stroke-width="5"/>`,`<path d="M24 23l-5-13 15 10 6-12 6 12 15-10-5 13" fill="${c}" stroke="${ink}" stroke-width="3"/>`,`<path d="M30 25l-9-14m29 14 9-14" stroke="${ink}" stroke-width="4"/><circle cx="21" cy="11" r="5" fill="${c}"/><circle cx="59" cy="11" r="5" fill="${c}"/>`,`<ellipse cx="40" cy="12" rx="16" ry="6" fill="none" stroke="${c}" stroke-width="4"/>`,`<path d="M40 26Q13 8 36 10l4 6q22-17 15 0z" fill="${c}"/>`][i]
 let face=`<g class="bot-eyes" fill="#94f6ff"><rect x="27" y="36" width="6" height="10" rx="3"/><rect x="47" y="36" width="6" height="10" rx="3"/></g><path class="bot-mouth" d="M36 48q4 4 8 0" stroke="#fff" stroke-width="2.6" stroke-linecap="round" fill="none"/>`
 const robot=`<g fill="${ink}"><rect class="left-shoe" x="22" y="69" rx="3" width="14" height="8"/><rect class="right-shoe" x="44" y="69" rx="3" width="14" height="8"/></g><g stroke="${ink}" stroke-width="3"><path d="M20 73q0-23 20-23t20 23Z" fill="${c}"/><rect x="7" y="33" width="66" height="18" rx="6" fill="${c}"/></g>${head}<rect x="13" y="20" width="54" height="41" rx="17" fill="#f8fbff" stroke="${ink}" stroke-width="3.5"/><rect x="19" y="28" width="42" height="26" rx="11" fill="${ink}"/><path d="M33 24h14" stroke="${c}" stroke-width="4" stroke-linecap="round"/>${face}<circle class="bot-led" cx="40" cy="10" r="3" fill="${c}"/><g transform="translate(59 60)"><g class="bot-tool"><circle r="15" fill="${c}" stroke="white" stroke-width="2"/>${icon}</g></g>`
 const pixel=`<g shape-rendering="crispEdges" transform="scale(4)"><path fill="${ink}" d="M3 6h2V4h10v2h2v2h1v6h-2v2h-1v3h-4v-2H9v2H5v-3H4v-2H2V8h1Z"/><path fill="${c}" d="M4 6h12v2h1v5h-2v2H5v-2H3V8h1zM6 16h8v1H6Z"/><path fill="white" d="M5 6h7v1H5v2H4V7h1Z"/><path fill="${ink}" d="M5 9h10v5H5z"/><path class="bot-eyes" fill="#a9ffff" d="M7 10h2v3H7zm5 0h2v3h-2z"/><path fill="${c}" d="${['M5 4V2h2v2h6V2h2v3H5','M9 5V1h2v4','M4 5V2h3v3h6V2h3v3','M6 5V2h8v3','M7 5V3h2V1h2v2h2v2','M4 5V3h4V2h4v1h4v2','M5 5V1h2v2h2V1h2v2h2V1h2v4','M5 5V1h2v4h6V1h2v4','M7 5V1h6v4h-2V3H9v2','M6 5V3h3V1h2v2h3v2'][i]}Z"/></g><g transform="translate(61 59)"><g class="bot-tool"><path d="M-14-14h28v28h-28z" fill="${c}" stroke="${ink}" stroke-width="3"/>${icon}</g></g>`
 const abstract=`<circle cx="40" cy="40" r="36" fill="${c}" opacity=".09"/><g class="bot-orbit" stroke="${c}" stroke-width="3.2" fill="none"><circle cx="40" cy="40" r="31" stroke-dasharray="${18+i*3} 7" /><circle cx="40" cy="9" r="5" fill="${c}" stroke="#fff"/></g><g transform="translate(40 40)"><polygon points="${Array.from({length:[6,16,5,8,4,6,8,5,16,4][i]},(_,k)=>k).map((k,_,arr)=>[23*Math.sin(k*6.283/arr.length),-23*Math.cos(k*6.283/arr.length)].join(',')).join(' ')}" fill="${c}"/><g class="bot-tool" transform="scale(1.45)">${icon}</g></g>`
 return `<svg viewBox="0 0 80 80" aria-hidden="true">${[robot,pixel,abstract][m]}</svg>`
 }

 const key='incident.ui.bots.v1',root=document.documentElement
 const defaults=()=>({officeTheme:'night',style:0,animate:true,speed:1,size:1,colors:hues.slice()})
 const options=defaults()
 try{
  const raw=JSON.parse(localStorage.getItem(key)||'{}')
  if(raw.officeTheme==='hercules')options.officeTheme=raw.officeTheme
  if([0,1,2].includes(raw.style))options.style=raw.style
  if(typeof raw.animate==='boolean')options.animate=raw.animate
  for(const prop of ['speed','size'])if([.75,1,1.25].includes(raw[prop]))options[prop]=raw[prop]
  options.colors=hues.map((c,i)=>typeof raw.colors?.[i]==='string'&&/^#[a-f0-9]{6}$/i.test(raw.colors[i])?raw.colors[i]:c)
 }catch{}
 function paint(node){
  const i=Number(node.dataset.bot)
  node.dataset.style=modes[options.style];node.style.setProperty('--bot-color',options.colors[i])
  node.innerHTML=avatar(i,options.style)
 }
 function bot(role){
  const i=roles.indexOf(role==='assistant'?'auditor':role)
  if(i<0)return null
  const n=document.createElement('span')
  n.className='agent-avatar kiki-bot '+roles[i];n.dataset.bot=i
  n.setAttribute('aria-hidden','true');paint(n);return n
 }
 const motion=matchMedia('(prefers-reduced-motion: reduce)')
 function apply(){
  root.dataset.officeTheme=options.officeTheme
  root.dataset.botSkin=options.style
  root.dataset.botMotion=options.animate&&!motion.matches?'on':'off'
  if(root.dataset.botMotion==='off')document.querySelectorAll('.room-bot').forEach(n=>n.getAnimations({subtree:true}).forEach(a=>a.cancel()))
  root.style.setProperty('--bot-size',options.size)
  root.style.setProperty('--beat',(1/options.speed)+'s')
  document.querySelectorAll('.kiki-bot').forEach(paint)
  document.querySelectorAll('.bot-preview').forEach((node,i)=>node.innerHTML=avatar(2,i))
  document.dispatchEvent(new Event('kiki-bot-change'))
  const note=document.querySelector('#bot-motion-note')
  if(note)note.textContent=motion.matches?'기기의 동작 줄이기 설정을 우선합니다.':'진행 중인 작업과 발언에만 반응합니다.'
 }
 motion.addEventListener('change',apply)
 function settings(){
  const panel=document.createElement('details')
  panel.id='bot-settings'
  panel.innerHTML='<summary>에이전트 외형과 동작</summary><p>이 브라우저에만 저장합니다. 밝은 화면과 다크 모드는 사이드바의 테마 설정을 따릅니다.</p><div class="bot-styles"></div><div class="bot-controls"><label><input type="checkbox" name="animate"> 애니메이션</label><label>동작 속도<select name="speed"><option value="0.75">느리게</option><option value="1">기본</option><option value="1.25">빠르게</option></select></label><label>아이콘 크기<select name="size"><option value="0.75">작게</option><option value="1">기본</option><option value="1.25">크게</option></select></label></div><p id="bot-motion-note"></p><strong>역할별 색상</strong><div class="bot-colors"></div><button type="button" class="secondary">기본값 복원</button> <span role="status"></span>'
  const q=s=>panel.querySelector(s)
  q('.bot-styles').insertAdjacentHTML('beforebegin',`
   <fieldset class="office-themes"><legend>KIKI AI Office 테마</legend>
    <button type="button" data-theme-choice="night"><span aria-hidden="true"></span>야간 관제실</button>
    <button type="button" data-theme-choice="hercules"><span aria-hidden="true"></span>허큘리스 그린</button>
   </fieldset>
   <p>사무실에만 적용됩니다. 허큘리스 그린은 녹색 픽셀과 주사선을 사용합니다. 장애 경고는 두 테마 모두 빨간색으로 표시합니다.</p>
   <strong>에이전트 아이콘</strong>`)
  const themes=panel.querySelectorAll('[data-theme-choice]')
  for(const button of themes)button.onclick=()=>{
   options.officeTheme=button.dataset.themeChoice
   save()
   document.dispatchEvent(new Event('kiki-office-select'))
  }
  function sync(){
   for(const b of themes)b.setAttribute('aria-pressed',String(b.dataset.themeChoice===options.officeTheme))
   panel.querySelectorAll('[data-skin]').forEach((n,i)=>n.setAttribute('aria-pressed',String(i===options.style)))
   q('[name=animate]').checked=options.animate
   for(const prop of ['speed','size'])q('[name='+prop+']').value=options[prop]
   panel.querySelectorAll('[type=color]').forEach((n,i)=>n.value=options.colors[i])
   apply()
  }
  function save(){
   sync()
   try{localStorage.setItem(key,JSON.stringify(options));q('[role=status]').textContent='설정을 저장했습니다.'}
   catch{q('[role=status]').textContent='현재 화면에만 적용했습니다. 브라우저 저장소를 확인하세요.'}
  }
  modes.forEach((name,i)=>{
   const b=document.createElement('button');b.type='button';b.dataset.skin=i
   b.innerHTML='<span class="bot-preview" aria-hidden="true"></span>'+name
   b.onclick=()=>{options.style=i;save()};q('.bot-styles').append(b)
  })
  roles.forEach((role,i)=>{
   const label=document.createElement('label'),input=document.createElement('input')
   input.type='color';input.setAttribute('aria-label',names[i]+' 색상')
   input.onchange=()=>{options.colors[i]=input.value;save()}
   label.append(bot(role),names[i],input);q('.bot-colors').append(label)
  })
  q('[name=animate]').onchange=e=>{options.animate=e.target.checked;save()}
  for(const prop of ['speed','size'])q('[name='+prop+']').onchange=e=>{options[prop]=Number(e.target.value);save()}
  q('.secondary').onclick=()=>{Object.assign(options,defaults());save()}
  const view=document.querySelector('#view-settings')
  view.querySelector('p').after(panel);sync()
 }
 apply()
 window.botStudio={bot,roles,names,glyphs,preferences:()=>({...options,colors:options.colors.slice()}),refresh:container=>container.querySelectorAll('.kiki-bot').forEach(paint)}
 settings()
})();
