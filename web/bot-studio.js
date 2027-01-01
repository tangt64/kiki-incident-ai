// 모든 아이콘은 로컬 벡터로 그린다. 사용자 색은 검증한 6자리 값만 허용한다.
(()=>{
 const roles=['autopilot','observer','investigator','librarian','proposer','daybreak','auditor','executor','verifier','curator']
 const names=['지휘','감시','조사','검색','설계','보안','감사','실행','검증','지식']
 const modes=['역할 심볼','픽셀아트형','추상형']
 const hues=['#334a86','#1a6297','#086d83','#276760','#635396','#395679','#825728','#3059a2','#097463','#515a78']
 // 지휘, 감시, 조사, 검색, 설계, 보안, 감사, 실행, 검증, 지식 순서
 const glyphs=[
  'M0-9 9 0 0 9-9 0ZM0-3 3 0 0 3-3 0Z',
  'M-10 0Q0-14 10 0Q0 14-10 0ZM3 0A3 3 0 1 1-3 0A3 3 0 1 1 3 0',
  'M3 3 9 9M5-2a7 7 0 1 1-14 0 7 7 0 1 1 14 0',
  'M-9-6C-9-11 9-11 9-6S-9-1-9-6V6C-9 11 9 11 9 6V-6M-9 0C-9 5 9 5 9 0',
  'M-9 9-8 3 4-9 9-4-3 8ZM1-6 6-1',
  'M0-10 8-7V0Q8 6 0 10Q-8 6-8 0V-7ZM-3 0 0 3 4-2',
  'M-7-8H7V9H-7ZM-3-9H3V-6H-3ZM-3 1 0 4 4-1',
  'M-9 6-1-2Q-3-10 5-10L2-5 5-2 10-5Q10 3 3 2L-5 10Z',
  'M-4 0-1 3 5-3M9 0A9 9 0 1 1-9 0A9 9 0 1 1 9 0',
  'M0-6Q-5-9-10-7V7Q-5 5 0 8Q5 5 10 7V-7Q5-9 0-6V8'
 ]
 const extras={
  chaos:['#72528b','M-4-9H4M-2-9V-3L-9 8H9L2-3V-9M-5 3H5'],
  custom:['#466382','M0-10V-4M-9 5-4 2M9 5 4 2M4 0A4 4 0 1 1-4 0A4 4 0 1 1 4 0M-8-5 0-10 8-5V5L0 10-8 5Z'],
  user:['#4b6176','M4-4A4 4 0 1 1-4-4A4 4 0 1 1 4-4M-8 9C-8 0 8 0 8 9']
 }
 // 작은 아이콘에는 동작 대신 역할 기호를 크게 표시한다.
 function emblem(color,glyph,user=false){
  const frame=user?'<circle cx="40" cy="40" r="36"/>':
   '<path d="M4 12Q4 5 11 7L26 14H54L69 7Q76 5 76 12V50Q76 74 51 74H29Q4 74 4 50Z"/>'
  const ears=user?'':'<path d="M11 16L20 20L11 25ZM69 16L60 20L69 25Z" opacity=".62"/>'
  // 임의로 지정한 밝은 색에도 기호가 묻히지 않도록 명도를 비교한다.
  const [r,g,b]=color.slice(1).match(/../g).map(h=>{const v=parseInt(h,16)/255;return v<=.04045?v/12.92:((v+.055)/1.055)**2.4})
  const light=.2126*r+.7152*g+.0722*b>.22
  const fg=light?'#0b1d34':'#fff'
  return `<g fill="${color}" stroke="${fg}" stroke-opacity=".18" stroke-width="1.6">${frame}</g>
   <g fill="${fg}">${ears}</g>
   <g transform="translate(40 ${user?40:44}) scale(2.05)"><path class="bot-tool" d="${glyph}" fill="none" stroke="${fg}" stroke-width="2.15" stroke-linecap="round" stroke-linejoin="round"/></g>`
 }

 // 공통 얼굴 좌표 80 × 50. 눈과 입은 장면별 동작에 연결한다.
 function catFace(color,eyes,expression=''){
  return `<g stroke-linejoin="round">
   <path d="M5 6Q5 0 11 3L25 10H55L69 3Q75 0 75 6V30Q75 50 54 50H26Q5 50 5 30Z" stroke="#102341" stroke-width="3" fill="#365776"/>
   <path d="M10 9L19 13L10 17ZM70 9L61 13L70 17Z" fill="#67dfd2"/>
   <rect x="10" y="17" width="60" height="28" rx="12" fill="#0c213c"/>
   <path d="M32 13h16" stroke="${color}" stroke-width="3.5" stroke-linecap="round"/>
   <g class="${eyes}" data-p="eyes" stroke="#dcffff" stroke-linecap="round" stroke-width="5"><path d="M27 27v7M53 27v7"/></g>
   ${expression}</g>`
 }
 function avatar(i,m){
 const c=options.colors[i],ink='#102445'
 const icon=`<path d="${glyphs[i]}" fill="none" stroke="white" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"/>`
 const robot=emblem(c,glyphs[i])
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
  if(i<0){
   const key=Object.hasOwn(extras,role)?role:'custom'
   const n=document.createElement('span')
   n.className='agent-avatar role-emblem '+key
   n.setAttribute('aria-hidden','true')
   n.innerHTML='<svg viewBox="0 0 80 80">'+emblem(...extras[key],key==='user')+'</svg>'
   return n
  }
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
    <button type="button" data-theme-choice="night"><span aria-hidden="true"></span>모던 오피스</button>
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
 window.botStudio={catFace,bot,roles,names,glyphs,preferences:()=>({...options,colors:options.colors.slice()}),refresh:container=>container.querySelectorAll('.kiki-bot').forEach(paint)}
 if(document.getElementById("view-settings"))settings()
})();
