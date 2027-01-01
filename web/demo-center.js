(()=>{
'use strict'
const $=id=>document.getElementById(id)
const {roles,names,bot,office}=window.botStudio
const stage=office(document.querySelector('.bot-room'),{presentation:true})
const name=role=>role==='daybreak'?'Daybreak':names[roles.indexOf(role)]||'에이전트'
const modes={
 auto:['DEMO MODE'],interactive:['DEMO MODE'],
 history:['기록 재생','실제 장애 기록 재생','로그인한 계정의 최근 에이전트 기록을 한 번 조회합니다. 실제 장애 ID와 대화가 표시될 수 있습니다. 실행·저장 요청은 보내지 않습니다.','최근 기록 불러오기'],
 tour:['운영 데이터','운영 화면 둘러보기','운영 콘솔에서 노드명, 로그와 장애 내역 등 실제 데이터가 표시됩니다. 로그인 후 순환을 시작하면 아홉 개 화면을 읽기 전용으로 보여 줍니다.','운영 화면으로 이동'],
 lab:['실제 노드','실전 복구 실습','실습 전용 노드에서 systemd 시험 장애를 생성하고 복구합니다. SSH 권한과 관리자의 별도 동의가 필요합니다. 운영 노드를 선택하지 마세요.','실습 준비 화면으로 이동']
}
const offline=location.protocol==='file:'||document.documentElement.hasAttribute('data-offline')
if(offline)$('home').href='#auto'
const simulated=()=>mode==='auto'||mode==='interactive'
const current=()=>list[index]
const stateName={approved:'승인',executed:'복구 실행',llm:'토론',resolved:'종결',verification:'검증',saved:'지식',ready:'인계',start:'실행',failed:'실패',hold:'보류',observed:'관측',security:'보안',assessed:'점검',rules:'판단'}
let mode,list,index,pos,running,approved,held,cycles,success,total,scored
let timer,remaining,started,request
let speed=1
const duration=3800
function node(tag,text){
 const n=document.createElement(tag);n.textContent=text;return n
}
function freeze(){
 if(timer!=null){
  remaining=Math.max(0,remaining-(performance.now()-started)*speed)
  clearTimeout(timer);timer=null
 }
}
function waiting(){return mode==='interactive'&&!approved&&!held&&!current().blocked&&pos===6}
function controls(){
 const pause=running&&!waiting()
 $('play').innerHTML='<svg aria-hidden="true" viewBox="0 0 24 24"><path d="'+(pause?'M8 5V19M16 5V19':'M6 4L19 12L6 20Z')+'"/></svg>'+(pause?'일시정지':held?'다시 시작':'재생')
 $('play').disabled=waiting()
 $('prev').disabled=pos===0||held
 $('next').disabled=waiting()||held||pos===current().steps.length-1
 $('decision').hidden=!waiting()
 $('evidence').hidden=waiting()
 document.documentElement.classList.toggle('paused',!pause)
}
function schedule(){
 freeze()
 if(!running||waiting()||document.hidden)return
 started=performance.now()
 timer=setTimeout(()=>{timer=null;advance(true)},remaining/speed)
}
function pause(){freeze();running=false;controls()}
function fillLog(steps){
 const log=$('log')
 log.replaceChildren()
 steps.forEach((s,i)=>{
  const item=node('li',''),copy=node('div','')
  item.dataset.stance=s.text.match(/^\[(반박|이견|합의|동의)\]/)?.[1]||''
  const when=s.time||String(i+1).padStart(2,'0')+' · '+s.phase
  copy.append(node('small',when),node('strong',name(s.role)),node('p',s.text))
  item.append(bot(s.role),copy);log.append(item)
 })
 log.scrollTop=log.scrollHeight
}
function paint(){
 const c=current(),steps=c.steps,sim=simulated()
 const s=held?{phase:'보류',role:'auditor',state:'hold',text:'운영자가 모의 실행을 보류했습니다.',proof:'원격 변경 없음 · 장애 유지',narration:'미해결 상태로 남깁니다. 다시 시작하면 처음부터 검토할 수 있습니다.',gpu:0}:steps[pos]
 const target=sim?steps[pos+1]?.role:s.next
 const next=held||waiting()||!roles.includes(target)||target===s.role?null:target
 const finished=pos===steps.length-1
 const done=steps.slice(0,pos+1).some(x=>x.state==='resolved')
 const result=held?'실행 보류':waiting()?'승인 대기':!sim?'과거 기록':done?'자동 종결':c.limit==='failed'&&pos>=8?'검증 실패':c.blocked&&pos>=6?(c.limit==='watch'?'관찰 지속':'변경 보류'):pos<2?'장애 감지':s.participants?.length?'토론 중':s.phase
 $('player').dataset.state=held||waiting()||c.limit==='failed'&&pos>=8||c.blocked&&pos>=6?'held':sim&&pos<2?'alert':done?'closed':'active'
 $('outcome').textContent=result
 $('node').textContent=c.host
 $('step-count').textContent=(pos+1)+' / '+steps.length
 $('counter').textContent=sim?cycles+'회차':'기록 '+(index+1)+' / '+list.length
 $('scenario').value=String(index)
 if(sim){
  if(!scored&&pos>=9&&!c.blocked&&!held){total++;success+=Number(done);scored=true}
  $('gpu').textContent=s.gpu+'%'
  document.querySelector('#gpu-box i i').style.width=s.gpu+'%'
  $('ratio').textContent=total?Math.round(100*success/total)+'% ('+success+'/'+total+')':'—'
 }
 $('proposal').textContent=c.plan||''
 $('proof').textContent=s.proof
 $('caption-role').replaceChildren(bot(s.role))
 $('caption-title').textContent=name(s.role)===s.phase?s.phase+' 담당':name(s.role)+' · '+s.phase
 $('caption-text').textContent=s.narration
 $('info').textContent=sim?(waiting()?'실행 전 결정을 선택하세요.':held?'실행 보류 · 복구와 종결을 진행하지 않았습니다.':'가상 데이터와 사전 작성한 대화입니다. 실제 서버를 변경하거나 GPU를 측정하지 않습니다.'):'과거에 기록된 대화입니다. 현재 상태와 다를 수 있으며 작업을 실행하지 않습니다.'
 const meeting=!!s.participants?.length
 if(!sim&&!roles.includes(s.role))$('info').textContent='사용자 정의 역할의 과거 기록입니다. 대화에서 내용을 확인하세요.'
 const event={Role:s.role,Next:next,State:s.state,Text:s.text,Seq:pos,Incident:c.id,At:s.at}
 stage.present({event,speaker:s.role,next,participants:s.participants||[],discussion:meeting,
  id:c.id,active:true,connected:true,status:result,speech:s.text,working:!held&&!waiting()&&(!finished||meeting)})
 fillLog([...steps.slice(0,pos),s])
 const rail=$('steps')
 if(rail.childElementCount!==steps.length||rail.dataset.id!==c.id){
  rail.dataset.id=c.id
  rail.replaceChildren(...steps.map((step,i)=>{
   const b=node('button',step.phase)
   b.onclick=()=>jump(i)
   b.setAttribute('aria-label',(i+1)+'단계 '+step.phase)
   return b
  }))
 }
 Array.from(rail.children).forEach((b,i)=>{
  b.disabled=held||mode==='interactive'&&!approved&&!c.blocked&&i>6
  b.className=i<pos?'past':''
  if(i===pos)b.setAttribute('aria-current','step');else b.removeAttribute('aria-current')
 })
 const selected=rail.children[pos]
 rail.scrollLeft=selected.offsetLeft-rail.offsetLeft-rail.clientWidth/2+selected.clientWidth/2
 controls()
 schedule()
}
function jump(i){
 if(held||i<0||i>=current().steps.length)return
 if(mode==='interactive'&&!current().blocked&&i>6&&!approved)return
 freeze();remaining=duration
 if(i<=6)approved=false
 pos=i;paint()
}
function begin(i,play=true){
 freeze();index=i;pos=0;approved=false;held=false;scored=false;running=play;remaining=duration
 paint()
}
function advance(auto){
 if(held||waiting())return
 if(pos+1<current().steps.length){jump(pos+1);return}
 if(!auto||$('loop').value==='off'){pause();return}
 cycles++
 begin($('loop').value==='all'?(index+1)%list.length:index)
}
function load(items){
 $('gate-status').textContent=''
 list=items;cycles=1;total=success=0
 $('gateway').hidden=true;$('player').hidden=false
 $('select-label').textContent=simulated()?'시나리오':'장애 기록'
 $('scenario').replaceChildren(...items.map((c,i)=>new Option(c.name,i)))
 for(const id of ['sample','ratio-box','gpu-box'])$(id).hidden=!simulated()
 $('loop').value=mode==='auto'?'all':'off'
 begin(0,mode!=='history'&&!matchMedia('(prefers-reduced-motion: reduce)').matches)
}
function navigate(){
 freeze();running=false;request?.abort()
 $('gate-status').textContent=''
 const hash=location.hash.slice(1)
 mode=Object.hasOwn(modes,hash)?hash:'auto'
 document.documentElement.dataset.modeActive=mode
 for(const b of document.querySelectorAll('[data-mode]'))b.setAttribute('aria-pressed',String(b.dataset.mode===mode))
 $('flag').textContent=modes[mode][0]
 if(simulated()){load(window.demoScenarios);return}
 $('gateway').hidden=false;$('player').hidden=true
 $('steps').replaceChildren()
 for(const id of ['caption-text','proof','node','caption-title','proposal'])$(id).textContent=''
 for(const el of document.querySelectorAll('.ko-say span,.ko-info span,#office-transcript'))el.textContent=''
 document.querySelector('.ko-say').removeAttribute('title')
 $('log').replaceChildren();$('scenario').replaceChildren();list=[]
 $('gate-label').textContent=modes[mode][0]
 $('gate-title').textContent=modes[mode][1]
 $('gate-copy').textContent=modes[mode][2]
 $('enter').textContent=modes[mode][3];$('enter').disabled=offline
 $('login').hidden=true
 $('gate-status').textContent=offline?'오프라인 미리보기에서는 자동·대화형 시연만 사용할 수 있습니다.':''
}
function historyCases(data){
 const groups=new Map()
 for(const e of data.events||[]){
  if(!e.Incident||!e.Role||!Number.isFinite(Date.parse(e.At)))continue
  if(!groups.has(e.Incident))groups.set(e.Incident,[])
  groups.get(e.Incident).push(e)
 }
 return [...groups].map(([id,events])=>{
  events.sort((a,b)=>Date.parse(a.At)-Date.parse(b.At)||(a.Seq||0)-(b.Seq||0))
  const participants=[...new Set(events.filter(e=>e.State==='llm'&&roles.includes(e.Role)).map(e=>e.Role))]
  const steps=events.map(e=>({
   participants:e.State==='llm'&&participants.length>1?participants:[],
   role:e.Role,phase:stateName[e.State]||'기록',state:e.State,
   text:String(e.Text||'기록 없음'),proof:id+' · '+new Date(e.At).toLocaleString('ko-KR'),
   narration:String(e.Text||'기록 없음'),at:e.At,time:new Date(e.At).toLocaleTimeString('ko-KR'),next:e.Next
  }))
  return {name:id,id,host:'기록 '+events.length+'건',steps}
 }).sort((a,b)=>Date.parse(b.steps.at(-1).at)-Date.parse(a.steps.at(-1).at))
}
$('enter').onclick=async()=>{
 if(offline)return
 if(mode==='tour'||mode==='lab'){location.href='./?presentation='+mode+'#demo';return}
 if(mode!=='history')return
 request=new AbortController()
 const {signal}=request
 $('enter').disabled=true;$('gate-status').textContent='최근 기록을 조회하고 있습니다.'
 try{
  const res=await fetch('/api/agent/feed?view=crew',{credentials:'same-origin',cache:'no-store',signal})
  if(signal.aborted)return
  if(!res.ok){
   if([401,403].includes(res.status)){$('login').hidden=false;throw Error('로그인과 조회 권한을 확인하세요.')}
   throw Error('기록 조회에 실패했습니다.')
  }
  const items=historyCases(await res.json())
  if(signal.aborted)return
  if(!items.length)throw Error('재생할 장애별 에이전트 기록이 없습니다.')
  load(items)
 }catch(err){if(!signal.aborted)$('gate-status').textContent=err.message}
 finally{if(!signal.aborted)$('enter').disabled=false}
}
for(const b of document.querySelectorAll('[data-mode]'))b.onclick=()=>{if(mode!==b.dataset.mode)location.hash=b.dataset.mode}
$('scenario').onchange=()=>begin(Number($('scenario').value),mode!=='history')
$('play').onclick=()=>{
 if(running){pause();return}
 if(held||pos===current().steps.length-1){begin(index);return}
 running=true;controls();schedule()
}
$('next').onclick=()=>advance(false)
$('prev').onclick=()=>jump(pos-1)
$('rewind').onclick=()=>begin(index)
$('speed').onchange=()=>{
 freeze();speed=Number($('speed').value)
 document.documentElement.style.setProperty('--beat',1/speed+'s')
 schedule()
}
$('accept').onclick=()=>{if(waiting()){approved=true;running=true;advance(false)}}
$('hold').onclick=()=>{if(waiting()){held=true;running=false;paint()}}
$('sub').onclick=()=>{
 const caption=document.querySelector('.caption')
 caption.hidden=!caption.hidden;$('sub').setAttribute('aria-pressed',String(!caption.hidden))
}
$('full').hidden=!document.fullscreenEnabled
$('full').onclick=async()=>{
 try{if(document.fullscreenElement)await document.exitFullscreen();else await document.documentElement.requestFullscreen()}
 catch{$('full').title='전체 화면 사용 불가'}
}
document.addEventListener('fullscreenchange',()=>{const t=document.fullscreenElement?'전체 화면 종료':'전체 화면';$('full').title=t;$('full').setAttribute('aria-label',t)})
document.addEventListener('visibilitychange',()=>{if(document.hidden)freeze();else if(!$('player').hidden)schedule()})
window.addEventListener('hashchange',navigate)
navigate()
})()
