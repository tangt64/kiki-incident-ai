(()=>{
const roles={autopilot:'지휘',observer:'감시',investigator:'조사',librarian:'검색',proposer:'설계',daybreak:'보안',auditor:'감사',executor:'실행',verifier:'검증',curator:'지식'};

const panel=document.createElement('section');
panel.id='crew-room';
panel.innerHTML=`<header><strong>에이전트 협업</strong><span role="status"></span><small></small></header>
<div class="crew-roster"></div><details><summary>역할별 대화 · 인계 기록 · 훈련</summary>
<div class="crew-tools"><select aria-label="장애별 기록"><option value="">전체 장애</option></select><button type="button">다시 보기</button><button type="button">모의 훈련</button></div>
<div class="crew-practice" hidden><p>중복 설정이 확인됐습니다. 어떤 대응을 선택할까요?</p><button type="button">바로 재시작</button> <button type="button">백업·수정안 승인</button></div><p class="crew-summary"></p><div class="crew-lines"></div></details>`;
const get=s=>panel.querySelector(s), select=get('select'),buttons=panel.querySelectorAll('button'),lines=get('.crew-lines');
function el(tag,text){const x=document.createElement(tag);x.textContent=text;return x}
const renderMeeting=window.botStudio.meeting(panel);
get('.crew-tools').before(get('.crew-roster'));
// 좁은 화면에서는 대화 서랍을 닫고 같은 장애 기록이 있는 본문으로 이동한다.
const openFlow=el('button','업무 흐름');
openFlow.type='button';openFlow.id='conversation-show-flow';
document.getElementById('conversation-title')?.after(openFlow);
openFlow.onclick=()=>{
 if(!isAuthenticated())return;
 document.querySelector('#conversation-drawer[open]')?.close();
 if(!panel.isConnected)location.hash='agent';
 requestAnimationFrame(()=>{
  if(!panel.isConnected)return;
  get('.bot-room.closed .room-label button')?.click();
  const target=get('.office-tools [data-view=flow]');
  if(!target)return;target.click();target.focus({preventScroll:true});panel.scrollIntoView({block:'center'});
 });
};
const tiles={};
for(const [role,name] of Object.entries(roles)){
 const tile=el('button','');tile.type='button';tile.dataset.role=role;
 const pic=conversationAvatar(role);
 tile.append(pic,el('strong',name),el('small','확인 중'));
 tile.onclick=()=>{stop();filter=filter===role?'':role;get('.crew-tools').closest('details').open=true;draw()};
 tiles[role]=tile;get('.crew-roster').append(tile);
}
let data=null,filter='',busy=false,replay=null,timer,epoch=0,view='',lastStamp='';
function stop(){get(".crew-practice").hidden=true;clearInterval(timer);replay=null;buttons[0].textContent='다시 보기';buttons[1].textContent='모의 훈련';lastStamp=''}
function history(){return (data?.events||[]).filter(e=>(!filter||e.Role===filter||e.Next===filter)&&(!select.value||select.value===e.Incident)).sort((a,b)=>Date.parse(a.At)-Date.parse(b.At))}
function play(sim){
 if(replay){stop();draw();return}
 get('.crew-practice p').textContent='중복 설정이 확인됐습니다. 어떤 대응을 선택할까요?';
 const steps=sim?[['observer','investigator','서비스 실패 신호 수집'],['investigator','librarian','중복 설정 확인 · 재시작 보류'],['librarian','proposer','검증된 사례 전달'],['proposer','auditor','설정 수정안 제출'],['auditor','executor','모의 승인 통과'],['executor','verifier','모의 적용 완료'],['verifier','curator','정상 복귀 확인']].map(([Role,Next,Text])=>({Role,Next,Text,State:'sim'})):history();
 if(!steps.length)return;
 if(!sim)steps.sort((a,b)=>Date.parse(a.At)-Date.parse(b.At)||((a.Seq||0)-(b.Seq||0)));
 replay={sim,steps,n:1};buttons[sim?1:0].textContent='실시간 복귀';lastStamp='';draw();
 timer=setInterval(()=>{if(sim&&replay.n===4&&!replay.approved){get(".crew-practice").hidden=false;return}if(replay.n>=steps.length){clearInterval(timer);replay.finished=true;draw();return}replay.n++;draw()},1200)
}
buttons[2].onclick=()=>{if(!replay?.sim)return;get('.crew-practice p').textContent='중복 설정이 남아 있어 재시작만으로 해결할 수 없습니다. 원인 수정과 검증 절차를 선택하세요.'};
buttons[3].onclick=()=>{if(!replay?.sim)return;replay.approved=true;get('.crew-practice').hidden=true};
buttons[0].onclick=()=>play(false);buttons[1].onclick=()=>play(true);
select.onchange=()=>{stop();draw()};
function draw(){
 const all=replay?replay.steps.slice(0,replay.n):history(),last=all.at(-1);
 renderMeeting(data,replay,all,!!filter||!!select.value);
 const sum=key=>Object.values(data?.[key]||{}).reduce((a,b)=>a+b,0);
 const gpu=data?.gpu,age=Date.now()-Date.parse(gpu?.at);
 get('header span').textContent=replay?(replay.sim?'모의 훈련 · 실행 없음':'기록 재생')+' '+replay.n+'/'+replay.steps.length:data?'실시간 · 3초 갱신':'상태 확인 지연';
 get('header small').textContent=data&&!replay?'GPU '+(age>=0&&age<45000?gpu.percent+'%':'미확인')+' · 추론 '+data.active+'/'+data.limit+' · 대기 '+data.waiting+(age>=0&&age<45000&&gpu.total_mib?' · VRAM '+Math.round(gpu.used_mib/gpu.total_mib*100)+'%':'')+(data.mean_response_ms?' · 토론 평균 '+(data.mean_response_ms/1000).toFixed(1)+'초':'')+' · 부하로 지연 '+sum('deferred')+'회':'';
 for(const [role,tile] of Object.entries(tiles)){
 const a=data?.activity?.find(x=>x.role===role&&x.state==='running')||data?.activity?.find(x=>x.role===role),speaking=replay?!replay.finished&&last?.Role===role:data?.discussion?.some(x=>x.speaker===role);
 const queued=!replay&&(a?.state==='queued'||data?.queued_roles?.[role]>0),active=!queued&&!replay&&a?.state==='running',slow=active&&Date.now()-Date.parse(a.started_at)>120000;
 tile.classList.toggle('talk',!!speaking&&!queued);tile.classList.toggle('working',!!active);tile.setAttribute('aria-pressed',String(role===filter));
 tile.querySelector('small').textContent=queued?(a?.state==='queued'?'노드 대기':data.gpu_pressure?'GPU 대기':'추론 대기'):speaking?'토론 중':active&&a.mode==='ssh'?'SSH 확인':active&&role==='verifier'?'검증 중':active&&a.mode==='analysis'?'추론 중':replay?last?.Next===role?'인계':'대기':!data?'미확인':slow?'장기 작업':active?'작업 중':a?.state==='failed'?'최근 실패':'대기';
 tile.title=roles[role]+' · '+(data?.calls?.[role]||0)+'회 추론 · '+(data?.tokens?.[role]??'미보고')+' 토큰';
 }
 const stamp=JSON.stringify([filter,select.value,replay?.n,all.length,last?.Seq,last?.At,data?.tokens]);
 if(lastStamp===stamp)return;lastStamp=stamp;
 const metrics=replay?all:(data?.events||[]).filter(e=>!select.value||e.Incident===select.value);
 const runs=metrics.filter(e=>e.Role==='executor'&&e.MS>0),ok=new Set(metrics.filter(e=>e.State==='resolved').map(e=>e.Incident)),attempts=new Set(runs.map(e=>e.Incident));
 const recovered=[...attempts].filter(id=>ok.has(id)).length;
 get('.crew-summary').textContent=replay?.sim?'훈련 예시입니다. 서버 변경과 지식 저장은 없습니다.':(roles[filter]||'전체')+' · 최근 기록 '+all.length+'건 · 대상 전체 실행 후 종결 '+recovered+'/'+attempts.size+'건'+(runs.length?' · 평균 실행 '+(runs.reduce((n,e)=>n+e.MS,0)/runs.length/1000).toFixed(1)+'초':'')+' · '+((filter?data?.tokens?.[filter]:sum('tokens'))||'미보고')+' 토큰 (프로세스 누적)';
 const fragment=document.createDocumentFragment();
 for(const e of all.slice(-60).reverse()){
 const row=el('article','');row.dataset.state=e.State;
 const stance=e.State==='llm'?e.Text.match(/\[(동의|합의|이견|반박|판단 유보|보류)\]/)?.[1]:null;
 if(stance)row.dataset.stance=stance;
 row.append(conversationAvatar(e.Role));
 row.dataset.role=e.Role;const bubble=el('div','');bubble.append(el('strong',(roles[e.Role]||e.Role)+(e.Next?' → '+(roles[e.Next]||e.Next):'')+(e.State==='llm'?' · Local LLM':'')),el('p',e.Text));
 if(e.At)bubble.append(el('small',new Date(e.At).toLocaleTimeString('ko-KR')+' '+(e.Incident||'')+(e.MS?' · '+e.MS+'ms':'')));
 row.append(bubble);fragment.append(row);
 }
 lines.replaceChildren(fragment);if(!all.length)lines.textContent=data?'아직 해당 기록이 없습니다.':'연결 확인 중입니다.';
}
let lastUpdate=0;
async function refresh(){
 const target=location.hash==='#agent'&&isAuthenticated()?location.hash:'';
 if(target!==view){
 epoch++;view=target;stop();data=null;filter='';select.length=1;panel.remove();draw();
 if(view){window.botStudio.refresh(panel);document.getElementById('agent-stage').prepend(panel)}
 }
 if(!view)return;
 if(document.hidden){epoch++;data=null;stop();draw();return}
 if(busy){if(!replay&&Date.now()-lastUpdate>10000){data=null;draw()}return}
 const id=epoch;busy=true;
 try{
 const fresh=await call('/api/agent/feed?view=crew');
 if(id!==epoch)return;
 if(!isAuthenticated()){data=null;stop();select.length=1;panel.remove();view='';return}
 data=fresh;lastUpdate=Date.now();
 const ids=[...new Set(data.events.map(e=>e.Incident).filter(Boolean))].sort();
 if(!replay&&ids.join(',')!==Array.from(select.options).slice(1).map(o=>o.value).join(',')){
 const old=select.value;select.length=1;for(const key of ids)select.add(new Option(key,key));select.value=ids.includes(old)?old:'';
 }
 }catch{if(id===epoch){data=null;lastStamp=''}}
 finally{busy=false;if(id===epoch)draw();else if(view&&!document.hidden)refresh()}
}
window.addEventListener('trial-step',refresh);
window.addEventListener('hashchange',refresh);document.addEventListener('visibilitychange',refresh);setInterval(()=>{
 if(document.hidden)return;
 if(data&&!data.active&&!data.waiting&&!data.discussion?.length&&Date.now()-lastUpdate<8500&&data.events.every(e=>Date.now()-Date.parse(e.At)>30000))return;
 refresh();
},3000);refresh();
})();
