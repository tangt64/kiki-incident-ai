// Render actual server activity separately from historical LLM opinions.
let teamMessages=[],teamActivities=[],teamExecutions=[];
const teamRoles=['observer','proposer','auditor','autopilot','executor'];
function teamState(card,state,text){
 if(!card)return;card.dataset.state=state;
 let chip=card.querySelector('.team-state');if(!chip){chip=document.createElement('span');chip.className='team-state';card.append(chip)}
 chip.textContent=text;
}
function buildTeamMap(){
 const map=document.querySelector('#view-agent .flow-map');if(!map||document.getElementById('team-board'))return;
 const board=document.createElement('div');board.id='team-board';board.className='team-board';board.setAttribute('aria-label','오토파일럿을 중심으로 검사·조치·감사·실행이 협업하는 운영팀 지도');
 board.innerHTML='<svg class="team-links" viewBox="0 0 600 420" preserveAspectRatio="none" aria-hidden="true"><defs><marker id="team-arrow" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0 0 L6 3 L0 6" fill="#99a6b7"/></marker></defs><path data-team-link="observer" d="M100 75 Q180 75 275 180"/><path data-team-link="auditor" d="M500 75 Q420 75 325 180"/><path data-team-link="proposer" d="M100 345 Q180 345 275 235"/><path data-team-link="executor" d="M325 235 Q420 345 500 345"/></svg>';
 for(const role of teamRoles){const card=document.getElementById('flow-'+role);if(!card)continue;card.classList.add('team-card','team-'+role);card.querySelector('.flow-icon')?.replaceChildren(agentAvatar(role));board.append(card);const bubble=document.createElement('p');bubble.className='team-bubble';bubble.textContent=role==='autopilot'?'정책과 승인 조건을 조율해요':'새 의견을 기다려요';card.append(bubble);teamState(card,'idle','대기');}
 const old=map.querySelector('.flow-agents');
 const opinionWires=['flow-wire-proposer','flow-wire-auditor'].map(id=>document.getElementById(id));
 old?.replaceWith(board);
 // Keep these IDs for existing message-delivery indicators, with explicit semantics.
 const relationships=document.createElement('div');relationships.className='team-relations';relationships.setAttribute('aria-label','실제 LLM 의견에 나타난 관계');
 for(const wire of opinionWires){if(wire){wire.classList.add('team-relation');relationships.append(wire)}}
 board.after(relationships);
 const exec=document.querySelector('#view-agent .execution-flow');if(exec){const origin=document.createElement('span');origin.className='team-execution-origin';origin.textContent='실행 에이전트 →';exec.prepend(origin)}
 const heading=document.querySelector('#view-agent .flow-heading h3');if(heading)heading.textContent='운영팀 협업 지도';
 const intro=document.querySelector('#view-agent .flow-heading p');if(intro)intro.textContent='누가 검토하고, 누가 조율하며, 어느 노드에 접근하는지 확인하세요.';
 const legend=document.querySelector('#view-agent .flow-legend');if(legend)legend.textContent='점선: 서버 내부 의견·정책 전달 · 실선: 실제 네트워크 경로 · 연두색 점등: 현재 동작 중 · 말풍선: 최근 기록';
 updateTeamActivity(teamActivities);updateTeamExecution(teamExecutions);updateTeamMessages(teamMessages);
}
function teamBadgeState(latest,active){
 if(active)return ['running','동작 중'];
 if(!latest)return ['idle','대기'];
 if(['failed','interrupted'].includes(latest.state))return [latest.state,latest.state==='failed'?'최근 실패':'최근 중단'];
 const finished=new Date(latest.finished_at||'').getTime();
 return Date.now()-finished<10000?['completed','완료']:['idle','대기 · 최근 완료'];
}
function updateTeamActivity(activities){
 teamActivities=activities||[];
 for(const role of [...teamRoles.filter(r=>r!=='executor'),'chaos',...agentDefinitions.filter(s=>!s.builtin).map(s=>s.id)]){
  const rows=teamActivities.filter(v=>v.role===role),running=rows.filter(v=>v.state==='running'),latest=running.at(-1)||rows.at(-1);
  const card=document.getElementById('flow-'+role)||document.getElementById('flow-custom-'+role);if(card)card.classList.add('team-card');
  teamState(card,...teamBadgeState(latest,running.length>0));
  const speaker=document.querySelector('#conversation-speakers [data-role="'+role+'"]');if(speaker)speaker.dataset.state=running.length?'running':latest?.state==='failed'?'failed':'idle';
  const edge=document.querySelector('[data-team-link="'+role+'"]');edge?.classList.toggle('team-link-active',running.length>0);
 }
 const ssh=teamActivities.some(v=>v.state==='running'&&v.mode==='ssh');
 const llm=teamActivities.some(v=>v.state==='running'&&v.mode==='analysis');
 document.getElementById('flow-wire-collect')?.classList.toggle('network-live',ssh);
 document.getElementById('flow-wire-llm')?.classList.toggle('network-live',llm);
}
function updateTeamExecution(runs){
 teamExecutions=runs||[];const active=teamExecutions.filter(v=>v.state==='running'),latest=active.at(-1)||teamExecutions.at(-1);
 teamState(document.getElementById('flow-executor'),...(latest?.state==='queued'&&!active.length?['queued','실행 대기']:teamBadgeState(latest,active.length>0)));
 document.getElementById('flow-wire-execute')?.classList.toggle('network-live',active.length>0);
 document.querySelector('[data-team-link="executor"]')?.classList.toggle('team-link-active',active.length>0);
 const speaker=document.querySelector('#conversation-speakers [data-role="executor"]');if(speaker)speaker.dataset.state=active.length?'running':latest?.state==='failed'?'failed':'idle';
 const bubble=document.querySelector('#flow-executor .team-bubble');if(bubble)bubble.textContent=latest?(active.length?'접근 중 → ':'최근 대상 → ')+latest.host+' · '+(latest.mode==='inspect'?'읽기 전용 검사':latest.mode==='check'?'사전 점검':'승인된 작업'):'승인된 작업을 기다려요';
}
// Require an explicit role reference and an explicit stance in actual LLM text.
// A mention of “반대 근거” or “의견 차이 없음” is not an agent opposing another.
function teamRelation(message,targetName){
 if(message?.source!=='llm')return null;
 const text=message.text||'';
 const reference=targetName+'(?: 에이전트)?(?:의|와|가|는|에 대해|에 대한)';
 const terms=[['동의','(?:동의합니다|동의하며|동의한다[.]|동의해요|찬성합니다|찬성한다[.])'],['반대','(?:반대합니다|반대한다[.]|반대하며|동의하지 않습니다)'],['보류','(?:판단을 보류|제안을 보류|승인을 보류)']];
 const matches=terms.filter(([_,pattern])=>new RegExp(reference+'[^.\\n]{0,120}'+pattern).test(text));
 return matches.length===1?matches[0][0]:null;
}
function updateTeamMessages(messages){
 teamMessages=messages||[];const latest=teamMessages.at(-1);if(!latest)return;
 const current=teamMessages.filter(m=>m.round_id===latest.round_id);
 for(const role of teamRoles.filter(r=>r!=='executor')){
  const item=current.filter(m=>m.role===role).at(-1)||teamMessages.filter(m=>m.role===role).at(-1);
  const bubble=document.querySelector('#flow-'+role+' .team-bubble');if(!bubble||!item)continue;
  const text=(item.text||'').replace(/\s+/g,' ').trim();bubble.textContent=(item.source==='llm'?'최근 LLM 의견: ':item.source==='coordination'?'최근 정책 기록: ':'최근 기록: ')+text.slice(0,68)+(text.length>68?'…':'');bubble.title=text+' · '+flowTime(item.at);
  if(role==='autopilot'&&teamBurstStatus)updateBurstBubble(teamBurstStatus);
 }
 for(const [id,role,target,name] of [['flow-wire-proposer','proposer','검사','검사 → 조치'],['flow-wire-auditor','auditor','조치','조치 → 감사']]){
  const item=current.filter(m=>m.role===role).at(-1),relation=teamRelation(item,target),span=document.querySelector('#'+id+' span');if(!span)continue;
  span.textContent=name+' · '+(relation?({동의:'✓ 동의 표현',반대:'↔ 반대 표현',보류:'Ⅱ 보류 표현'}[relation])+' (LLM)':'의견 전달');span.title=item?item.text+' · '+flowTime(item.at):'최근 흐름에 이 역할의 의견이 없습니다.';
  span.dataset.relation=relation||'none';
 }
}
function teamActivityUnavailable(){
 teamBurstStatus=null;const b=document.querySelector('#flow-autopilot .team-bubble');if(b){b.classList.remove('burst-driving');b.dataset.burst='off';b.textContent='상태 확인 불가'}
 for(const card of document.querySelectorAll('.team-card'))teamState(card,'unknown','상태 확인 불가');
 for(const el of document.querySelectorAll('.network-live,.team-link-active'))el.classList.remove('network-live','team-link-active');
 for(const el of document.querySelectorAll('.conversation-speaker'))el.dataset.state='unknown';
}
document.addEventListener('DOMContentLoaded',buildTeamMap);

document.getElementById('token')?.addEventListener('input',teamActivityUnavailable);

let teamBurstStatus=null;
function updateBurstBubble(data){
 teamBurstStatus=data;const bubble=document.querySelector('#flow-autopilot .team-bubble');if(!bubble)return;
 const on=data.policy?.burst&&data.policy.enabled&&!data.policy.paused&&data.policy.mode!=='observe'&&data.active_tasks?.length>0;
 bubble.classList.toggle('burst-driving',!!on);
 if(on){bubble.textContent='0% 목표로 자동 운행중';bubble.title='집중 복구 중 · 대상 '+data.active_tasks.map(t=>t.host).join(', ')}
 else if(bubble.dataset.burst==='on'){bubble.textContent=data.policy?.burst?'집중 복구 대기 · 최신 상태와 실행 조건 확인':'정책과 승인 조건을 조율해요'}
 bubble.dataset.burst=on?'on':'off';
}
