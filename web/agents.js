let agentDefinitions=[],lastExecutionMessages=new Set(),agentMetadataBusy=false,customAgentLatest=new Map(),customReviewBusy=new Set();
let agentActivities=[],agentExecutions=[],agentSnapshotFailed=false;
const discussionIndicators=document.getElementById('header-discussion');
let discussionRequest, discussionSignature='';
let speakingRoles=new Set(),discussionLastChecked=null;
const discussionFreshness=document.getElementById('discussion-freshness');
function showDiscussionDelay(delayed){
 discussionFreshness.hidden=!delayed;
 const text=delayed?'발언 상태 확인 지연 · '+(discussionLastChecked?'마지막 확인 '+discussionLastChecked.toLocaleString('ko-KR'):'아직 확인된 기록 없음'):'';
 if(discussionFreshness.textContent!==text)discussionFreshness.textContent=text;
}
function syncCrewSpeakers(){
 for(const member of document.querySelectorAll('#conversation-speakers [data-role]')){
  const speaking=speakingRoles.has(member.dataset.role);
  member.dataset.discussing=String(speaking);
  const badge=member.querySelector('.crew-speaking-label');
  if(speaking&&!badge){
   const label=document.createElement('small');label.className='crew-speaking-label';label.textContent='발언 중';member.append(label)
  }else if(!speaking&&badge)badge.remove()
 }
}
function renderDiscussionIndicators(rounds){
 const participants=new Map();
 for(const {participants:roles,speaker} of rounds){
  for(const role of roles)participants.set(role,!!participants.get(role)||role===speaker);
 }
 const indicators=[...participants].map(([role,speaking])=>({role,speaking,name:agentDefinitions.find(a=>a.id===role)?.name||conversationRoles[role]?.[0]||role}));
 const signature=JSON.stringify(indicators);
 if(signature===discussionSignature)return;
 discussionSignature=signature;
 speakingRoles=new Set(indicators.filter(item=>item.speaking).map(item=>item.role));syncCrewSpeakers();
 discussionIndicators.hidden=!indicators.length;
 discussionIndicators.replaceChildren();
 for(const {role,speaking,name} of indicators){
  const indicator=document.createElement('span');indicator.setAttribute('role','listitem');
  indicator.className='discussion-indicator';indicator.dataset.speaking=String(speaking);
  indicator.title=name+(speaking?' · 발언 중':' · 대화 참여');
  indicator.setAttribute('aria-label',indicator.title);
  const avatar=conversationAvatar(role);
  avatar.setAttribute('aria-hidden','true');
  const bubble=document.createElement('span');bubble.className='discussion-bubble';
  bubble.setAttribute('aria-hidden','true');
  bubble.append(document.createElement('i'),document.createElement('i'),document.createElement('i'));
  const label=document.createElement('span');label.className='discussion-role-name';label.textContent=name;
  indicator.append(avatar,label,bubble);discussionIndicators.append(indicator);
 }
}
async function loadDiscussionIndicators(){
 if(document.hidden||!isAuthenticated()){
  discussionRequest?.abort();
  if(!isAuthenticated())discussionLastChecked=null;
  showDiscussionDelay(false);renderDiscussionIndicators([]);
  return;
 }
 if(discussionRequest)return;
 const request=new AbortController();
 discussionRequest=request;
 const timer=setTimeout(()=>request.abort(),5000);
 try{
  const response=await fetch('/api/agents/discussion-status',{headers:authHeaders(),signal:request.signal,cache:'no-store'});
  if(response.status===202){
   if(isAuthenticated()&&!document.hidden)showDiscussionDelay(true);
   return;
  }
  if(!response.ok)throw Error('discussion status unavailable');
  const rounds=await response.json();
  if(!isAuthenticated()||document.hidden){renderDiscussionIndicators([]);return}
  renderDiscussionIndicators(rounds);discussionLastChecked=new Date();showDiscussionDelay(false);
 }catch{
  renderDiscussionIndicators([]);showDiscussionDelay(isAuthenticated()&&!document.hidden)
 }
 finally{clearTimeout(timer);discussionRequest=null}
}
function renderAgentActivities(activities){
 if(!changedRender("agent-activities",[activities,agentDefinitions,watchSelectedHost]))return;
 agentActivities=activities||[];if(typeof updateTeamActivity==='function')updateTeamActivity(agentActivities.filter(v=>!watchSelectedHost||v.targets?.some(t=>t.host===watchSelectedHost)));if(typeof refreshWatchConsole==='function')refreshWatchConsole();
 const flow=$('agent-node-access'),sidebar=$('conversation-agent-targets');flow.replaceChildren();sidebar.replaceChildren();
 const modes={execution:'SSH 변경 실행',ssh:'SSH 읽기 전용 조회',analysis:'Local LLM · 근거 분석',evidence:'서버 내부 · 근거 검토'};
 for(const spec of agentDefinitions.filter(s=>s.enabled&&s.id!=='executor')){
  const items=agentActivities.filter(v=>v.role===spec.id&&(!watchSelectedHost||v.targets?.some(t=>t.host===watchSelectedHost))),active=items.filter(v=>v.state==='running'),selected=active.length?active:items.slice(-1),latest=selected.at(-1);
  const targets=[...new Map(selected.flatMap(v=>v.targets||[]).map(t=>[t.host,t])).values()];
  const targetNames=targets.map(t=>t.host),mode=[...new Set(selected.map(v=>modes[v.mode]||v.mode))].join(' / '),state=active.length?'동작 중':latest?(latest.state==='failed'?'최근 활동 실패':'최근 활동'):'활동 대기';
  const row=document.createElement('article');row.className='agent-node-access-row';row.dataset.state=active.length?'running':latest?.state||'idle';
  const role=document.createElement('div');role.className='agent-node-access-role';role.append(agentAvatar(spec.id));const name=document.createElement('strong');name.textContent=spec.name;role.append(name);
  const route=document.createElement('div');route.className='agent-node-access-route';const method=document.createElement('strong');method.textContent=mode||'대상 기록 없음';const status=document.createElement('small');status.textContent=state+(latest?' · '+new Date(latest.finished_at||latest.started_at).toLocaleTimeString('ko-KR'):'');route.append(method,status);
  const nodes=document.createElement('div');nodes.className='agent-node-access-targets';if(!targets.length)nodes.textContent='아직 확인한 노드 없음';
  for(const target of targets){const link=document.createElement('a');link.href='#nodes';link.textContent=target.host+' · '+(target.address?(target.address+(selected.some(v=>v.mode==='ssh')?':'+(target.port||22):'')):'주소 없음 · 등록되지 않은 근거');link.onclick=()=>{$('node-search').value=target.host;$('node-filter').value='all';filterNodes()};nodes.append(link)}
  row.append(role,route,nodes);flow.append(row);
  const short=document.createElement('p');short.className='agent-target-brief';short.textContent=`${spec.name.replace(/ 에이전트$/,'')} · ${state} → ${targetNames.length?targetNames.join(', '):'대상 없음'}`;short.title=mode+' · '+targets.map(t=>t.host+(t.address?' ('+t.address+')':'')).join(', ');sidebar.append(short);
  const speaker=$('conversation-speakers').querySelector('[data-role="'+spec.id+'"]');if(speaker)setCrewActivity(speaker,active.length?'running':latest?.state==='failed'?'failed':'idle');
  const card=$(spec.builtin?'flow-'+spec.id:'flow-custom-'+spec.id);if(card){let detail=card.querySelector('.agent-target-summary');if(!detail){detail=document.createElement('small');detail.className='agent-target-summary';card.append(detail)}detail.textContent=targetNames.length?(targetNames.slice(0,2).join(', ')+(targetNames.length>2?' 외 '+(targetNames.length-2)+'대':'')+' · '+state):'대상 노드 대기';detail.title=short.title;card.classList.toggle('agent-access-active',active.length>0)}
 }
}
function renderAgentRoster(){if(!changedRender('agent-roster',[agentDefinitions,[...customAgentLatest]]))return;renderVersions.delete('agent-activities');const speakers=$('conversation-speakers');speakers.replaceChildren();const customFlow=$('flow-custom-agents');customFlow.replaceChildren();for(const spec of agentDefinitions.filter(item=>item.enabled)){
 conversationRoles[spec.id]=[spec.name.replace(/ 에이전트$/,''),spec.id==='chaos'?'◇':spec.id==='executor'?'▶':spec.builtin?(conversationRoles[spec.id]?.[1]||'●'):'✦'];
 const speaker=document.createElement('span');speaker.className='conversation-speaker';speaker.dataset.role=spec.id;speaker.title=spec.name;speaker.append(conversationAvatar(spec.id));const name=document.createElement('span');name.textContent=conversationRoles[spec.id][0];speaker.append(name);speakers.append(speaker);
 if(!spec.builtin||spec.id==='chaos'||spec.id==='daybreak'){const card=document.createElement('div');card.className='flow-card role';card.append(agentAvatar(spec.id));const title=document.createElement('strong');title.textContent=spec.name;const detail=document.createElement('small');const recent=customAgentLatest.get(spec.id);detail.textContent=recent?`LLM 의견 · ${new Date(recent.at).toLocaleTimeString('ko-KR')}`:spec.id==='daybreak'?'읽기 전용 보안 검사 · 설정에서 활성화':spec.id==='chaos'?'시험 장애 생성 · 사용자 시작 필요':'추가 LLM 토론 · 의견 대기';card.id=spec.id==='chaos'?'flow-chaos':spec.id==='daybreak'?'flow-daybreak':'flow-custom-'+spec.id;card.append(title,detail);card.dataset.customAgent=spec.id;customFlow.append(card)}
 }
 syncCrewSpeakers();
}
function setCrewActivity(member,state){
 member.dataset.state=state;
 member.classList.toggle('speaking',state==='running');
 member.title=(conversationRoles[member.dataset.role]?.[0]||member.dataset.role)+' · '+({running:'작업 중',queued:'실행 대기',idle:'대기 중',failed:'최근 실패',unknown:'상태 확인 지연'}[state]);
}
// Conversation entries describe past events. Only the runtime snapshot controls live state.
function renderExecutionFlow(){
 const runs=agentExecutions.filter(run=>!watchSelectedHost||run.host===watchSelectedHost);
 const running=runs.filter(run=>run.state==='running'),queued=runs.filter(run=>run.state==='queued');
 const latest=running.at(-1)||queued.at(-1)||runs.at(-1);
 const speaker=$('conversation-speakers').querySelector('[data-role="executor"]');
 if(typeof updateTeamExecution==='function')updateTeamExecution([...runs.filter(v=>!['running','queued'].includes(v.state)),...queued,...running]);
 if(speaker)setCrewActivity(speaker,running.length?'running':queued.length?'queued':latest?.state==='failed'?'failed':'idle');
 if(!changedRender("execution-flow",[runs,watchSelectedHost,agentSnapshotFailed]))return;
 const box=$('active-executions');box.replaceChildren();
 if(!latest){
  $('flow-executor-detail').textContent='실행 대기';
  $('flow-execution-host').textContent='대상 없음';
  $('flow-execution-address').textContent='';
  $('flow-wire-execute').classList.add('flow-muted');
  $('flow-executor').classList.remove('execution-running');
  $('conversation-execution-status').textContent='표시할 실행 기록이 없습니다.';
  return;
 }
 $('flow-executor-detail').textContent=`${latest.engine} · ${latest.mode==='inspect'?'읽기 전용 검사':latest.mode==='check'?'사전 점검':'실행'} · ${{queued:'노드 실행 대기',running:'진행 중',completed:'명령 완료',failed:'실패',interrupted:'중단 · 결과 확인 필요'}[latest.state]||latest.state}`;
 $('flow-execution-host').textContent=latest.host;$('flow-execution-address').textContent=`${latest.address||'주소 미확인'}:${latest.port||22} · SSH`;
 $('flow-wire-execute').classList.toggle('flow-muted',latest.state!=='running');$('flow-executor').classList.toggle('execution-running',latest.state==='running');
 const rows=running.length||queued.length?[...running,...queued]:[latest];for(const item of rows){const p=document.createElement('p');p.className='execution-summary';p.textContent=`▶ 실행 에이전트 ${item.state==='running'?'동작 중':item.state==='queued'?'대기 중':'최근 작업'} · ${item.engine} ${item.mode} → ${item.host} (${item.address}:${item.port}) · ${{queued:'노드 실행 대기',running:'진행 중',completed:'명령 완료',failed:'실패',interrupted:'중단 · 결과 확인 필요'}[item.state]}${item.finished_at&&!item.finished_at.startsWith('0001-')?' · '+new Date(item.finished_at).toLocaleString('ko-KR'):''}`;box.append(p)}
 const sidebar=$('conversation-execution-status');if(sidebar)sidebar.textContent=`실행 에이전트 ${latest.state==='running'?'동작 중':latest.state==='queued'?'대기 중':'최근 기록'} · ${latest.host} (${latest.address}:${latest.port}) · ${latest.engine} ${latest.mode} · ${({queued:'노드 실행 대기',running:'진행 중',completed:'명령 완료',failed:'실패',interrupted:'중단 · 결과 확인 필요'})[latest.state]||latest.state}`;

}
function updateExecutionFromMessages(messages){for(const item of messages){if(item.role==='executor'&&!lastExecutionMessages.has(item.id)&&lastExecutionMessages.size){flowPulse('flow-executor');flowPulse('flow-wire-execute');flowPulse('flow-execution-target')}if(item.agent_name){customAgentLatest.set(item.role,item);const card=[...$('flow-custom-agents').children].find(node=>node.dataset.customAgent===item.role);if(card&&!lastExecutionMessages.has(item.id)&&lastExecutionMessages.size)flowPulse(card.id);if(card)card.querySelector('small').textContent=`${item.source==='llm'?'LLM 의견':'알림'} · ${new Date(item.at).toLocaleTimeString('ko-KR')}`}}
 lastExecutionMessages=new Set(messages.map(item=>item.id));
}
async function loadAgentDefinitions(){
 if(agentMetadataBusy||!isAuthenticated())return;
 agentMetadataBusy=true;
 try{
  const data=await call('/api/agents');
  if(!isAuthenticated())return;
  agentSnapshotFailed=false;
  agentDefinitions=data.agents;
  agentExecutions=data.executions||[];
  if(typeof renderNodeWork==='function')renderNodeWork(data.node_work||[]);
  renderAgentRoster();
  renderAgentActivities(data.activities);
  renderExecutionFlow();
  if(location.hash==='#settings')renderAgentManagement();
 }catch(error){
  agentSnapshotFailed=true;
  agentActivities=[];agentExecutions=[];
  renderVersions.delete('execution-flow');
  renderExecutionFlow();
  $('conversation-execution-status').textContent='실행 상태 확인 지연';
  $('flow-executor-detail').textContent='실행 상태 확인 지연';
  for(const member of $('conversation-speakers').children)setCrewActivity(member,'unknown');
  renderVersions.delete('agent-activities');
  if(typeof teamActivityUnavailable==='function')teamActivityUnavailable();
  if(typeof nodeWorkUnavailable==='function')nodeWorkUnavailable();
  $('agent-definitions-status').textContent='에이전트 조회 실패: '+error.message;
  $('conversation-agent-targets').textContent='에이전트 상태를 확인할 수 없습니다.';
  if(typeof refreshWatchConsole==='function')refreshWatchConsole();
 }finally{agentMetadataBusy=false}
}
function renderAgentManagement(){if(!changedRender("agent-management",[agentDefinitions,[...customReviewBusy]]))return;const list=$('agent-definitions-list');list.replaceChildren();for(const spec of agentDefinitions){const row=document.createElement('article');row.className='agent-definition-row';const name=document.createElement('strong');name.textContent=spec.name;const detail=document.createElement('p');detail.className='meta';detail.textContent=spec.builtin?`${spec.kind==='coordination'?'정책 기반 복구 흐름 조율 · 별도 LLM 모델 아님':spec.kind==='execution'?'승인된 작업 실행 담당':'기본 운영 역할'} · 기본 에이전트`:spec.instruction+' · '+(spec.enabled?'토론 참여':'참여 중지');row.append(name,detail);if(!spec.builtin){const edit=document.createElement('button');edit.type='button';edit.textContent='수정';edit.onclick=()=>{$('agent-definition-id').value=spec.id;$('agent-definition-name').value=spec.name;$('agent-definition-instruction').value=spec.instruction;$('agent-definition-enabled').checked=spec.enabled;$('agent-definition-name').focus()};const remove=document.createElement('button');remove.type='button';remove.textContent='삭제';remove.onclick=async()=>{try{await call('/api/agents/'+encodeURIComponent(spec.id),'DELETE');await loadAgentDefinitions();$('agent-definitions-status').textContent=spec.name+' 삭제 완료'}catch(error){$('agent-definitions-status').textContent=error.message}};const review=document.createElement('button');review.type='button';review.textContent='지금 의견 요청';review.disabled=!spec.enabled||customReviewBusy.has(spec.id);review.onclick=async()=>{customReviewBusy.add(spec.id);review.disabled=true;$('agent-definitions-status').textContent=spec.name+' 의견 생성 중…';try{await call('/api/agents/'+encodeURIComponent(spec.id)+'/review','POST',{});await loadConversation();$('agent-definitions-status').textContent=spec.name+' 의견을 협업 대화에 기록했습니다.'}catch(error){$('agent-definitions-status').textContent=error.message}finally{customReviewBusy.delete(spec.id);review.disabled=!spec.enabled}};row.append(edit,review,remove)}list.append(row)} }
window.addEventListener('DOMContentLoaded',()=>{
 authReady.then(loadDiscussionIndicators);
 document.addEventListener('visibilitychange',loadDiscussionIndicators);
 window.addEventListener('hashchange',loadDiscussionIndicators);
 $('token').addEventListener('input',loadDiscussionIndicators);
 setInterval(loadDiscussionIndicators,2000);
 $('agent-definition-form').addEventListener('submit',async event=>{event.preventDefault();const form=event.currentTarget,button=form.querySelector('button[type=submit]');button.disabled=true;try{const id=$('agent-definition-id').value;await call('/api/agents'+(id?'/'+encodeURIComponent(id):''),id?'PUT':'POST',{name:$('agent-definition-name').value,instruction:$('agent-definition-instruction').value,enabled:$('agent-definition-enabled').checked});form.reset();$('agent-definition-id').value='';await loadAgentDefinitions();$('agent-definitions-status').textContent='에이전트 저장 완료 · 다음 운영 근거 토론에 참여합니다.'}catch(error){$('agent-definitions-status').textContent='저장 실패: '+error.message}finally{button.disabled=false}});
 $('agent-definition-cancel').onclick=()=>{$('agent-definition-form').reset();$('agent-definition-id').value=''};
 $('token').addEventListener('input',loadAgentDefinitions);window.addEventListener('hashchange',()=>{if(['#settings','#agent'].includes(location.hash))loadAgentDefinitions()});loadAgentDefinitions();setInterval(()=>{if(!document.hidden)loadAgentDefinitions()},15000);
});
