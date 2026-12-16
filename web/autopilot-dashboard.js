let autopilotBusy=false,autopilotData=null,autopilotPolledAt=0;
const autopilotViews=['autopilot','autopilot-history','autopilot-policy'];
const autoStateNames={ready:'실행 대기',running:'실행 중',blocked:'조건 미충족',needs_analysis:'분석 필요',unsupported:'자율 복구 제외',not_needed:'복구 불필요',completed:'실행 완료 · 확인 필요',failed:'실행 실패'};
function autoElement(tag,text,cls){const el=document.createElement(tag);el.textContent=text;if(cls)el.className=cls;return el}
function autoTime(at){return at&&!String(at).startsWith('0001')?new Date(at).toLocaleString('ko-KR'):'아직 없음'}
function autoPolicyText(p){return p.paused?'일시정지':!p.enabled?'자동 복구 꺼짐':p.mode==='observe'?'하 · 관찰·제안':p.mode==='autonomous'?'상 · 정책 내 자율 복구':'중 · 승인 후 복구'}
function autoRegisteredHosts(nodes){return (nodes||[]).filter(node=>node.registered).map(node=>node.host)}
function autoMissingHosts(policy,nodes){const registered=new Set(autoRegisteredHosts(nodes));return (policy.hosts||[]).filter(host=>!registered.has(host))}
function autoOutput(parent,label,text,loader){const d=document.createElement('details'),pre=autoElement('pre',text||'기록 없음');d.append(autoElement('summary',label),pre);if(loader)d.addEventListener('toggle',async()=>{if(!d.open||d.dataset.loaded||d.dataset.loading)return;d.dataset.loading='1';pre.textContent='출력 조회 중…';try{pre.textContent=await loader();d.dataset.loaded='1'}catch(e){pre.textContent='조회 실패: '+e.message}finally{delete d.dataset.loading}});parent.append(d)}
async function autoRunOutput(id,run){const full=await call('/api/incidents/'+encodeURIComponent(id)),record=full.runbook_runs?.find(r=>r.at===run.at&&r.mode===run.mode&&r.runbook===run.runbook);return record?repairText(record)+'\n'+record.output:'이 기록은 더 이상 보관되지 않습니다.'}
function autoBadge(state,label){return autoElement('span',label||autoStateNames[state]||state,'auto-badge '+state)}
function autoIncidentLink(id){const link=autoElement('a','장애 상세 확인');link.href='#incidents';link.onclick=()=>window.dispatchEvent(new CustomEvent('focus-incident',{detail:id}));return link}
function clearAutopilotOverview(){
 autopilotData=null;
 $('auto-sweep').hidden=true;
 for(const id of ['autopilot-result-count','autopilot-monitor-status','autopilot-goal'])$(id).textContent='';
 $('autopilot-risk-summary')?.remove();
}
function autoSummary(data){
 const status=operationalState.snapshot(data,data.nodes||[]);
 const current=(data.decisions||[]).filter(v=>v.scope==='current');
 const ready=current.filter(v=>v.state==='ready').length;
 const review=(data.decisions||[]).filter(v=>v.scope==='review').length;
 let reason='현재 조치할 장애가 없습니다.';
 if(current.length){
  if(status.policy.state!=='ready')reason='현재 장애 '+current.length+'건의 실행 조건을 확인하세요. 정책상 새 자동 복구를 시작할 수 없습니다.';
  else if(ready)reason='실행 대기 '+ready+'건의 다음 단계는 런북 사전 점검입니다.';
  else reason='현재 장애 '+current.length+'건의 실행 조건과 다음 조치를 확인하세요.';
 }
 else if(review)reason='조치 대상은 없으며 '+review+'건의 종결 검토가 필요합니다.';
 else if(data.active_tasks?.length)reason='진행 중인 작업의 단계와 결과를 확인하세요.';
 return {status,reason};
}
function autoStat(name,num,kind,scope,filter='all'){
 const card=autoElement('button','','auto-stat '+kind);
 if(num>0)card.classList.add('has-records');
 card.type='button';
 card.append(autoElement('span',name),autoElement('strong',String(num)));
 card.setAttribute('aria-label',name+' '+num+'건 보기');
 card.onclick=()=>{
  const target=scope?$('autopilot-decision-scope'):$('autopilot-live-heading');
  if(scope){
   target.value=scope;
   $('autopilot-decision-filter').value=filter;
   renderAutopilotDecisions();
  }
  target.focus({preventScroll:true});
  target.scrollIntoView({block:'center'});
 };
 return card;
}
function renderAutopilot(data){
 autopilotData=data;renderRecoverySweep(data);renderBurstGoal(data);const p=data.policy,active=data.active_tasks||[],summary=autoSummary(data);
 const state=$('autopilot-state');
 if(changedRender('autopilot-state',summary)||!state.querySelector('.operational-statuses')){
  const chips=autoElement('div','','operational-statuses');
  for(const [label,value] of [['감시',summary.status.health],['정책',summary.status.policy],['실행',summary.status.execution]]){
   const line=autoElement('div','','auto-status-line');
   line.append(autoElement('span',label),autoBadge(value.state,value.text));
   chips.append(line);
  }
  state.className='auto-overview '+summary.status.state;
  state.replaceChildren(chips,autoElement('p',summary.reason));
 }
 $('autopilot-current-hosts').textContent='최근 조회 '+autoTime(data.checked_at)+' · '+(active.length?'5초':'15초')+'마다 갱신';
 const statBox=partialRegion('autopilot-stats');
 const decisions=data.decisions||[],current=decisions.filter(v=>v.scope==='current');
 statBox.append(
  autoStat('현재 조치',current.length,'idle','current'),
  autoStat('분석 필요',current.filter(v=>v.state==='needs_analysis').length,'needs_analysis','current','needs_analysis'),
  autoStat('실행 대기',current.filter(v=>v.state==='ready').length,'ready','current','ready'),
  autoStat('실행 중',active.length,'running'),
  autoStat('종결 검토',decisions.filter(v=>v.scope==='review').length,'blocked','review'),
  autoStat('과거 이력',decisions.filter(v=>v.scope==='history').length,'unsupported','history')
 );
 const monitor=data.monitor;const health=$('autopilot-monitor-status');health.textContent=monitor?`마지막 노드 점검 ${autoTime(monitor.last_run)} · 노드 ${monitor.interval_seconds}초 / LLM ${monitor.ai_interval_seconds||300}초 기본 간격 · ${monitor.last_count}대${monitor.last_error?' · 감시 오류: '+monitor.last_error:''}${!monitor.model_health&&monitor.last_ai_error?' · LLM 오류: '+monitor.last_ai_error:''}`:'감시기 상태 조회 실패 · 마지막 점검 시각을 확인할 수 없습니다.';
 health.className=summary.status.health.state==='failed'?'auto-health error':'auto-health';
 let risks=$('autopilot-risk-summary');if(!risks){risks=autoElement('p','','auto-health');risks.id='autopilot-risk-summary';health.after(risks)}
 const latest=new Map();for(const check of data.inspections||[])if(!latest.has(check.host))latest.set(check.host,check);
 const alerts=[];let observed=0;for(const check of latest.values())if((data.nodes||[]).some(n=>n.registered&&n.host===check.host)&&Date.now()-Date.parse(check.at)<180000&&Date.parse(check.at)-Date.now()<60000){for(const [key,label] of [['disk_percent','디스크'],['memory_percent','메모리'],['cpu_percent','CPU']])if(Number.isFinite(check.metrics?.[key])){observed++;if(check.metrics[key]>=90)alerts.push(`${check.host} · ${label} ${check.metrics[key].toFixed(1)}%`)}}
 risks.textContent=data.inspection_error?'자원 상태 조회 실패 · '+data.inspection_error:alerts.length?'현재 자원 주의: '+alerts.join(' / ')+' · 원인 조사·담당자 검토가 필요합니다. 자원 문제에 일괄 재시작을 적용하지 않습니다.':observed?'최근 수집 지표의 90% 이상 자원 경고 없음 · 미수집 지표는 정상으로 간주하지 않습니다.':'최근 자원 근거 없음 · 노드 점검과 수집 상태를 확인하세요.';risks.className=alerts.length||data.inspection_error||!observed?'auto-health warning':'auto-health';
 const tasks=partialRegion('autopilot-live-tasks');
 for(const a of active){const row=autoElement('article','','auto-live-task');row.append(autoBadge('running'),autoElement('strong',a.host+' · '+(a.unit||'준비 중')),autoElement('p','현재 단계: '+a.stage),autoElement('small','시작 '+autoTime(a.started_at)),autoIncidentLink(a.incident_id));tasks.append(row)}
 if(!active.length)tasks.append(autoElement('p','현재 자동 실행 중인 작업이 없습니다. 감시·검토 활동은 아래에 별도로 표시합니다.','meta'));
 const list=partialRegion('autopilot-activities');
 for(const a of data.activities||[]){const row=autoElement('article','','auto-activity');const live=a.state==='running';row.append(autoBadge(live?'running':a.state==='failed'?'failed':'completed',live?'활동 중':a.state==='failed'?'최근 활동 실패':'최근 검토 완료'),autoElement('strong',(conversationRoles[a.role]?.[0]||a.role)+' 에이전트'),autoElement('p',a.action),autoElement('p',(a.mode==='ssh'?'SSH 접근 · ':a.mode==='analysis'?'LLM 분석 · ':'서버 내부 검토 · ')+(a.targets||[]).map(t=>t.host+(t.address?' ('+t.address+')':'')).join(', '),'meta'),autoElement('small',autoTime(a.finished_at||a.started_at)));list.append(row)}
 if(!list.children.length)list.append(autoElement('p','에이전트 활동 기록이 아직 없습니다. 첫 감시 주기를 기다리거나 지금 점검을 실행하세요.','meta'));
 commitPartial(statBox);commitPartial(tasks);commitPartial(list);
 $('autopilot-policy-summary').textContent=autoPolicyText(p)+' · '+`${p.hosts?.length?'허용 노드 '+p.hosts.join(', '):'등록 노드 전체'} · 제외 서비스 ${p.excluded_services?.join(', ')||'없음'} · ${p.start_hour===p.end_hour?'시간 제한 없음':`${p.start_hour||0}시~${p.end_hour||0}시 (한국 시간)`} · 동일 장애 자동 실행 1회`;
 $('autopilot-stop').disabled=false;renderAutopilotDecisions();renderAutopilotJobs();
}
function renderAutopilotDecisions(){
 if(!autopilotData)return;const list=partialRegion('autopilot-decisions'),filter=$('autopilot-decision-filter').value,scope=$('autopilot-decision-scope').value;
 for(const v of autopilotData.decisions||[]){if(filter!=='all'&&v.state!==filter||scope!=='all'&&v.scope!==scope)continue;const row=autoElement('article','','auto-decision');row.dataset.key=v.id;row.append(autoBadge(v.state),autoElement('strong',v.host+' · '+(v.unit||'운영 근거')),autoElement('p',v.reason),autoElement('p',v.scope_reason||({current:'현재 조치',review:'현재 영향 확인 및 종결 검토',history:'과거 이력 · 현재 장애로 집계하지 않음'})[v.scope],'meta'),autoElement('p','다음 조치: '+v.next,'meta'),autoElement('small','마지막 근거 '+autoTime(v.last_seen)+' · '+v.id),autoIncidentLink(v.id));if(v.action_url){const a=autoElement('a',v.action_label||'다음 조치 확인');a.href=v.action_url;if(v.action_url==='#incidents')a.onclick=()=>window.dispatchEvent(new CustomEvent('focus-incident',{detail:v.id}));row.append(a)}appendSweepDecision(row,autopilotData.sweep?.rows?.[v.id]);list.append(row)}
 const scopeName=$('autopilot-decision-scope').selectedOptions[0].textContent;
 const stateName=$('autopilot-decision-filter').selectedOptions[0].textContent;
 const total=(autopilotData.decisions||[]).filter(v=>scope==='all'||v.scope===scope).length;
 const text=scopeName+' '+total+'건 중 '+list.children.length+'건 표시';
 if($('autopilot-result-count').textContent!==text)$('autopilot-result-count').textContent=text;
 if(!list.children.length)list.append(autoElement('p',total?'‘'+stateName+'’ 상태의 기록이 없습니다. 다른 상태를 선택하세요.':'‘'+scopeName+'’ 범위에 기록이 없습니다.','meta'));
 commitPartial(list);
}
function renderAutopilotJobs(){
 if(!autopilotData)return;const list=partialRegion('autopilot-jobs'),q=$('autopilot-search').value.toLowerCase(),filter=$('autopilot-kind').value;let count=0;
 const append=(title,meta,build)=>{if(q&&!(title+' '+meta).toLowerCase().includes(q))return;count++;const card=autoElement('article','','history-item');card.dataset.key=meta;card.append(autoElement('strong',title),autoElement('p',meta,'meta'));build(card);list.append(card)};
 if(filter!=='correction')for(const job of autopilotData.jobs||[])append(job.host+' · '+(job.unit||'운영 근거'),job.id+' · '+autoTime(job.at),card=>{
  const executed=job.runs.some(r=>r.mode==='execute'),failed=job.runs.some(r=>r.exit_code!==0);card.append(autoBadge(failed?'failed':executed?'completed':'blocked',job.status));
  if(job.reason)card.append(autoElement('p',job.reason));
  if(!job.runs.length)card.append(autoElement('p','검토 기록입니다. 원격 복구 명령은 실행되지 않았습니다.','meta'));
  for(const r of job.runs){const step=autoElement('p',`${autoTime(r.at)} · ${r.mode==='execute'?'복구 실행':'실행 전 점검'} · ${r.exit_code===0?'성공':'실패'} (종료 코드 ${r.exit_code})`,'auto-run-line');card.append(step);autoOutput(card,'실행 출력·오류 검사 상세',repairText(r),()=>autoRunOutput(job.id,r))}
  autoOutput(card,'검사·조치·감사 판단 기록',job.messages.map(m=>`${autoTime(m.at)} · ${conversationRoles[m.role]?.[0]||m.role}\n${m.text}`).join('\n\n'));card.append(autoIncidentLink(job.id));
 });
 if(filter!=='autonomous')for(const item of autopilotData.corrections||[])append(item.host+' · 자동 오류 검사 · '+item.kind,item.id+' · '+autoTime(item.run.at),card=>{card.append(autoBadge(item.run.exit_code===0?'completed':'failed',(item.run.mode==='execute'?'사용자 시작 작업 · 실행':'사용자 시작 작업 · 점검')+' · 종료 코드 '+item.run.exit_code));card.append(autoElement('p','오토파일럿 자율 실행과 구분한 자동 오류 검사·수정 기록입니다.','meta'));autoOutput(card,'검사·수정·재점검 기록',repairText(item.run)+'\n'+item.run.output,item.kind==='장애 복구'?()=>autoRunOutput(item.id,item.run):null)});
 $('autopilot-history-status').textContent=`표시 ${count}건 · 검토만 수행 / 원격 점검 / 실제 실행을 구분합니다.`;if(!count)list.append(autoElement('p','조건에 맞는 자동 작업 기록이 없습니다.','meta'));
 commitPartial(list);const events=partialRegion('autopilot-events');for(const m of (autopilotData.events||[]).filter(m=>m.source==='policy').slice(-20).reverse())events.append(autoElement('p',autoTime(m.at)+' · '+m.text));if(!events.children.length)events.textContent='정책 변경·중지 기록이 없습니다.';commitPartial(events);
}
async function loadAutopilot(){
 await authReady;if(autopilotBusy)return;
 if(!isAuthenticated()){clearAutopilotOverview();$('autopilot-state').className='auto-overview';$('autopilot-state').replaceChildren(autoBadge('blocked','로그인 필요'),autoElement('p','로그인 또는 API 토큰 인증 후 동작 상태와 실행 기록을 확인할 수 있습니다.'));const login=autoElement('a','로그인으로 이동');login.href='#login';$('autopilot-state').append(login);$('autopilot-current-hosts').textContent='인증되지 않아 서버 상태를 조회하지 않았습니다.';for(const id of ['autopilot-activities','autopilot-decisions','autopilot-jobs','autopilot-stats','autopilot-live-tasks'])$(id).replaceChildren();$('autopilot-history-status').textContent='로그인 후 자동 작업 기록을 조회합니다.';$('autopilot-stop').disabled=true;return}
 autopilotBusy=true;
 try{
  const [data,nodes,checks]=await Promise.all([call(location.hash==='#autopilot-history'?'/api/autopilot':'/api/autopilot?view=overview'),call('/api/nodes'),call('/api/inspections').catch(e=>({error:e.message})),loadIncidentActor()]);data.nodes=nodes;data.inspections=Array.isArray(checks)?checks:[];data.inspection_error=checks.error;data.invalid_hosts=autoMissingHosts(data.policy,nodes);for(const v of data.decisions||[])v.scope=v.scope||operationalState.incident(v,nodes);autopilotPolledAt=Date.now();data.corrections=autopilotData?.corrections||[];
  if(location.hash==='#autopilot-history'){
   data.corrections=[];const results=await Promise.allSettled([call('/api/incidents'),call('/api/observability/runs')]);
   if(results[0].status==='fulfilled')for(const i of results[0].value)for(const run of i.runbook_runs||[])if(run.runbook!=='generated-service-restart'&&run.automatic_repair?.length)data.corrections.push({id:i.id,host:i.host,kind:'장애 복구',run});
   if(results[1].status==='fulfilled')for(const run of results[1].value||[])if(run.automatic_repair?.length)data.corrections.push({id:run.fingerprint,host:run.host,kind:'모니터링 설치',run});
   data.corrections.sort((a,b)=>new Date(b.run.at)-new Date(a.run.at));data.partialHistory=results.some(r=>r.status==='rejected');
  }
  renderAutopilot(data);if(data.partialHistory)$('autopilot-history-status').textContent+=' · 일부 기록 조회 실패';
 }catch(e){clearAutopilotOverview();$('autopilot-state').className='auto-overview failed';$('autopilot-state').replaceChildren(autoBadge('failed','상태 조회 실패'),autoElement('p',e.message));$('autopilot-current-hosts').textContent='현재 화면의 마지막 정보는 실시간 상태로 확인되지 않았습니다.';$('autopilot-history-status').textContent='조회 실패: '+e.message;$('autopilot-stats').replaceChildren();$('autopilot-decisions').replaceChildren();$('autopilot-live-tasks').replaceChildren(autoElement('p','조회 실패로 현재 실행 상태를 확인할 수 없습니다.'));$('autopilot-activities').replaceChildren(autoElement('p','연결을 복구한 뒤 에이전트 활동을 다시 확인하세요.'))}finally{autopilotBusy=false}
}
let autopilotRegisteredHosts=[];
async function loadAutopilotPolicy(keepResult=false){
 try{
  const [data,nodes]=await Promise.all([call('/api/autopilot?view=overview'),call('/api/nodes')]),p=data.policy;
  autopilotRegisteredHosts=autoRegisteredHosts(nodes);
  $('autopilot-enabled').checked=p.enabled;$('autopilot-paused').checked=!!p.paused;
  $('autopilot-mode').value=p.mode==='repair_first'?'automatic':p.mode||'automatic';
  $('autopilot-burst').checked=!!p.burst;$('autopilot-prioritize').checked=!!p.prioritize_critical||p.mode==='repair_first';
  $('autopilot-policy-approval').textContent=p.policy_version?'정책 승인: '+p.policy_approved_by+' · '+autoTime(p.policy_approved_at)+' · '+p.policy_version:'기존 승인 방식 적용 중 · 단계와 범위를 저장하면 새 정책 승인이 기록됩니다.';
  for(const input of document.querySelectorAll('[name=autopilot-mode-choice]'))input.checked=input.value===$('autopilot-mode').value;
  $('autopilot-hosts').value=(p.hosts||[]).join(', ');$('autopilot-excluded').value=(p.excluded_services||[]).join(', ');
  $('autopilot-start').value=p.start_hour||0;$('autopilot-end').value=p.end_hour||0;
  const missing=autoMissingHosts(p,nodes),validity=$('autopilot-host-validity');
  validity.dataset.state=missing.length||!autopilotRegisteredHosts.length?'warning':'ready';
  validity.textContent=missing.length?`등록되지 않은 허용 노드: ${missing.join(', ')} · 현재 등록 노드: ${autopilotRegisteredHosts.join(', ')||'없음'}`:`현재 등록 노드: ${autopilotRegisteredHosts.join(', ')||'없음'} · 상 단계에서 허용 노드를 바꾸면 실제 자동 복구 대상이 변경됩니다.`;
  $('autopilot-use-registered-hosts').disabled=!autopilotRegisteredHosts.length;
  if(!keepResult)$('autopilot-policy-status').textContent=autoPolicyText(p);
 }catch(e){if(!keepResult)$('autopilot-policy-status').textContent='정책 조회 실패: '+e.message}
}
window.addEventListener('DOMContentLoaded',()=>{
 $('autopilot-policy-form').addEventListener('input',()=>{$('autopilot-policy-status').textContent='변경 사항이 아직 적용되지 않았습니다. 실행 정책 저장을 누르세요.'});
 for(const input of document.querySelectorAll('[name=autopilot-mode-choice]'))input.addEventListener('change',()=>{if(input.checked)$('autopilot-mode').value=input.value});
 for(const id of ['autopilot-refresh','autopilot-history-refresh'])$(id).onclick=loadAutopilot;
 $('autopilot-search').oninput=renderAutopilotJobs;$('autopilot-kind').onchange=renderAutopilotJobs;$('autopilot-decision-filter').onchange=renderAutopilotDecisions;
 $('autopilot-decision-scope').onchange=renderAutopilotDecisions;
 $('autopilot-inspect').onclick=async()=>{const b=$('autopilot-inspect');b.disabled=true;$('autopilot-inspect-status').textContent='노드 점검·협업 조건 검토 중… 기존 정책·승인 조건을 적용합니다.';try{await call('/api/agent/run','POST',{});$('autopilot-inspect-status').textContent='점검·협업 검토를 완료했습니다. 대상별 실행 조건과 기록을 확인하세요.';await loadAutopilot()}catch(e){$('autopilot-inspect-status').textContent='점검 결과: '+e.message}finally{b.disabled=false}};
 $('autopilot-stop').onclick=async()=>{const b=$('autopilot-stop');b.disabled=true;try{const r=await call('/api/autopilot/stop','POST',{});$('autopilot-stop-status').textContent=r.message;await loadAutopilot()}catch(e){$('autopilot-stop-status').textContent='중지 실패: '+e.message}finally{b.disabled=false}};
 $('autopilot-use-registered-hosts').onclick=()=>{if(!autopilotRegisteredHosts.length)return;$('autopilot-hosts').value=autopilotRegisteredHosts.join(', ');$('autopilot-policy-status').textContent='등록 노드를 입력했습니다. 상 단계에서는 실제 자동 복구 범위가 바뀝니다. 검토 후 실행 정책 저장을 누르세요.'};
 $('autopilot-policy-form').onsubmit=async e=>{
  e.preventDefault();const b=e.currentTarget.querySelector('button');b.disabled=true;
  const split=id=>$(id).value.split(',').map(s=>s.trim()).filter(Boolean),hosts=split('autopilot-hosts');
  try{
   const nodes=await call('/api/nodes'),missing=hosts.filter(host=>!autoRegisteredHosts(nodes).includes(host));
   if(missing.length)throw Error(`등록되지 않은 허용 노드: ${missing.join(', ')} · 현재 등록 노드를 입력하거나 노드 등록정보를 확인하세요.`);
   await call('/api/autopilot/policy','PUT',{enabled:$('autopilot-enabled').checked,paused:$('autopilot-paused').checked,mode:$('autopilot-mode').value,burst:$('autopilot-burst').checked,prioritize_critical:$('autopilot-prioritize').checked,hosts,excluded_services:split('autopilot-excluded'),start_hour:Number($('autopilot-start').value),end_hour:Number($('autopilot-end').value)});
   $('autopilot-policy-status').textContent='적용되었습니다. 실행 정책을 저장했습니다.';
   await loadAutopilotPolicy(true);await loadAutopilot();
   if(typeof loadAutopilotBadge==='function')loadAutopilotBadge();
  }catch(error){$('autopilot-policy-status').textContent='적용되지 않았습니다. '+error.message}finally{b.disabled=false}
 };
 const open=()=>{if(autopilotViews.includes(location.hash.slice(1))){loadAutopilot();if(location.hash==='#autopilot-policy')loadAutopilotPolicy()}};
 window.addEventListener('hashchange',open);$('token').addEventListener('input',open);authReady.then(open);setInterval(()=>{if(!document.hidden&&location.hash==='#autopilot'&&Date.now()-autopilotPolledAt>=(autopilotData?.active_tasks?.length?5000:15000))loadAutopilot()},5000);document.addEventListener('visibilitychange',()=>{if(!document.hidden)open()});
});

function renderBurstGoal(data){
 const g=data.goal,el=$('autopilot-goal');if(!el)return;if(!g){el.hidden=true;return}
 el.hidden=!data.policy.burst;
 el.textContent=(g.state==='running'?'🤖 0% 목표로 자동 운행중':g.state==='target_reached'?'✓ 현재 점검 기준 0% · 감시 지속':g.state==='waiting'?'집중 복구 대기 · 승인·범위·실행 조건 확인':'집중 복구 중지')+' · 현재 장애율 '+(g.fault_percent===null?'미확인':Number(g.fault_percent).toFixed(1)+'%')+' · 장애 '+g.faulty_nodes+' / 확인 '+g.known_nodes+'대 · 미확인 '+g.unknown_nodes+'대 · 주의 '+g.warning_nodes+'대';
 el.title=g.definition+' · 0%는 목표이며 복구 보장이 아닙니다.';
}

function renderRecoverySweep(data){
 const box=$('auto-sweep'),s=data.sweep;
 box.hidden=!s;
 if(!s)return;
 const current=(data.decisions||[]).filter(v=>v.scope==='current');
 const progress=$('sweep-progress');
 progress.max=Math.max(1,s.total);
 progress.value=s.reviewed;
 progress.hidden=!s.total;
 const mode={all:'전체',failed:'실패 건',review:'종결 검토'}[s.mode]||'전체';
 $('sweep-count').textContent=mode+' · '+(s.running?'검토 중':!s.mode?'첫 점검 대기':s.reviewed===s.total?'검토 완료':'중단')+' · '+s.reviewed+' / '+s.total+'건';
 $('sweep-detail').textContent='미해결 '+data.decisions.length+'건 · 현재 조치 '+current.length+'건 중 실패 '+current.filter(v=>v.state==='failed').length+'건, 미지원 '+current.filter(v=>v.state==='unsupported').length+'건 · 이번 검토 '+s.groups+'개 대상 · 종결 확인 '+s.closed+'건 · '+autoTime(s.running?s.started:s.finished);
 const controls=$('sweep-controls');
 controls.hidden=incidentActor?.role!=='admin';
 for(const b of controls.querySelectorAll('button')){
  b.disabled=s.running||!data.policy.enabled||data.policy.paused;
  b.onclick=async()=>{
   if(!confirm(b.textContent+'를 시작할까요? 정상 복귀를 확인하면 자동 종결합니다. 복구 실행은 기존 정책과 승인 범위를 따릅니다.'))return;
   for(const el of controls.querySelectorAll('button'))el.disabled=true;
   const msg=$('sweep-message');
   try{
    await call('/api/autopilot/reassess?mode='+b.dataset.review,'POST',{});
    msg.textContent='재평가를 요청했습니다. 결과는 장애별 실행 조건에서 확인하세요.';
    await loadAutopilot();
   }catch(e){msg.textContent='요청 실패 · '+e.message;for(const el of controls.querySelectorAll('button'))el.disabled=false}
  };
 }
}
function appendSweepDecision(row,r){
 if(!r)return;
 const labels={checking:'점검 중',waiting:'대기',excluded:'제외',grouped:'동일 대상',observed:'관측',hold:'보류',review:'검토',assessed:'평가',alternative:'대안 검토',closed:'정상 복귀'};
 const box=autoElement('div','','sweep-result');
 box.append(autoElement('strong',labels[r.stage]||r.stage),autoElement('p',r.reason));
 if(r.owner!==r.id){const link=autoIncidentLink(r.owner);link.textContent='대표 장애 보기 · '+r.owner;box.append(link)}
 if(r.sources?.length)box.append(autoElement('small','검증 지식 · '+r.sources.join(', ')));
 if(r.job||r.draft){
  const b=autoElement('button',r.job?'Museum 작업 확인 · '+r.template:'AI 초안 검토');
  b.type='button';
  b.onclick=()=>window.dispatchEvent(new CustomEvent(r.job?'museum:show-job':'codegen:open',{detail:r.job||r.draft}));
  box.append(b);
 }
 row.append(box);
}
