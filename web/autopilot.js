let autopilotBusy=false,autopilotData=null;
const autopilotViews=['autopilot','autopilot-history','autopilot-policy'];
function autoElement(tag,text,cls){const el=document.createElement(tag);el.textContent=text;if(cls)el.className=cls;return el}
function autoPolicyText(p){return p.paused?'일시정지':!p.enabled?'비활성':p.mode==='observe'?'관찰 모드':'승인된 작업 자동 실행'}
function autoOutput(parent,label,text){const d=document.createElement('details');d.append(autoElement('summary',label),autoElement('pre',text||'기록 없음'));parent.append(d)}
function renderAutopilot(data){
 autopilotData=data;const p=data.policy,hosts=data.active_hosts||[];
 $('autopilot-state').textContent=autoPolicyText(p)+' · '+(data.execution_ready?'Ansible 실행 준비됨':'서버 실행 설정 꺼짐')+' · 진행 중 자동 작업 '+hosts.length+'건';
 const list=$('autopilot-activities');list.replaceChildren();
 for(const a of data.activities||[]){const row=autoElement('article','', 'history-item');row.append(autoElement('strong',(conversationRoles[a.role]?.[0]||a.role)+' · '+(a.state==='running'?'동작 중':a.state==='failed'?'최근 실패':'최근 활동')),autoElement('p',a.action),autoElement('p',(a.targets||[]).map(t=>t.host+(t.address?' ('+t.address+')':'')).join(', ')||'대상 없음','meta'));list.append(row)}
 if(!list.children.length)list.textContent='아직 에이전트 활동 기록이 없습니다.';
 $('autopilot-current-hosts').textContent=hosts.length?'자동 실행 대상: '+hosts.join(', '):'진행 중인 자동 실행 없음';
 const summary=$('autopilot-policy-summary');summary.textContent=`${p.hosts?.length?'허용 노드 '+p.hosts.join(', '):'등록 노드 전체'} · 제외 서비스 ${p.excluded_services?.join(', ')||'없음'} · ${p.start_hour===p.end_hour?'시간 제한 없음':`${p.start_hour||0}시~${p.end_hour||0}시 (한국 시간)`} · 동일 Incident 자동 실행 1회 · 수정 재시도 최대 1회`;
 renderAutopilotJobs();
}
function renderAutopilotJobs(){
 if(!autopilotData)return;const list=$('autopilot-jobs'),q=$('autopilot-search').value.toLowerCase(),filter=$('autopilot-kind').value;list.replaceChildren();let count=0;
 const append=(title,meta,build)=>{if(q&&!(title+' '+meta).toLowerCase().includes(q))return;count++;const card=autoElement('article','','history-item');card.append(autoElement('strong',title),autoElement('p',meta,'meta'));build(card);list.append(card)};
 if(filter!=='correction')for(const job of autopilotData.jobs||[]){append(job.host+' · '+(job.unit||'운영 근거')+' · '+job.status,job.id+' · '+new Date(job.at).toLocaleString('ko-KR'),card=>{
  for(const r of job.runs){autoOutput(card,`${r.mode==='execute'?'자동 실행':'사전 점검'} · 종료 코드 ${r.exit_code}`,repairText(r)+'\n'+r.output)}
  autoOutput(card,'검사·조치·감사 판단 기록',job.messages.map(m=>`${new Date(m.at).toLocaleString('ko-KR')} · ${conversationRoles[m.role]?.[0]||m.role}\n${m.text}`).join('\n\n'));
  const link=autoElement('a','원본 장애 보기');link.href='#incidents';card.append(link);
 })}
 if(filter!=='autonomous')for(const item of autopilotData.corrections||[]){append(item.host+' · 자동 오류 검사 · '+item.kind,item.id+' · '+new Date(item.run.at).toLocaleString('ko-KR')+' · '+(item.run.mode==='execute'?'실행':'점검')+' · 종료 코드 '+item.run.exit_code,card=>{card.append(autoElement('p','사용자가 시작한 작업의 자동 오류 검사·수정입니다. 오토파일럿 자율 실행과 구분됩니다.','meta'));autoOutput(card,'검사·수정·재점검 기록',repairText(item.run)+'\n'+item.run.output);if(item.run.dashboard_url){const link=autoElement('a','실제 모니터링 보기');link.href=item.run.dashboard_url;card.append(link)}})}
 $('autopilot-history-status').textContent=`표시 ${count}건 · 저장된 실행·협업 기록을 공유합니다.`;if(!count)list.textContent='조건에 맞는 자동 작업 기록이 없습니다.';
 const events=$('autopilot-events');events.replaceChildren();for(const m of (autopilotData.events||[]).filter(m=>m.source==='policy').slice(-20).reverse())events.append(autoElement('p',new Date(m.at).toLocaleString('ko-KR')+' · '+m.text));
}
async function loadAutopilot(){
 if(autopilotBusy||!isAuthenticated())return;autopilotBusy=true;
 try{
  const data=await call('/api/autopilot');const corrections=[];
  const results=await Promise.allSettled([call('/api/incidents'),call('/api/observability/runs')]);
  if(results[0].status==='fulfilled')for(const i of results[0].value)for(const run of i.runbook_runs||[])if(run.runbook!=='generated-service-restart'&&run.automatic_repair?.length)corrections.push({id:i.id,host:i.host,kind:'장애 복구',run});
  if(results[1].status==='fulfilled')for(const run of results[1].value||[])if(run.automatic_repair?.length)corrections.push({id:run.fingerprint,host:run.host,kind:'모니터링 설치',run});
  corrections.sort((a,b)=>new Date(b.run.at)-new Date(a.run.at));data.corrections=corrections;renderAutopilot(data);
  const errors=results.filter(r=>r.status==='rejected');if(errors.length)$('autopilot-history-status').textContent+=' · 일부 기록 조회 실패';
 }catch(e){$('autopilot-state').textContent='오토파일럿 조회 실패: '+e.message;$('autopilot-history-status').textContent='조회 실패: '+e.message}finally{autopilotBusy=false}
}
async function loadAutopilotPolicy(){
 try{const data=await call('/api/autopilot');const p=data.policy;
 $('autopilot-enabled').checked=p.enabled;$('autopilot-paused').checked=!!p.paused;$('autopilot-mode').value=p.mode||'automatic';$('autopilot-hosts').value=(p.hosts||[]).join(', ');$('autopilot-excluded').value=(p.excluded_services||[]).join(', ');$('autopilot-start').value=p.start_hour||0;$('autopilot-end').value=p.end_hour||0;$('autopilot-policy-status').textContent=autoPolicyText(p);
 }catch(e){$('autopilot-policy-status').textContent='정책 조회 실패: '+e.message}
}
window.addEventListener('DOMContentLoaded',()=>{
 for(const id of ['autopilot-refresh','autopilot-history-refresh'])$(id).onclick=loadAutopilot;
 $('autopilot-search').oninput=renderAutopilotJobs;$('autopilot-kind').onchange=renderAutopilotJobs;
 $('autopilot-stop').onclick=async()=>{const b=$('autopilot-stop');b.disabled=true;try{const r=await call('/api/autopilot/stop','POST',{});$('autopilot-stop-status').textContent=r.message;await loadAutopilot()}catch(e){$('autopilot-stop-status').textContent='중지 실패: '+e.message}finally{b.disabled=false}};
 $('autopilot-policy-form').onsubmit=async e=>{e.preventDefault();const b=e.currentTarget.querySelector('button');b.disabled=true;const split=id=>$(id).value.split(',').map(s=>s.trim()).filter(Boolean);try{await call('/api/autopilot/policy','PUT',{enabled:$('autopilot-enabled').checked,paused:$('autopilot-paused').checked,mode:$('autopilot-mode').value,hosts:split('autopilot-hosts'),excluded_services:split('autopilot-excluded'),start_hour:Number($('autopilot-start').value),end_hour:Number($('autopilot-end').value)});$('autopilot-policy-status').textContent='실행 정책 저장 완료';}catch(e){$('autopilot-policy-status').textContent='저장 실패: '+e.message}finally{b.disabled=false}};
 const open=()=>{const key=location.hash.slice(1);if(autopilotViews.includes(key)){loadAutopilot();if(key==='autopilot-policy')loadAutopilotPolicy()}};
 window.addEventListener('hashchange',open);$('token').addEventListener('input',open);open();setInterval(()=>{if(autopilotViews.includes(location.hash.slice(1)))loadAutopilot()},5000);
});
