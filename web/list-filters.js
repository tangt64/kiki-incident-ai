let incidentNodeFilter='',incidentSearchQuery='';
const expandedNodes=new Set();
let incidentActor=null;
async function loadIncidentActor(){try{incidentActor=await call('/api/session')}catch{incidentActor=null}}
function incidentActorName(){return incidentActor?`${incidentActor.label} (${incidentActor.id})`:''}
function incidentEngineerField(label){const field=document.createElement('input');field.readOnly=true;field.value=incidentActorName();field.placeholder='인증 정보 확인 필요';field.setAttribute('aria-label',label);field.title='현재 로그인 사용자 또는 API 토큰의 표시 이름과 ID로 서버에서 기록합니다.';return field}
function incidentSeverity(item){
 const levels=(item.evidence_levels||(item.evidence||[]).map(e=>e.severity)).map(s=>String(s||'').toLowerCase());
 if(item.demo&&item.demo_scenario==='critical'||levels.some(s=>['critical','fatal','emerg','alert'].includes(s)))return ['심각','critical'];
 if(levels.some(s=>['error','warning','warn'].includes(s)))return ['주의','warning'];
 if(levels.some(s=>['info','notice','debug'].includes(s)))return ['경미','normal'];
 return ['판단 불가','unknown'];
}
function appendResponseDecision(card,item){
 const d=item.response_decision;if(!d)return;
 const box=document.createElement('div');box.className='response-decision '+d.need;
 const title=document.createElement('strong');title.textContent='장애 분석 결과';
 const severity=incidentSeverity(item),summary=document.createElement('div');summary.className='incident-analysis-summary';
 const analysis=d.need==='pending'?'분석 전':item.status==='resolved'?'처리 완료':item.demo?'모의 장애 분석':d.need==='unnecessary'&&d.source==='ssh-systemd'?'현재 정상 확인':d.need==='required'?'장애 상태 확인 · 원인 조사 필요':'추가 조사 필요';
 const response={required:'복구 필요',investigate:'조사 필요 · 복구 여부 미확정',unnecessary:'복구 불필요',pending:'판단 대기'}[d.need]||'판단 대기';
 for(const [label,value] of [['장애 심각도',severity[0]],['분석 결과',analysis],['대응 필요성',response]]){const chip=document.createElement('span');chip.textContent=label+': '+value;summary.append(chip)}
 summary.title='심각도는 수집된 로그 등급 기준입니다. 실제 서비스 영향과 원인 확정 여부는 별도 확인합니다.';
 const reason=document.createElement('p');reason.textContent=d.reason;
 const runbook=document.createElement('p');runbook.textContent='런북: '+(d.need==='pending'?'장애 분석 후 생성 가능 여부 판단':({repair:'복구 런북 구성 필요',inspect:'읽기 전용 조사 절차 우선',none:'복구 런북 불필요',preview:'모의 대응안 미리보기'}[d.runbook]||'추가 검토 필요'));
 const execution=document.createElement('p');execution.textContent='실행: '+(d.need==='required'?'검증된 절차·SSH 접속·담당자 승인·실행 전 점검을 충족한 뒤 가능':d.need==='unnecessary'?'실제 복구 명령 실행 불필요':'복구 실행 판단 보류');
 const next=document.createElement('p');next.textContent='다음 단계: '+(d.need==='investigate'&&item.status!=='resolved'?'사용자 수동 검증 필요 · ':'')+(d.next_action||'장애 분석').replace(/Incident 진단|현재 서비스 상태 재진단/g,'장애 분석');
 const source=document.createElement('small');source.textContent=(d.source==='metrics'?'수집 자원 지표 확인':d.source==='ssh-procfs'?'SSH 자원 관측':d.source==='ssh-systemd'?'SSH 서비스 상태 확인':d.source==='ssh-podman'?'SSH Podman 상태 확인':'규칙·처리 상태 기준')+(d.service_state?' · '+d.service_state:'')+(d.checked_at&&!d.checked_at.startsWith('0001-')?' · '+new Date(d.checked_at).toLocaleString('ko-KR'):'');
 const availability=document.createElement('p');availability.className='runbook-availability';
 if(d.need==='pending')availability.textContent='생성 보류: 먼저 장애 분석을 실행하면 조사·복구 절차의 생성 가능 여부를 확인합니다.';
 else if(item.status==='resolved')availability.textContent='새 복구안 생성 불필요: 처리 완료된 장애입니다. 기존 실행·해결 기록을 확인하세요.';
 else if(!/^[a-zA-Z0-9][a-zA-Z0-9_.@-]*\.service$/.test(item.unit||''))availability.textContent='확장 대상: 설정에서 systemd 외 장애 검사를 허용하면 자원·포트 조사안을 생성할 수 있습니다. Podman 컨테이너 오류 종료는 SSH 분석 결과에 따라 복구안을 제공합니다.';
 else if(item.demo)availability.textContent='모의 대응안 생성 가능: 실제 서버 복구 실행과 구분됩니다.';
 else if(d.need==='unnecessary')availability.textContent='복구 런북 불필요: 필요하면 읽기 전용 조사 절차를 생성할 수 있습니다.';
 else if(d.need==='investigate')availability.textContent='복구안 생성 판단 보류: 조사 절차를 생성할 수 있습니다. 복구 코드 제공 여부는 근거·생성 조건 검토 결과로 확인합니다.';
 else availability.textContent='복구안 검토 필요: 대응안 생성 시 지원 절차와 실행 전제 조건을 확인합니다. 장애 심각도만으로 실행을 허용하지 않습니다.';
 box.append(title,summary,reason,runbook,availability,execution,next,source);card.append(box);
}
function filterIncidentItems(items,nodes){
 const select=document.getElementById('incident-node-filter');
 const addresses=new Map(nodes.map(node=>[node.host,node.address||'']));
 const includePast=incidentView==='history'||incidentView==='done';
 const hosts=[...new Set([...nodes.map(node=>node.host),...items.filter(item=>includePast||item.cluster_provider).map(item=>item.host)])].sort((a,b)=>a.localeCompare(b));
 select.replaceChildren(new Option('전체 노드',''));
 for(const host of hosts)select.append(new Option(host+(addresses.get(host)?' · '+addresses.get(host):''),host));
 if(incidentNodeFilter&&!hosts.includes(incidentNodeFilter))incidentNodeFilter='';
 select.value=incidentNodeFilter;
 const query=incidentSearchQuery.trim().toLocaleLowerCase();
 const filtered=items.filter(item=>(!incidentNodeFilter||item.host===incidentNodeFilter)&&(!query||[item.host,addresses.get(item.host),item.unit,item.title,item.id].join(' ').toLocaleLowerCase().includes(query)));
 document.getElementById('incident-filter-status').textContent=`전체 ${items.length}건 · 필터 결과 ${filtered.length}건`;
 return filtered;
}
function showNodeIncidents(host){
 incidentNodeFilter=host;incidentSearchQuery='';document.getElementById('incident-search').value='';incidentView='open';
 if(location.hash==='#incidents')refresh();else{location.hash='incidents';refresh()}
}
function compactNodeRow(row,node){
 const details=document.createElement('details');details.className='node-details';details.open=expandedNodes.has(node.host);
 const summary=document.createElement('summary');summary.textContent='상세';summary.setAttribute('aria-label',`${node.host} 상세`);
 const body=document.createElement('div');body.className='node-details-body';
 const inspect=row.querySelector('.inspect-button');if(inspect)body.append(inspect);
 for(const element of [...row.children])if(element.matches('.node-readiness,.node-ssh-controls,.node-journal-controls,.agent-check,.inspection,.node-collection-hint'))body.append(element);
 const remove=document.createElement('button');remove.type='button';remove.className='node-remove-button';remove.textContent='노드 제거';remove.setAttribute('aria-label',`${node.host} 노드 제거`);
 const confirm=document.createElement('div');confirm.className='node-remove-confirm';confirm.hidden=true;
 const note=document.createElement('p');note.textContent=`${node.host}를 관리 목록에서 제거하고 SSH 설정·주기 수집 연결을 해제합니다. Incident·실행 이력과 서버에 설치된 프로그램은 유지됩니다.`;
 const confirmLabel=document.createElement('label');const check=document.createElement('input');check.type='checkbox';confirmLabel.append(check,document.createTextNode('제거할 노드를 확인했습니다'));
 const accept=document.createElement('button');accept.type='button';accept.textContent='제거 확인';accept.disabled=true;check.onchange=()=>{accept.disabled=!check.checked};
 const cancel=document.createElement('button');cancel.type='button';cancel.textContent='취소';cancel.onclick=()=>{confirm.hidden=true;check.checked=false;accept.disabled=true;remove.hidden=false};
 const result=document.createElement('p');result.className='meta';result.setAttribute('role','status');
 accept.onclick=async()=>{accept.disabled=true;cancel.disabled=true;try{const response=await call(`/api/nodes/${encodeURIComponent(node.host)}`,'DELETE');expandedNodes.delete(node.host);await refresh();message(`${node.host}: 노드를 제거했습니다.${response.warnings?.length?' '+response.warnings.join(' / '):''}`,!!response.warnings?.length)}catch(error){result.textContent='노드 제거 실패: '+error.message;accept.disabled=!check.checked}finally{cancel.disabled=false}};
 confirm.append(note,confirmLabel,accept,cancel,result);remove.onclick=()=>{confirm.hidden=false;remove.hidden=true};if(incidentActor?.role==='admin')body.append(remove,confirm);
 details.append(summary,body);details.addEventListener('toggle',()=>{if(details.open)expandedNodes.add(node.host);else expandedNodes.delete(node.host)});row.append(details);
 const state=row.querySelector('.node-state');state.textContent='';
 const count=document.createElement('a');count.href='#incidents';count.className='node-incident-count';count.textContent=node.current_incidents==null?`미해결 기록 ${node.active_incidents||0}건`:`현재 조치 ${node.current_incidents}건`;count.title=`미해결 기록 전체 ${node.active_incidents||0}건 · 종결 검토 ${node.review_incidents||0}건`;count.setAttribute('aria-label',`${node.host} 미해결 Incident ${node.active_incidents||0}건`);count.onclick=event=>{event.preventDefault();showNodeIncidents(node.host)};state.append(count);
 const icon=row.querySelector('.node-icon');const label=row.dataset.status==='pending'?(node.status||'상태 미확인'):{bad:'장애',warning:'주의',normal:'정상'}[row.dataset.status];
 const caption=document.createElement('strong');caption.className='node-status-label';caption.textContent=label;caption.title=node.status_reason||'';state.prepend(caption);
 const freshness=document.createElement('small');freshness.className='node-freshness';freshness.textContent=({fresh:'로그 수집 정상',stale:'로그 수집 지연',waiting:'로그 수집 대기'})[node.collection_state]||'수집 확인 필요';freshness.title=`마지막 로그: ${node.last_collected&&!node.last_collected.startsWith('0001-')?new Date(node.last_collected).toLocaleString('ko-KR'):'없음'} · 상태 점검: ${node.last_checked&&!node.last_checked.startsWith('0001-')?new Date(node.last_checked).toLocaleString('ko-KR'):'없음'}`;state.append(freshness);
 icon.removeAttribute('aria-hidden');icon.setAttribute('role','img');icon.setAttribute('aria-label',label);icon.title=label;icon.textContent={bad:'!',warning:'▲',normal:'✓',pending:'—'}[row.dataset.status];
}
function appendEvidenceBrowser(card,item){
 const details=document.createElement('details'),summary=document.createElement('summary'),content=document.createElement('pre'),controls=document.createElement('div');summary.textContent='전체 근거·분석 보기';controls.className='task-actions';let offset=Math.max(0,(item.evidence_count||0)-100),loading=false;
 const previous=document.createElement('button'),next=document.createElement('button'),status=document.createElement('span');previous.type=next.type='button';previous.textContent='이전 근거';next.textContent='다음 근거';controls.append(previous,status,next);details.append(summary,content,controls);card.append(details);
 async function load(){if(loading)return;loading=true;previous.disabled=next.disabled=true;content.textContent='근거 조회 중…';try{const result=await call(`/api/incidents/${encodeURIComponent(item.id)}/evidence?offset=${offset}&limit=100`);content.textContent=(item.diagnosis||'')+'\n\n'+result.items.map(e=>`${new Date(e.time).toLocaleString('ko-KR')} [${e.source}] ${e.message}`).join('\n');status.textContent=`전체 ${result.total}건 · ${result.items.length?offset+1:0}–${offset+result.items.length}건`;previous.disabled=offset===0;next.disabled=offset+100>=result.total;details.dataset.loaded='1'}catch(error){content.textContent='근거 조회 실패: '+error.message+'\n서버 연결 상태를 확인한 뒤 상세를 다시 펼쳐주세요.'}finally{loading=false}}
 previous.onclick=()=>{offset=Math.max(0,offset-100);load()};next.onclick=()=>{offset+=100;load()};details.addEventListener('toggle',()=>{if(details.open&&!details.dataset.loaded)load()});
}
window.addEventListener('DOMContentLoaded',()=>{
 document.getElementById('incident-node-filter').addEventListener('change',event=>{incidentNodeFilter=event.target.value;refresh()});
 let searchTimer;document.getElementById('incident-search').addEventListener('input',event=>{incidentSearchQuery=event.target.value;clearTimeout(searchTimer);searchTimer=setTimeout(refresh,250)});
 document.getElementById('incident-filter-reset').onclick=()=>{incidentNodeFilter='';incidentSearchQuery='';document.getElementById('incident-search').value='';refresh()};
});
