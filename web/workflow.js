let focusedIncidentID='';
window.addEventListener('focus-incident',event=>{
 focusedIncidentID=event.detail;incidentNodeFilter='';incidentSearchQuery='';document.getElementById('incident-search').value='';
 const focus=async()=>{const [incident,nodes]=await Promise.all([call('/api/incidents/'+encodeURIComponent(focusedIncidentID)),call('/api/nodes')]);const scope=operationalState.incident(incident,nodes);incidentView=scope==='current'?'open':scope;await refresh();const row=document.getElementById('incident-'+focusedIncidentID);if(row){const detail=row.querySelector('.incident-detail');if(detail)detail.open=true;row.scrollIntoView({block:'center',behavior:'smooth'});row.classList.add('incident-focused')}};
 setTimeout(focus,0);
});
function appendNodeReadiness(row,node) {
 if(!node.registered||!node.address)return;
 const box=document.createElement('div');box.className='node-readiness';
 const status=document.createElement('span');status.textContent='접속 준비 상태 조회 중…';
 const button=document.createElement('button');button.type='button';button.textContent='접속 준비 점검';
 const show=v=>{const stale=!v||!v.at||new Date()-new Date(v.at)>15*60*1000||v.address!==node.address;
 status.textContent=`SSH ${stale?'미확인':v.ssh?'✓':'실패'} · sudo ${stale?'미확인':v.sudo?'✓':'확인 필요'} · journal ${v?.journal?'최근 수집됨':'최근 근거 없음'} · 메트릭 ${v?.metrics?'최근 수집됨':'미수집'}${v?.at&&!v.at.startsWith('0001-')?' · 접속 점검 '+new Date(v.at).toLocaleString('ko-KR'):''}`;
 };
 box.append(status,button,componentCheckButton(node));row.append(box);
 button.onclick=async()=>{button.disabled=true;status.textContent='SSH·sudo 실제 연결 확인 중…';try{await call(`/api/nodes/${encodeURIComponent(node.host)}/readiness`,'POST',{});readinessPromise=null;show((await nodeReadinessData())[node.host])}catch(error){status.textContent='접속 준비 점검 실패: '+error.message}finally{button.disabled=false}};
 nodeReadinessData().then(result=>show(result[node.host])).catch(()=>{status.textContent='접속 준비 상태 조회 실패'});
}
let readinessPromise=null;
function nodeReadinessData(){if(!readinessPromise){readinessPromise=call('/api/nodes/readiness');setTimeout(()=>{readinessPromise=null},2000)}return readinessPromise;}
let liveMonitoringPlan=null,monitoringRefreshing=false;
window.addEventListener('monitoring-plan',event=>{liveMonitoringPlan=event.detail;
 document.getElementById('monitoring-intent-detail').hidden=false;document.getElementById('monitoring-queries').textContent=`PromQL: ${liveMonitoringPlan.promql}\nLogQL: ${liveMonitoringPlan.logql}\n지속: ${liveMonitoringPlan.duration}`;
 const p=document.getElementById('monitoring-intent');p.textContent=`${liveMonitoringPlan.intent||''} · ${liveMonitoringPlan.source} · 알림 규칙은 생성 파일 적용 후 활성화됩니다.`;
});

function appendNodeInstallation(row,node){
 if(!node.registered||!node.address)return;
 const box=document.createElement('div');box.className='node-readiness node-installation';box.dataset.installHost=node.host;
 const status=document.createElement('span');status.textContent='자동 설치 상태 조회 중…';
 const button=document.createElement('button');button.type='button';button.textContent='누락 구성요소 설치';button.hidden=true;
 const detail=document.createElement('details');const summary=document.createElement('summary');summary.textContent='설치 기록';const output=document.createElement('pre');detail.append(summary,output);
 const collect=document.createElement('button');collect.type='button';collect.textContent='SSH journal 수집';collect.onclick=async()=>{collect.disabled=true;try{const result=await call(`/api/nodes/${encodeURIComponent(node.host)}/installed-journal`,'POST',{});await refresh();message(`${node.host}: SSH journal ${result.events}건 수집`)}catch(error){status.textContent=error.message}finally{collect.disabled=false}};
 const show=job=>{const installed=['completed','collection_failed'].includes(job?.status);button.hidden=installed;collect.hidden=!installed;status.textContent=job?job.message+(job.status==='completed'?` · journal ${job.journal_events}건 수집`:''):'gatewayd · Podman · Loki · Prometheus 자동 설치 가능';button.disabled=job?.status==='running';detail.hidden=!job?.output;output.textContent=job?.output||'';};box.showInstallation=show;box.append(status,button,collect,detail);row.append(box);
 button.onclick=async()=>{button.disabled=true;try{show(await call(`/api/nodes/${encodeURIComponent(node.host)}/install`,'POST',{}))}catch(error){status.textContent='설치 대기: '+error.message;button.disabled=false}};
 nodeInstallationData().then(jobs=>show(jobs[node.host])).catch(()=>{status.textContent='자동 설치에는 관리자 토큰이 필요합니다.'});
}
let installationPromise;
function nodeInstallationData(){if(!installationPromise){installationPromise=call('/api/nodes/installations');setTimeout(()=>{installationPromise=null},2000)}return installationPromise;}
setInterval(async()=>{if(location.hash!=='#nodes'||document.hidden||incidentActor?.role!=='admin')return;try{const jobs=await nodeInstallationData();for(const box of document.querySelectorAll('[data-install-host]'))box.showInstallation(jobs[box.dataset.installHost]);}catch(_){}},5000);
let registrationFocus='',registrationRows=[],registrationLoad=0;
async function loadNodeRegistrations(){const sequence=++registrationLoad;const status=$('registrations-status'),list=$('registrations-list');status.textContent='등록 정보 조회 중…';list.replaceChildren();try{const result=await call('/api/nodes/registrations');if(sequence!==registrationLoad)return;registrationRows=result;if(registrationFocus){$('registrations-search').value=registrationFocus;registrationFocus=''}renderNodeRegistrations()}catch(error){if(sequence!==registrationLoad)return;registrationRows=[];status.textContent='등록 정보 조회 실패: '+error.message;}}
async function showRegisteredNode(host){$('node-search').value=host;$('node-filter').value='all';location.hash='#nodes';try{await refresh();filterNodes();const card=[...$('nodes').querySelectorAll('.node[data-host]')].find(item=>item.dataset.host===host);if(!card){message(`${host}: 노드 목록에서 찾지 못했습니다.`,true);return}const details=card.querySelector('details');if(details)details.open=true;card.scrollIntoView({behavior:'smooth',block:'center'});card.classList.add('registration-target');setTimeout(()=>card.classList.remove('registration-target'),3000)}catch(error){message(`${host}: 노드 목록 조회 실패 · ${error.message}`,true)}}
function openNodeAddressDialog(host,address){$('node-address-host').value=host;$('node-address-dialog-title').textContent=`${host} 주소 변경`;$('node-address-current').textContent=`현재 주소: ${address||'미등록'}`;$('node-address-edit').value=address||'';$('node-address-status').textContent='주소를 바꾸면 SSH와 journal 연결 대상이 함께 변경됩니다. 저장 후 연결을 다시 검증하세요.';$('node-address-dialog').showModal()}
window.addEventListener('DOMContentLoaded',()=>{$('node-address-close').onclick=()=>$('node-address-dialog').close();$('node-address-form').onsubmit=async event=>{event.preventDefault();const host=$('node-address-host').value,address=$('node-address-edit').value.trim(),button=$('node-address-save');button.disabled=true;$('node-address-status').textContent='주소 저장 중…';try{await call(`/api/nodes/${encodeURIComponent(host)}/address`,'PUT',{address});$('node-address-dialog').close();readinessPromise=null;await refresh();if(location.hash==='#registrations')await loadNodeRegistrations();message(`${host}: 주소를 ${address}(으)로 변경했습니다. SSH·journal 연결을 다시 확인하세요.`)}catch(error){$('node-address-status').textContent='주소 저장 실패: '+error.message}finally{button.disabled=false}}});
function renderNodeRegistrations(){const list=$('registrations-list'),query=$('registrations-search').value.trim().toLowerCase();list.replaceChildren();const rows=registrationRows.filter(row=>[row.host,row.address,row.user,row.profile].join(' ').toLowerCase().includes(query));$('registrations-status').textContent=`등록 ${registrationRows.length}대 · SSH 설정 완료 ${registrationRows.filter(row=>row.configured).length}대 · 연결 검증 완료 ${registrationRows.filter(row=>row.connection==='verified').length}대 · 표시 ${rows.length}대`;if(!rows.length){list.textContent='조건에 맞는 등록 노드가 없습니다.';return}
 for(const row of rows){const card=document.createElement('article');card.className='registration-card';const header=document.createElement('div');header.className='section-heading';const name=document.createElement('h3');name.textContent=row.host;const badge=document.createElement('span');badge.className='registration-badge '+(row.configured?'complete':'');badge.textContent=row.configured?'✓ SSH 설정 완료':'SSH 미설정';header.append(name,badge);card.append(header);
 const dl=document.createElement('dl');dl.className='registration-fields';const connection={verified:'완료 · SSH·sudo 검증 통과',sudo_required:'SSH 연결 완료 · sudo 확인 필요',failed:'연결 검증 실패',unverified:'현재 설정으로 연결 검증 필요'}[row.connection];for(const [title,value] of [['IP/DNS 주소',row.address||'미등록'],['SSH 계정',row.user||'미설정'],['SSH 포트',row.port],['인증 방식',row.auth_method],['sudo 암호',row.sudo_password_configured?'저장됨':'미설정'],['접속 프로필',row.profile||'개별 설정'],['연결 검증',connection],['최근 검증',row.checked_at&&!row.checked_at.startsWith('0001-')?new Date(row.checked_at).toLocaleString('ko-KR'):'검증 기록 없음'],['자동 설치',row.installation?row.installation.message:'미실행']]){const dt=document.createElement('dt'),dd=document.createElement('dd');dt.textContent=title;dd.textContent=String(value);dl.append(dt,dd)}card.append(dl);
 if(row.message&&row.connection!=='verified'){const hint=document.createElement('p');hint.className='meta';hint.textContent=row.message;card.append(hint)}
 const controls=document.createElement('div');controls.className='registration-actions';const addressEdit=document.createElement('button');addressEdit.type='button';addressEdit.textContent='주소 수정';addressEdit.onclick=()=>openNodeAddressDialog(row.host,row.address);const edit=document.createElement('button');edit.type='button';edit.textContent='SSH 설정 수정';edit.onclick=()=>openSSHDialog(row.host);const verify=document.createElement('button');verify.type='button';verify.textContent='연결 검증';verify.disabled=!row.configured||!row.address;verify.onclick=async()=>{verify.disabled=true;verify.textContent='검증 중…';try{const result=await call(`/api/settings/ssh/${encodeURIComponent(row.host)}/test`,'POST',{});readinessPromise=null;await loadNodeRegistrations();message(result.ssh_ok&&result.sudo_ok?`${row.host}: 완료 · SSH·sudo 검증 통과`:`${row.host}: 연결 검증 확인 필요 · ${result.message}`,!result.ssh_ok||!result.sudo_ok)}catch(error){message(error.message,true);verify.disabled=false;verify.textContent='연결 검증'}};const nodes=document.createElement('button');nodes.type='button';nodes.textContent='노드 목록에서 보기';nodes.onclick=()=>showRegisteredNode(row.host);controls.append(addressEdit,edit,verify,nodes);card.append(controls);list.append(card);
 }
}
window.addEventListener('DOMContentLoaded',()=>{
 $('registrations-refresh').onclick=loadNodeRegistrations;$('registrations-search').addEventListener('input',renderNodeRegistrations);
 $('ssh-registration-link').onclick=()=>{registrationFocus=$('ssh-node').value;$('ssh-dialog').close();if(location.hash==='#registrations')loadNodeRegistrations()};
 $('token').addEventListener('input',()=>{if(location.hash==='#registrations')loadNodeRegistrations()});
 $('ssh-dialog').addEventListener('close',()=>{if(location.hash==='#registrations')loadNodeRegistrations()});
});

function componentCheckButton(node) {
 const button=document.createElement('button');
 button.type='button';
 button.textContent='모니터링·감사 점검';
 button.onclick=()=>{
  const dialog=document.createElement('dialog');
  dialog.className='component-check';
  dialog.setAttribute('aria-label','모니터링·감사 점검');
  const add=(parent,tag,text)=>{
   const el=document.createElement(tag);
   el.textContent=text;
   parent.append(el);
   return el;
  };
  const header=add(dialog,'header','');
  add(header,'strong',node.host+' · 모니터링·감사 점검');
  const close=add(header,'button','닫기');
  close.type='button';
  close.onclick=()=>dialog.close();
  const status=add(dialog,'p','');
  status.setAttribute('role','status');
  const body=add(dialog,'div','');
  const retry=add(dialog,'button','다시 점검');
  retry.type='button';
  dialog.onclose=()=>dialog.remove();
  document.body.append(dialog);
  dialog.showModal();
  const labels={ready:'응답 정상',running:'실행 중',available:'버전 확인 성공',stopped:'중지',missing:'찾지 못함',unknown:'미확인',failed:'실패'};
  retry.onclick=async()=>{
   retry.disabled=true;
   body.replaceChildren();
   status.textContent='SSH로 실행 상태와 로컬 응답을 확인 중입니다…';
   try {
    const report=await call('/api/nodes/'+encodeURIComponent(node.host)+'/components','POST',{});
    status.textContent='점검 시각 · '+new Date(report.at).toLocaleString('ko-KR');
    for(const [title,items] of [
     ['Podman · KIKI 관리 컨테이너',{'node-exporter':'Node Exporter',prometheus:'Prometheus',loki:'Loki',alloy:'Alloy'}],
     ['시스템 서비스',{journald:'journald',gatewayd:'gatewayd 소켓',auditd:'auditd'}],
     ['검사 도구',{trivy:'Trivy · 패키지 CVE',oscap:'OpenSCAP · 정책 검사'}]
    ]){
     add(body,'h3',title);
     for(const [key,name] of Object.entries(items)){
      const row=add(body,'div','');
      add(row,'span',name);
      report.components[key].forEach((state,i)=>{
       const badge=add(row,'b',(i?'HTTP · ':'')+labels[state]);
       badge.dataset.state=state;
      });
     }
    }
    add(body,'h3','최근 저장 근거');
    for(const [key,name] of [['journal','journal 이벤트'],['metrics','메트릭 점검']]){
     const at=report.evidence[key];
     add(body,'p',name+' · '+(at?new Date(at).toLocaleString('ko-KR'):'최근 기록에서 확인되지 않음'));
    }
    add(body,'p','버전 확인은 검사 성공이나 DB 최신성을 보장하지 않습니다. 선택 구성요소가 없거나 다른 이름으로 설치된 경우에도 찾지 못함으로 표시됩니다.');
   } catch(e){body.replaceChildren();status.textContent='점검 결과 미확인 · '+e.message}
   finally{retry.disabled=false}
  };
  retry.click();
 };
 return button;
}
