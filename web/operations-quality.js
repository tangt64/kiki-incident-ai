(()=>{
 const repairScope=document.createElement('p');repairScope.className='meta';repairScope.textContent='자동 오류 수정은 검토된 절차의 알려진 실행 오류를 분류하고, 같은 노드·승인 범위에서 파일을 재생성·재점검합니다. 임의의 LLM 명령을 실행하지 않으며, 복구 확인 실패는 해결 완료로 표시하지 않습니다.';document.getElementById('view-autopilot-policy').append(repairScope);
 const warning=document.createElement('div');warning.className='operation-warning archive-warning';warning.hidden=true;document.querySelector('main').prepend(warning);
 const warningText=document.createElement('span');warningText.setAttribute('role','status');
 const warningActions=document.createElement('div');warningActions.className='archive-warning-actions';
 const link=document.createElement('a');link.href='#history';link.textContent='보관 파일 보기';
 link.onclick=()=>{policy.open=true;requestAnimationFrame(()=>policy.scrollIntoView({block:'nearest'}))};
 const cleanup=document.createElement('button');cleanup.type='button';cleanup.className='secondary';cleanup.textContent='자동으로 정리';cleanup.hidden=true;
 warningActions.append(link,cleanup);warning.append(warningText,warningActions);
 const dialog=document.createElement('dialog');dialog.className='archive-cleanup';dialog.setAttribute('aria-labelledby','archive-cleanup-title');
 const heading=document.createElement('h2');heading.id='archive-cleanup-title';heading.textContent='원본 로그 보관 파일 정리';
 const description=document.createElement('p');const list=document.createElement('ul');list.setAttribute('aria-label','삭제 대상');
 const consent=document.createElement('input');consent.type='checkbox';
 const risk=document.createElement('label');risk.className='archive-cleanup-risk';risk.append(consent,' 선택된 보관 파일이 영구 삭제된다는 점을 확인했습니다.');
 const actions=document.createElement('div');actions.className='archive-warning-actions';
 const cancel=document.createElement('button');cancel.type='button';cancel.className='secondary';cancel.textContent='취소';
 const retry=document.createElement('button');retry.type='button';retry.className='secondary';retry.textContent='삭제 대상 다시 확인';retry.hidden=true;
 const apply=document.createElement('button');apply.type='button';apply.className='danger';apply.textContent='파일 삭제';
 const cleanupStatus=document.createElement('p');cleanupStatus.setAttribute('role','status');
 actions.append(cancel,retry,apply);dialog.append(heading,description,list,risk,actions,cleanupStatus);document.body.append(dialog);
 const mib=bytes=>(bytes/1048576).toLocaleString('ko-KR',{maximumFractionDigits:2})+' MiB';
 let canClean=false, cleaning=false, plan=null;
 cancel.onclick=()=>dialog.close();
 dialog.addEventListener('cancel',event=>{if(cleaning)event.preventDefault()});
 consent.onchange=()=>{apply.disabled=!consent.checked||!plan||cleaning};
 async function previewCleanup(){
  cleanup.disabled=true;retry.hidden=true;plan=null;consent.checked=false;consent.disabled=true;apply.disabled=true;
  description.textContent='정리 대상을 확인하고 있습니다.';list.replaceChildren();cleanupStatus.textContent='';
  try{
   const preview=await call('/api/history/archives/cleanup-preview');
   if(!dialog.open)return;
   if(!preview.files.length){description.textContent='현재 사용량에서 정리할 보관 파일이 없습니다.';await loadOperationsHealth();return}
   plan=preview;
   description.textContent=`오래된 보관 파일 ${plan.files.length}개를 삭제합니다. 예상 확보 ${mib(plan.reclaim_bytes)} · 정리 후 예상 ${mib(plan.archive_bytes-plan.reclaim_bytes)} / ${mib(plan.limit_bytes)}. 필요하면 취소하고 보관 파일을 먼저 내려받으세요.`;
   for(const file of plan.files){const item=document.createElement('li');item.textContent=file.name+' · '+mib(file.bytes);list.append(item)}
   consent.disabled=false;
  }catch(error){if(dialog.open){description.textContent=error.message;retry.hidden=false}}
  finally{cleanup.disabled=false}
 }
 cleanup.onclick=()=>{dialog.showModal();cancel.focus();previewCleanup()};
 retry.onclick=()=>{cancel.focus();previewCleanup()};
 apply.onclick=async()=>{
  if(!plan||!consent.checked||cleaning)return;
  cleaning=true;apply.disabled=cancel.disabled=consent.disabled=true;
  cleanupStatus.textContent='보관 파일 정리 중…';
  try{
   const result=await call('/api/history/archives/cleanup','POST',{revision:plan.revision,confirm:true});
   if(policy.open)loadPolicy();
   const text=`보관 파일 ${result.removed}개 삭제 · ${mib(result.reclaimed_bytes)} 확보.`;
   if(result.incomplete)cleanupStatus.textContent=text+' 정리를 중단했습니다. 남은 대상을 다시 확인하세요.';
   else{dialog.close();message('정리 완료 · '+text)}
  }catch(error){cleanupStatus.textContent=error.message}
  finally{
   plan=null;cleaning=false;cancel.disabled=false;
   if(dialog.open){retry.hidden=false;retry.focus()}
   await loadOperationsHealth();
  }
 };
 const work=document.createElement('p');work.className='node-work-status';work.setAttribute('role','status');document.getElementById('view-nodes').prepend(work);
 const contention=document.createElement('div');contention.className='operation-warning node-contention';contention.hidden=true;
 const clock=document.createElement('span');clock.textContent='⏳';clock.setAttribute('aria-hidden','true');
 const contentionText=document.createElement('span');contentionText.setAttribute('role','status');
 contention.append(clock,contentionText);document.querySelector('main').prepend(contention);
 const workName=kind=>({
  'autopilot-recovery':'오토파일럿 복구','museum-check':'Museum 점검','museum-execute':'Museum 실행','museum-verify':'Museum 복구 검증',
  'museum-opentofu-check':'Museum OpenTofu Plan','museum-opentofu-execute':'Museum OpenTofu Apply',
  'components-install':'구성요소 설치','monitoring-execute':'모니터링 설치','monitoring-check':'모니터링 점검',
  'ansible-execute':'Ansible 실행','ansible-check':'Ansible 점검','shell-execute':'스크립트 실행','shell-check':'스크립트 점검',
  'opentofu-execute':'OpenTofu 실행','opentofu-check':'OpenTofu 점검','daybreak-security':'Daybreak 보안 검사'
 })[kind]||kind||'잠금 대기';
 let workLoading=false;
 async function loadNodeContention(){
  if(workLoading||document.hidden)return;
  if(!isAuthenticated()){contention.hidden=work.hidden=true;return}
  workLoading=true;
  try{
   const rows=await call('/api/node-work');
   const activity=rows.map(row=>`${row.host||'대상'}: ${workName(row.kind)}${row.waiting?' · 대기 '+row.waiting+'건':''}`).join(' / ');
   if(work.textContent!==activity)work.textContent=activity;
   work.hidden=!activity;
   const blocked=rows.filter(row=>row.waiting>0&&row.kind);
   const detail=blocked.map(row=>`${row.host||'대상'} · ${workName(row.kind)} 중 · ${row.waiters?.map(w=>workName(w.kind)).join(', ')||row.waiting+'건'} 대기`).join(' / ');
   const notice=detail?`작업 경합 · ${detail}`:'';
   if(contentionText.textContent!==notice)contentionText.textContent=notice;
   contention.hidden=!notice;
  }catch{contention.hidden=work.hidden=true}
  finally{workLoading=false}
 }
 let healthBusy=false;
 async function loadOperationsHealth(){if(healthBusy||document.hidden)return;healthBusy=true;try{const info=await call('/api/history/policy');warning.hidden=!info.archive_message;
 if(warningText.textContent!==(info.archive_message||''))warningText.textContent=info.archive_message||'';
 }catch{warning.hidden=true}finally{healthBusy=false}}
 const session=document.createElement('p');session.className='meta';document.getElementById('token').after(session);
 const policy=document.createElement('details');const summary=document.createElement('summary');summary.textContent='이력 보관 정책·원본 로그 보관 파일';const body=document.createElement('div');policy.append(summary,body);document.getElementById('view-history').append(policy);
 let generation=0;
 async function loadSession(){const current=++generation;try{const actor=await call('/api/session');if(current!==generation)return;canClean=actor.role==='admin';session.textContent=`${actor.label} · ${{admin:'관리자',operator:'운영자',viewer:'조회자'}[actor.role]}${actor.expires_at?' · 만료 '+new Date(actor.expires_at).toLocaleDateString('ko-KR'):''}`;}catch(error){if(current===generation){canClean=false;session.textContent='인증 정보 확인 필요'}}finally{if(current===generation)cleanup.hidden=!canClean}}
 async function loadPolicy(){try{const info=await call('/api/history/policy');body.replaceChildren();const text=document.createElement('p');text.textContent=`원본 로그: ${info.events.days}일 / 최대 ${info.events.max_events.toLocaleString()}건. 초과분은 압축 보관하며 보관 파일 사용량은 ${(info.archive_bytes/1048576).toFixed(1)} / ${(info.events.archive_limit_bytes/1048576).toFixed(1)} MiB입니다. ${info.incidents} 점검 기록 ${info.inspection_limit}건, 모니터링 실행 기록 ${info.observability_run_limit}건 유지.`;body.append(text);for(const archive of info.archives){const button=document.createElement('button');button.type='button';button.textContent=archive.name+' 다운로드';button.onclick=async()=>{button.disabled=true;try{const response=await fetch('/api/history/archives/'+encodeURIComponent(archive.name),{headers:authHeaders()});if(!response.ok)throw new Error('관리자 토큰 또는 보관 파일을 확인하세요');const url=URL.createObjectURL(await response.blob()),link=document.createElement('a');link.href=url;link.download=archive.name;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}catch(error){message(error.message,true)}finally{button.disabled=false}};body.append(button)}}catch(error){body.textContent='보관 정책 조회 실패: '+error.message}}
 window.addEventListener('history-pruned',()=>{
  if(policy.open)loadPolicy();
  loadOperationsHealth();
  if(location.hash==='#history')loadHistory();
  if(typeof refreshInFlight!=='undefined')Promise.resolve(refreshInFlight).then(()=>window.refresh());
  conversationChatReceipts.clear();
  conversationChatScopeChanged();
 });
 policy.addEventListener('toggle',()=>{if(policy.open)loadPolicy()});
 const refresh=()=>{loadSession();loadOperationsHealth();loadNodeContention()};
 setInterval(loadOperationsHealth,30000);window.addEventListener('hashchange',refresh);document.getElementById('token').addEventListener('input',refresh);refresh();
 authReady.then(loadNodeContention);
 document.addEventListener('visibilitychange',loadNodeContention);
 setInterval(loadNodeContention,2500);
})();
