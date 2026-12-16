// 정리 범위와 보호 대상은 서버의 미리보기 결과를 따른다.
(()=>{
 const get=id=>document.getElementById(id);
 const card=document.createElement('section');
 card.id='history-prune';
 card.className='settings-card storage-card';
 card.innerHTML=`
  <h3>삭제된 노드 기록 정리</h3>
  <p class="meta">등록 해제된 서버의 로그와 장애·점검·대화 기록을 함께 정리합니다. 등록 노드와 검증된 해결 지식, 감사 기록, 여러 서버가 공유하는 근거는 유지합니다.</p>
  <div class="prune-options">
   <button type="button" id="prune-refresh" class="secondary">삭제된 노드 조회</button>
   <label>최소 보관 일수<input id="history-prune-days" type="number" min="1" max="3650" required value="30"></label>
  </div>
  <label><input type="checkbox" id="prune-legacy"> 삭제 시점 미상 포함 (최근 활동 기준)</label>
  <label><input type="checkbox" id="prune-empty"> 기록이 없거나 보호된 노드 포함 (압축 파일 확인용)</label>
  <div id="prune-picker" hidden>
   <div class="prune-select"><label><input type="checkbox" id="prune-all"> 전체 선택</label><span id="prune-count" class="meta"></span></div>
   <div id="prune-nodes"></div>
  </div>
  <div class="storage-actions">
   <button type="button" id="prune-preview">정리 예상 조회</button>
   <button type="button" id="prune-bulk" class="secondary">전체 정리 미리보기</button>
  </div>
  <p id="prune-status" role="status" aria-live="polite"></p>
  <div id="prune-report" hidden>
   <p id="prune-totals"></p><p id="prune-protected" class="meta"></p>
   <details><summary>대상·보호 이유와 파일 확인</summary><div id="prune-items"></div></details>
   <p class="meta">백업에는 서버 전체 상태와 대상 파일이 포함됩니다. 민감한 정보가 있으므로 안전하게 보관하세요. 백업 다운로드 후 최종 확인 전까지 삭제하지 않습니다.</p>
   <div class="storage-actions">
    <button type="button" id="prune-export" class="secondary">내보내기 백업 생성</button>
    <button type="button" id="prune-download" class="secondary">백업 다운로드</button>
    <button type="button" id="prune-apply" class="danger">백업 후 일괄 정리</button>
   </div>
  </div>`;
 get('view-settings').append(card);
 const base='/api/settings/history/';
 const days=get('history-prune-days'),legacy=get('prune-legacy'),empty=get('prune-empty');
 const nodes=get('prune-nodes'),all=get('prune-all'),status=get('prune-status'),items=get('prune-items');
 const preview=get('prune-preview'),bulk=get('prune-bulk'),apply=get('prune-apply');
 const refresh=get('prune-refresh'),backup=get('prune-export'),download=get('prune-download');
 let plan=null,exportID='',downloaded=false,busy=false;
 const selected=()=>Array.from(nodes.querySelectorAll('input:checked'),c=>c.value);
 const hasTargets=()=>plan&&(plan.incidents||plan.tasks||plan.events||plan.inspections||plan.messages||plan.jobs||plan.files.length);
 function sync(){
  const count=selected().length,total=nodes.childElementCount;
  for(const input of card.querySelectorAll('input'))input.disabled=busy;
  get('prune-picker').hidden=!total;
  get('prune-count').textContent=total+'대 중 '+count+'대 선택';
  all.checked=total>0&&count===total;
  all.indeterminate=count>0&&count<total;
  refresh.disabled=bulk.disabled=busy;
  preview.disabled=busy||!count;
  backup.disabled=busy||!hasTargets()||!!exportID;
  download.disabled=busy||!exportID;
  apply.disabled=busy||!hasTargets();
  apply.textContent=downloaded?'선택 기록 일괄 정리':'백업 후 일괄 정리';
 }
 function invalidate(){
  plan=null;exportID='';downloaded=false;
  get('prune-report').hidden=true;
  for(const mark of nodes.querySelectorAll('small'))mark.remove();
  items.replaceChildren();
  status.textContent='';
  sync();
 }
 async function run(action){
  if(busy)return;
  busy=true;sync();status.textContent='처리 중입니다. 원본 로그가 많으면 시간이 걸릴 수 있습니다.';
  try{await action()}catch(error){
   invalidate();
   status.textContent='작업 실패 · '+error.message;
  }finally{busy=false;sync()}
 }
 async function list(){
  nodes.replaceChildren();
  const rows=await call(base+'nodes'+(empty.checked?'?include_empty=true':''));
  for(const n of rows){
   const label=document.createElement('label'),box=document.createElement('input'),text=document.createElement('span');
   box.type='checkbox';box.value=n.host;
   const removed=n.removed_at&&!n.removed_at.startsWith('0001')?new Date(n.removed_at).toLocaleDateString('ko-KR')+' 삭제':'삭제 시점 미상';
   text.textContent=n.host+' · '+removed+' · 기록 '+n.records+'건'+(n.verified?' (검증 지식 '+n.verified+'건 보존)':'');
   label.append(box,text);nodes.append(label);
  }
  return rows.length;
 }
 async function reload(){
  invalidate();
  status.textContent=await list()?'정리할 노드를 선택하세요.':'표시할 삭제 노드 기록이 없습니다.';
 }
 async function inspect(){
  if(!days.reportValidity())return;
  invalidate();
  const options={hosts:selected(),before:new Date(Date.now()-Number(days.value)*86400000-1000).toISOString(),include_unknown:legacy.checked};
  status.textContent='보관 기간과 보호 대상을 확인하고 있습니다.';
  plan=await call(base+'preview','POST',{options});
  const p=plan;
  get('prune-totals').textContent=`선택 ${p.nodes.length}대 · 장애 ${p.incidents}건 · 작업 ${p.tasks}건 · 이벤트 ${p.events}건 · 점검 ${p.inspections}건 · 메시지 ${p.messages}건 · 분석 ${p.jobs}건 · 보관 파일 ${p.files.length}개 · 약 ${(p.bytes/1048576).toFixed(2)} MiB`;
  get('prune-protected').textContent='보호된 장애 '+p.protected+'건. '+p.archive_notice;
  function line(text){const row=document.createElement('p');row.textContent=text;items.append(row)}
  const protectedByHost=new Map(p.nodes.filter(n=>n.reason).map(n=>[n.host,n.reason]));
  for(const box of nodes.querySelectorAll('input:checked')){
   const reason=protectedByHost.get(box.value);
   if(!reason)continue;
   const mark=document.createElement('small');mark.textContent=reason;
   box.nextElementSibling.append(mark);
  }
  for(const n of p.nodes)line(n.host+(n.reason?' · '+n.reason:''));
  for(const i of p.items)line(i.host+' · '+i.id+' · '+(i.protected?'보호 · '+i.reason:'정리 대상'));
  for(const f of p.files)line(f.name+' · '+f.bytes+' B');
  get('prune-report').hidden=false;
  status.textContent=hasTargets()?'미리보기 완료 · 아직 삭제하지 않았습니다.':'정리할 기록이 없습니다. 보관 기간과 보호 이유를 확인하세요.';
 }
 const request=()=>({options:plan.options,token:plan.token});
 async function save(){
  const r=await call(base+'export','POST',request());
  exportID=r.export_id;status.textContent=r.message;
 }
 async function getFile(){
  const res=await fetch(base+'export/'+encodeURIComponent(exportID),{headers:authHeaders(),credentials:'same-origin'});
  if(!res.ok)throw Error(await res.text());
  if(!res.headers.get('content-type')?.includes('application/gzip'))throw Error('백업 파일 형식을 확인하지 못했습니다.');
  const file=await res.blob();
  if(!file.size)throw Error('백업 파일이 비어 있습니다.');
  const a=document.createElement('a');
  a.href=URL.createObjectURL(file);a.download=exportID+'.tar.gz';a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),60000);
  downloaded=true;
  status.textContent='백업 다운로드를 요청했습니다. 파일 보관을 확인하세요.';
 }
 async function remove(){
  if(!exportID)await save();
  if(!downloaded)await getFile();
  if(!confirm('백업 파일 '+exportID+'.tar.gz을 안전하게 보관했습니까?\n'+get('prune-totals').textContent+'\n보호 대상을 제외한 위 기록을 영구 삭제합니다.')){
   status.textContent='정리를 취소했습니다. 삭제된 기록이 없습니다.';return;
  }
  const r=await call(base+'apply','POST',{...request(),export_id:exportID});
  const result='정리 적용 완료 · 장애 '+r.incidents+'건 · 이벤트 '+plan.events+'건 · 점검 '+plan.inspections+'건 · 보관 파일 '+(r.warnings?.length?'일부 확인 필요':r.files+'개')+' · 보호된 장애 '+plan.protected+'건 · 백업 '+exportID;
  empty.checked=false;invalidate();nodes.replaceChildren();
  window.dispatchEvent(new Event('history-pruned'));
  status.textContent=result;
  if(r.warnings?.length)status.textContent+=' · 일부 파일 정리 실패 · '+r.warnings.join(' / ');
  try{const remaining=await list();status.textContent+=' · 현재 목록 '+remaining+'대'}
  catch{status.textContent+=' · 목록 갱신 실패. 삭제된 노드를 다시 조회하세요.'}
 }
 refresh.onclick=empty.onchange=()=>run(reload);
 nodes.onchange=days.oninput=legacy.onchange=invalidate;
 all.onchange=()=>{for(const box of nodes.querySelectorAll('input'))box.checked=all.checked;invalidate()};
 preview.onclick=()=>run(inspect);
 bulk.onclick=()=>run(async()=>{
  if(!days.reportValidity())return;
  if(!nodes.childElementCount)await reload();
  if(!nodes.childElementCount)return;
  all.checked=true;all.onchange();await inspect();
 });
 backup.onclick=()=>run(save);
 download.onclick=()=>run(getFile);
 apply.onclick=()=>run(remove);
 const link=document.createElement('a');
 link.href='#settings';link.className='settings-link';link.textContent='삭제된 노드 기록 일괄 정리';
 link.onclick=()=>setTimeout(()=>{refresh.focus({preventScroll:true});card.scrollIntoView({block:'start'})},100);
 get('history-refresh').closest('.section-heading').after(link);
 get('token').addEventListener('input',()=>{nodes.replaceChildren();invalidate()});
 sync();
})();
