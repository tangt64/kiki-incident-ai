/* 등록 노드·Museum 버전·템플릿·승인 작업 UI. 노드/SSH 설정 변경 API는 호출하지 않는다. */
(()=>{
 const $=id=>document.getElementById(id),base='/api/museum',routes=['inventories','museum','job-templates','automation-jobs'];let info={inventories:[],assets:[],templates:[],jobs:[],nodes:[]},role='',busy=false,inv=null,asset=null,version=null,files=[],filePath='',template=null,preview=null,job=null,drafts=[];
 const writable=()=>['admin','operator'].includes(role),admin=()=>role==='admin',json=v=>JSON.stringify(v,null,2),parse=id=>JSON.parse($(id).value||'{}'),eng=e=>({ansible:'Ansible Playbook / Role',opentofu:'OpenTofu 구성 / Module',shell:'Shell 스크립트'})[e]||e;
 const node=(tag,value)=>{const n=document.createElement(tag);n.textContent=value;return n};
 const statusName=s=>({pending_approval:'관리자 승인 대기',approved:'승인됨 · 실제 점검 전',checking:'격리 워커 점검 중',checked:'점검 완료 · 실행 전',executing:'실행 중',succeeded:'종료 코드 0 · 결과 검증 별도',check_failed:'사전 점검 실패',failed:'실행 실패',interrupted:'중단 · 원격 결과 확인 필요',result_pending:'결과 저장 재시도 · 원격 상태 확인 필요'})[s]||s;
 const dirtyAsset=()=>version&&(version.entry!==$('ma-edit-entry').value||currentFiles.some((file,i)=>file.content!==version.files[i]?.content));
 const discardEdits=()=>!dirtyAsset()||confirm('저장하지 않은 편집 내용을 버릴까요?');
 const currentApproval=(at)=>Boolean(at&&Date.now()-Date.parse(at)<15*60*1000);
 const planAvailable=()=>Boolean(job?.plan_sha256&&Date.parse(job.plan_expires_at)>Date.now());
 function controls(){
  for(const prefix of ['mi','ma','mt'])for(const e of document.querySelectorAll(`[id^="${prefix}-"]`))if(e.matches('input,select,textarea'))e.disabled=busy||!(prefix==='mi'?admin():writable());
  for(const e of $('mi-nodes').querySelectorAll('input'))e.disabled=busy||!admin();
  for(const id of ['mi-save','mi-new'])$(id).disabled=busy||!admin();$('mi-preview').disabled=$('mi-export').disabled=busy||!inv;
  for(const id of ['ma-import-file','ma-import-draft','ma-save-version'])$(id).disabled=busy||!writable()||(id==='ma-save-version'?!asset:!!dirtyAsset());
  $('ma-version').disabled=$('ma-file').disabled=busy||!asset;$('ma-code').readOnly=busy||!writable();$('ma-code').disabled=busy||!asset;
  const dirty=dirtyAsset();
  $('ma-dirty').textContent=dirty?'미저장 변경이 있습니다. 새 버전으로 저장한 뒤 게시하거나 내려받으세요.':'';
  $('ma-publish').disabled=busy||!admin()||!version||version.published||version.report.status==='invalid'||!!dirty;
  $('ma-download').disabled=busy||!version||!!dirty;$('ma-archive').disabled=busy||!admin()||!asset||!!dirty;
  $('mt-save').disabled=$('mt-new').disabled=busy||!writable();$('mt-preview').disabled=busy||!template;$('mt-create-job').disabled=busy||!writable()||!preview;
  for(const id of ['mi-refresh','ma-refresh','mt-refresh','mj-refresh'])$(id).disabled=busy;
  for(const list of ['mi-list','ma-list','mt-list','mj-list'])for(const b of $(list).querySelectorAll('button'))b.disabled=busy;
  const j=job?.job,stale=job?.stale,enabled=job?.execution_enabled;
  $('mj-follow-label').hidden=!admin()||!j?.proposed_policy||j.status!=='pending_approval';
  $('mj-follow').disabled=busy||!$('mj-consent').checked||$('mj-follow-label').hidden;
  $('mj-consent').disabled=busy||!admin()||!j||j.status!=='pending_approval'||stale;
  $('mj-approve').disabled=busy||!admin()||!j||j.status!=='pending_approval'||stale||!$('mj-consent').checked;
  const tofu=j?.snapshot.asset.engine==='opentofu', plan=tofu&&planAvailable();
  $('mj-consent-label').textContent=tofu?'코드·변수를 검토했고 OpenTofu Plan 생성을 승인합니다.':'코드·대상·변수를 검토했고 이 작업의 점검과 실행을 승인합니다.';
  $('mj-approve').textContent=tofu?'관리자 Plan 생성 승인':'관리자 승인';
  $('mj-execute').textContent=tofu?'승인한 Plan 적용':'점검 완료 작업 실행';
  $('mj-check-note').textContent=tofu
   ?'점검으로 생성한 Plan을 검토한 뒤 관리자 적용 승인을 받으세요.'
   :j?.snapshot.asset.engine==='ansible'
    ?'Ansible 점검 모드에서는 Playbook 설정에 따라 명령이 실행될 수 있습니다.'
    :'Shell 점검은 스크립트 구문과 접속을 확인합니다.';
  $('mj-check').disabled=busy||!writable()||!enabled||!j||!['approved','check_failed'].includes(j.status)||stale||!currentApproval(j.approved_at);
  $('mj-plan-consent').disabled=busy||!admin()||!plan||j?.status!=='checked'||stale;
  $('mj-approve-plan').disabled=$('mj-plan-consent').disabled||!$('mj-plan-consent').checked;
  const canApply=plan&&j.approved_plan_hash===job.plan_sha256&&currentApproval(j.plan_approved_at);
  $('mj-execute').disabled=busy||!writable()||!enabled||!j||j.status!=='checked'||stale||(tofu?!canApply:!currentApproval(j.approved_at));
  $('mj-incident-actions').hidden=!j?.incident_id;
 $('mj-verify').disabled=busy||!writable()||!!stale||!!job?.verified_at||!['succeeded','failed','interrupted','result_pending'].includes(j?.status);
  $('mj-cancel').disabled=busy||!writable()||!j||!['checking','executing'].includes(j.status);$('mj-remove').disabled=busy||!admin()||!j||['checking','executing','result_pending'].includes(j.status);
 }
 async function act(status,fn){if(busy)return;busy=true;controls();try{await fn()}catch(e){$(status).textContent='처리 실패: '+e.message}finally{busy=false;controls()}}
 async function download(url,name){const r=await fetch(url,{headers:authHeaders(),credentials:'same-origin'});if(!r.ok)throw Error(await r.text());const a=document.createElement('a');a.href=URL.createObjectURL(await r.blob());a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),1000)}
 function button(list,label,fn){const b=node('button',label);b.type='button';b.onclick=fn;$(list).append(b);return b}
 const jobLabel=j=>`${j.waiting_targets?.length?'⏳ 작업 경합 · 대기':j.verified_at?'복구 검증 완료':statusName(j.status)} · ${eng(j.engine)} · ${new Date(j.created_at).toLocaleString('ko-KR')}`;
 function choose(id,options,value=''){const n=$(id);n.replaceChildren();for(const [v,label]of options){const o=node('option',label);o.value=v;n.append(o)}if([...n.options].some(o=>o.value===value))n.value=value}
 async function load(){await authReady;const values=await Promise.all([call(base),call('/api/session')]);info=values[0];role=values[1].role;renderLists();controls();window.dispatchEvent(new CustomEvent('museum:inventories',{detail:{inventories:info.inventories||[],role}}))}
 function renderLists(){
  for(const id of ['mi-list','ma-list','mt-list','mj-list'])$(id).replaceChildren();
  for(const v of info.inventories||[])button('mi-list',`${v.name} · 개정 ${v.revision} · ${v.node_ids.length}대`,()=>{inv=v;fillInventory()});
  const q=$('ma-search').value.toLocaleLowerCase();for(const a of info.assets||[])if((a.name+' '+a.engine).toLocaleLowerCase().includes(q))button('ma-list',`${a.name} · ${eng(a.engine)} · ${a.versions.length}버전${a.archived?' · 보관 중':''}`,()=>{if(discardEdits())return act('ma-status',()=>showAsset(a.id))});
  for(const t of info.templates||[])button('mt-list',`${t.name} · 자산 v${t.asset_version} · ${t.workspace}`,()=>{template=t;preview=null;fillTemplate()});
  for(const j of info.jobs||[])button('mj-list',jobLabel(j),()=>act('mj-status',()=>showJob(j.id))).dataset.jobId=j.id;
  for(const id of ['mi-list','ma-list','mt-list','mj-list'])if(!$(id).children.length)$(id).textContent='등록된 항목이 없습니다.';
  const assetValue=$('mt-asset').value,inventoryValue=$('mt-inventory').value,opts=[];for(const a of info.assets||[])if(!a.archived)for(const v of a.versions)if(v.published)opts.push([a.id+':'+v.number,`${a.name} · ${eng(a.engine)} · v${v.number}`]);choose('mt-asset',opts,assetValue);choose('mt-inventory',[['','선택 안 함 (OpenTofu만 가능)'],...(info.inventories||[]).map(v=>[v.id,v.name])],inventoryValue);
  renderNodes();$('mj-runtime').textContent=info.execution_enabled?`격리 워커 실행 활성화${info.local_test?' · 루프백 로컬 시험 모드':''} · 이미지 ${info.runner_image||'미설정'}`:'실제 실행은 비활성입니다. 자산·인벤토리·템플릿 관리와 승인 범위 검토는 사용할 수 있습니다.';
 }
 function renderNodes(){const selected=new Set(inv?.node_ids||[...$('mi-nodes').querySelectorAll('input:checked')].map(e=>e.value));$('mi-nodes').replaceChildren();for(const n of (info.nodes||[]).filter(n=>n.registered)){const label=document.createElement('label'),c=document.createElement('input');c.type='checkbox';c.value=n.node_id;c.checked=selected.has(n.node_id);c.disabled=busy||!admin();label.append(c,node('span',`${n.host} · ${n.address||'주소 미등록'} · ${n.node_id}`));$('mi-nodes').append(label);selected.delete(n.node_id)}for(const id of selected)$('mi-nodes').append(node('p','삭제·미등록 노드: '+id+' · 저장할 때 제외됩니다.'));if(!$('mi-nodes').children.length)$('mi-nodes').textContent='등록 노드가 없습니다. 노드 등록은 기존 노드 메뉴에서 관리합니다.'}
 function fillInventory(){ $('mi-name').value=inv?.name||'';$('mi-groups').value=json(inv?.groups||[]);$('mi-vars').value=json(inv?.vars||{});$('mi-hostvars').value=json(inv?.host_vars||{});$('mi-heading').textContent=inv?'인벤토리 수정 · 개정 '+inv.revision:'인벤토리 만들기';$('mi-nodes').replaceChildren();renderNodes();controls()}
 $('mi-new').onclick=()=>{inv=null;fillInventory()};$('mi-form').onsubmit=e=>{e.preventDefault();act('mi-status',async()=>{const body={name:$('mi-name').value,node_ids:[...$('mi-nodes').querySelectorAll('input:checked')].map(e=>e.value),groups:parse('mi-groups'),vars:parse('mi-vars'),host_vars:parse('mi-hostvars'),revision:inv?.revision||0};inv=await call(base+'/inventories'+(inv?'/'+inv.id:''),inv?'PUT':'POST',body);await load();fillInventory();$('mi-status').textContent='인벤토리를 저장했습니다. 기존 노드·SSH 설정은 변경하지 않았습니다.'})};
 $('mi-preview').onclick=()=>act('mi-status',async()=>{$('mi-output').textContent=json(await call(base+'/inventories/'+inv.id+'/preview'));$('mi-status').textContent='현재 등록 노드 기준의 최종 대상입니다. 암호·개인 키는 포함하지 않습니다.'});$('mi-export').onclick=()=>act('mi-status',()=>download(base+'/inventories/'+inv.id+'/export','inventory.json'));
 let selectedAssetID='',currentFiles=[];
 async function showAsset(id){asset=await call(base+'/assets/'+id);selectedAssetID=id;choose('ma-version',asset.versions.map(v=>[String(v.number),`v${v.number} · ${v.published?'게시됨':'검토 전'} · ${v.sha256.slice(0,12)}`]),String(asset.versions.at(-1).number));showVersion()}
 function showVersion(){version=asset.versions.find(v=>v.number===Number($('ma-version').value));currentFiles=version.files.map(f=>({...f}));choose('ma-file',currentFiles.map(f=>[f.path,f.path]));filePath=$('ma-file').value;$('ma-code').value=currentFiles.find(f=>f.path===filePath)?.content||'';$('ma-edit-entry').value=version.entry;$('ma-title').textContent=asset.name+' · '+eng(asset.engine);$('ma-meta').textContent=`v${version.number} · ${version.published?'게시됨':'검토 전'} · ${version.source} · ${asset.archived?'보관 중':'활성'}`;$('ma-report').textContent=json(version.report);$('ma-archive').textContent=asset.archived?'보관 해제 · 다시 사용':'보관 처리 · 실행 중지';$('ma-detail').hidden=false;controls()}
 $('ma-version').onchange=()=>{if(discardEdits())showVersion();else $('ma-version').value=String(version.number)};
 $('ma-file').onchange=()=>{filePath=$('ma-file').value;$('ma-code').value=currentFiles.find(f=>f.path===filePath)?.content||''};
 $('ma-code').oninput=()=>{const f=currentFiles.find(f=>f.path===filePath);if(f)f.content=$('ma-code').value;controls()};
 $('ma-edit-entry').oninput=controls;
 $('ma-engine').onchange=()=>{$('ma-entry').value=({ansible:'site.yml',opentofu:'main.tf',shell:'script.sh'})[$('ma-engine').value]};$('ma-upload').onchange=()=>{const f=$('ma-upload').files[0];if(f&&!f.name.toLowerCase().endsWith('.zip'))$('ma-entry').value=f.name};
 $('ma-import').onsubmit=e=>{e.preventDefault();act('ma-status',async()=>{const file=$('ma-upload').files[0];if(!file)throw Error('가져올 파일을 선택하세요.');const form=new FormData();form.set('file',file);for(const k of ['name','description','engine','entry'])form.set(k,$('ma-'+k).value);const r=await fetch(base+'/assets/import',{method:'POST',headers:authHeaders(),credentials:'same-origin',body:form});if(!r.ok)throw Error(await r.text());const a=await r.json();await load();await showAsset(a.id);$('ma-status').textContent='가져오기 완료 · 검사 결과를 확인하고 게시하세요.'})};
 $('ma-import-draft').onclick=()=>act('ma-status',async()=>{if(!$('ma-draft').value)throw Error('생성 초안을 선택하세요.');const a=await call(base+'/assets','POST',{name:$('ma-name').value,description:$('ma-description').value,draft_id:$('ma-draft').value,entry:$('ma-entry').value});await load();await showAsset(a.id);$('ma-status').textContent='생성 초안을 새 Museum 자산으로 가져왔습니다.'});
 $('ma-save-version').onclick=()=>act('ma-status',async()=>{await call(base+'/assets/'+asset.id,'PUT',{name:asset.name,description:asset.description,engine:asset.engine,entry:$('ma-edit-entry').value,files:currentFiles,expected_version:asset.versions.length});await load();await showAsset(selectedAssetID);$('ma-status').textContent='기존 버전은 유지하고 새 버전을 저장했습니다.'});
 $('ma-publish').onclick=()=>act('ma-status',async()=>{await call(base+'/assets/'+asset.id+'/publish','POST',{version:version.number,sha256:version.sha256});await load();await showAsset(selectedAssetID);$('ma-status').textContent='검토한 버전을 게시했습니다. 실제 실행 승인은 작업별로 별도입니다.'});
 $('ma-download').onclick=()=>act('ma-status',()=>download(base+'/assets/'+asset.id+'/download?version='+version.number,'museum-asset.zip'));
 $('ma-archive').onclick=()=>act('ma-status',async()=>{await call(base+'/assets/'+asset.id+'/archive','POST',{archived:!asset.archived});await load();await showAsset(selectedAssetID);$('ma-status').textContent='보관 상태를 변경했습니다. 보관 중인 자산은 실행할 수 없습니다.'});
 $('ma-search').oninput=()=>{renderLists();controls()};$('ma-draft').onchange=()=>{const d=drafts.find(d=>d.id===$('ma-draft').value);if(!d)return;$('ma-engine').value=d.engine==='terraform'?'opentofu':d.engine;$('ma-entry').value=d.mode==='project'&&d.engine==='ansible'?'site.yml':({ansible:'playbook.yml',terraform:'main.tf',shell:'script.sh'})[d.engine];if(!$('ma-name').value)$('ma-name').value=d.prompt.slice(0,80)};
 function fillTemplate(){ $('mt-name').value=template?.name||'';$('mt-asset').value=template?template.asset_id+':'+template.asset_version:$('mt-asset').options[0]?.value||'';$('mt-inventory').value=template?.inventory_id||'';$('mt-vars').value=json(template?.vars||{});$('mt-workspace').value=template?.workspace||'default';$('mt-recovery-unit').value=template?.recovery_unit||'';$('mt-output').textContent='';preview=null;controls()}
 $('mt-new').onclick=()=>{template=null;fillTemplate()};$('mt-form').onsubmit=e=>{e.preventDefault();act('mt-status',async()=>{const [assetID,revision]=$('mt-asset').value.split(':');template=await call(base+'/templates'+(template?'/'+template.id:''),template?'PUT':'POST',{name:$('mt-name').value,asset_id:assetID,asset_version:Number(revision),inventory_id:$('mt-inventory').value,vars:parse('mt-vars'),workspace:$('mt-workspace').value,recovery_unit:$('mt-recovery-unit').value.trim(),revision:template?.revision||0});await load();fillTemplate();$('mt-status').textContent='템플릿을 저장했습니다. 최종 내용을 미리 확인하세요.'})};
 $('mt-preview').onclick=()=>act('mt-status',async()=>{preview=await call(base+'/templates/'+template.id+'/preview');$('mt-output').textContent=json(preview);$('mt-status').textContent='이 코드·대상·변수 스냅샷으로 작업을 만들 수 있습니다.'});
 $('mt-create-job').onclick=()=>act('mt-status',async()=>{const j=await call(base+'/templates/'+template.id+'/jobs','POST',{fingerprint:preview.fingerprint});await load();location.hash='#automation-jobs';await showJob(j.id);$('mj-status').textContent='작업을 만들었습니다. 관리자 승인 후 실제 점검을 진행하세요.'});
 async function showJob(id){const next=await call(base+'/jobs/'+id);if(job?.job.id!==id){$('mj-consent').checked=false;$('mj-follow').checked=false;$('mj-plan-consent').checked=false}
 if(job?.job.id!==next.job.id)$('mj-verified-status').textContent='';
 if(job?.plan_sha256!==next.plan_sha256)$('mj-plan-consent').checked=false;job=next;if(next.verified_at)$('mj-verified-status').textContent='복구 검증 완료 · '+new Date(next.verified_at).toLocaleString('ko-KR');const j=job.job,verified=job.verified_at;const label=verified?'복구 검증 완료':statusName(j.status);$('mj-detail').hidden=false;$('mj-title').textContent=j.snapshot.template.name+' · '+label;$('mj-meta').textContent=`${j.id} · ${eng(j.snapshot.asset.engine)} · 자산 v${j.snapshot.version.number} · ${j.snapshot.targets.length}대 · 승인 ${j.approved_by||'없음'}`;$('mj-stale').textContent=job.stale?'코드·노드·인벤토리·SSH·변수 또는 실행 범위가 변경됐습니다. 새 작업을 만드세요.':'';$('mj-snapshot').textContent=json(j.snapshot);
 const lockNotice=$('mj-lock-status'),waiting=job.waiting_targets||[];
 lockNotice.hidden=!waiting.length;
 if(waiting.length)$('mj-title').textContent=j.snapshot.template.name+' · 잠금 대기';
 const lockText=waiting.length?'⏳ 작업 경합 · '+waiting.join(', ')+'의 잠금이 풀릴 때까지 대기 중':'';
 if(lockNotice.textContent!==lockText)lockNotice.textContent=lockText;
 $('mj-recovery-observations').textContent=j.incident_id?[
  j.incident_unit,
  j.recovery_before?`실행 전 ${j.recovery_before.state} · ${new Date(j.recovery_before.at).toLocaleString('ko-KR')}`:'실행 전 상태 기록 없음',
  j.recovery_after?`실행 직후 ${j.recovery_after.state} · ${new Date(j.recovery_after.at).toLocaleString('ko-KR')}`:'실행 직후 상태 기록 없음'
 ].join(' · '):'';renderPlan(j);$('mj-output').textContent=j.output||'실행 출력이 없습니다.';const summary=(info.jobs||[]).find(x=>x.id===id);if(summary){summary.status=j.status;summary.verified_at=verified;summary.waiting_targets=waiting;const item=[...$('mj-list').querySelectorAll('button')].find(b=>b.dataset.jobId===id);if(item)item.textContent=jobLabel(summary)}if(['succeeded','failed','check_failed','interrupted','result_pending'].includes(j.status))$('mj-status').textContent=label;controls()}
 function renderPlan(j) {
  $('mj-plan-review').hidden=!job.plan_sha256;
  if(!job.plan_sha256)return;
  const labels={create:'생성',update:'수정',delete:'삭제',read:'조회','no-op':'변경 없음','delete,create':'교체','create,delete':'교체'};
  const changes=j.plan_changes||[];
  const actionable=changes.filter(change=>change.actions.join(',')!=='no-op');
  $('mj-plan').textContent=actionable.map(change=>{
   const action=change.actions.join(',');
   return (labels[action]||action)+' · '+change.address;
  }).join('\n')||'예정된 리소스 변경이 없습니다.';
  const deadline=new Date(job.plan_expires_at).toLocaleString('ko-KR');
  const approved=j.plan_approved_by?' · 적용 승인 '+j.plan_approved_by+' ('+new Date(j.plan_approved_at).toLocaleString('ko-KR')+')':' · 관리자 적용 승인 필요';
  $('mj-plan-meta').textContent='Plan '+job.plan_sha256+' · 검토 기한 '+deadline+approved;
 }
 $('mj-plan-consent').onchange=controls;
 $('mj-approve-plan').onclick=()=>act('mj-status',async()=>{
  await call(base+'/jobs/'+job.job.id+'/approve-plan','POST',{fingerprint:job.job.fingerprint,plan_sha256:job.plan_sha256});
  $('mj-plan-consent').checked=false;
  await showJob(job.job.id);
  $('mj-status').textContent='현재 Plan의 적용을 승인했습니다. 15분 동안 유효합니다.';
 });
 $('mj-consent').onchange=controls;$('mj-approve').onclick=()=>{const follow=!$('mj-follow').disabled&&$('mj-follow').checked;if(follow&&!confirm('사전 점검이 통과하면 실제 변경과 재검증까지 자동 진행합니다. 승인할까요?'))return;return act('mj-status',async()=>{await call(base+'/jobs/'+job.job.id+'/approve','POST',{fingerprint:job.job.fingerprint,auto_continue:follow});await showJob(job.job.id);$('mj-status').textContent='현재 인증된 관리자로 승인했습니다. 15분 이내 동일 범위만 유효합니다.'})};
 for(const mode of ['check','execute'])$('mj-'+mode).onclick=()=>act('mj-status',async()=>{if(mode==='execute'&&!confirm('승인한 코드로 실제 변경을 수행할까요? 결과 검증은 별도입니다.'))return;const j=await call(base+'/jobs/'+job.job.id+'/'+mode,'POST',{fingerprint:job.job.fingerprint});await showJob(j.id);$('mj-status').textContent=mode==='check'?'격리 워커 사전 점검을 시작했습니다.':'실행을 시작했습니다. 종료 결과와 실제 상태를 확인하세요.'});
 $('mj-cancel').onclick=()=>act('mj-status',async()=>{await call(base+'/jobs/'+job.job.id+'/cancel','POST',{});$('mj-status').textContent='중단을 요청했습니다. 컨테이너 종료·원격 결과를 확인해야 합니다.'});
 $('mj-incident-link').onclick=()=>{if(job?.job.incident_id)window.dispatchEvent(new CustomEvent('focus-incident',{detail:job.job.incident_id}))};
 $('mj-verify').onclick=()=>act('mj-verified-status',async()=>{
  $('mj-verified-status').textContent='SSH와 서비스 상태를 확인하는 중…';
  const v=await call(base+'/jobs/'+job.job.id+'/verify','POST',{});
  if(v.linked)await showJob(job.job.id);
  $('mj-verified-status').textContent=(v.linked?'복구 확인 · Incident와 검증된 RAG 지식에 기록했습니다.':v.verification.recovered?'정상 상태 관측 · 실행 전후 근거를 확인하지 못해 지식 등록 보류':'복구 미확인')+' · '+v.verification.state;
  $('mj-output').textContent=v.verification.details;if(v.linked)job.verified_at=v.verification.at;
 });
 window.addEventListener('museum:show-job',async event=>{
  location.hash='#automation-jobs';
  try{await load();await showJob(event.detail)}catch(error){$('mj-status').textContent=error.message}
 });
 $('mj-remove').onclick=()=>act('mj-status',async()=>{if(!confirm('이 작업을 감사 이력으로 옮길까요? 실행을 다시 시작하려면 새 작업이 필요합니다.'))return;await call(base+'/jobs/'+job.job.id,'DELETE');job=null;$('mj-detail').hidden=true;await load();if($('mj-archive').open)await loadArchive(true);$('mj-status').textContent='작업을 감사 이력으로 보관했습니다.'});
 async function refresh(){const route=location.hash.slice(1);if(!routes.includes(route)||busy)return;const status=({inventories:'mi',museum:'ma','job-templates':'mt','automation-jobs':'mj'})[route]+'-status';await act(status,async()=>{await load();if(route==='museum'){drafts=await call('/api/automation-code');choose('ma-draft',[['','선택하세요'],...drafts.map(d=>[d.id,`${d.engine} · ${d.prompt.slice(0,80)}`])]);const requested=new URLSearchParams(location.search).get('museum_asset');
 if(requested&&!dirtyAsset()&&info.assets.some(item=>item.id===requested)){
  await showAsset(requested);
  const url=new URL(location.href);url.searchParams.delete('museum_asset');history.replaceState(history.state,'',url);
 }else if(asset&&!dirtyAsset()){await showAsset(asset.id)}}if(route==='automation-jobs'&&job)await showJob(job.job.id);$(status).textContent='현재 등록 정보를 불러왔습니다.'})}
 let archiveCursor='', archiveBusy=false;
 async function loadArchive(reset) {
  if(archiveBusy)return;
  archiveBusy=true;
  $('mj-archive-more').disabled=true;
  try{
   const before=reset?'':archiveCursor;
   const result=await call(base+'/history?limit=25&before='+encodeURIComponent(before));
   const list=$('mj-archive-list');
   if(reset)list.replaceChildren();
   for(const entry of result.jobs){
    const extra=entry.plan_approved_by?' · 적용 승인 '+entry.plan_approved_by:'';
    const time=new Date(entry.updated_at).toLocaleString('ko-KR');
    list.append(node('li',entry.template+' · '+statusName(entry.status)+' · '+time+' · '+entry.id+' · 승인 '+(entry.approved_by||'없음')+extra));
   }
   if(reset&&!result.jobs.length)list.append(node('li','보관된 기록이 없습니다.'));
   archiveCursor=result.next_before;
   $('mj-archive-more').hidden=!archiveCursor;
  }catch(e){$('mj-status').textContent='감사 이력 조회 실패: '+e.message}
  finally{archiveBusy=false;$('mj-archive-more').disabled=false}
 }
 $('mj-archive').ontoggle=()=>{if($('mj-archive').open)void loadArchive(true)};
 $('mj-archive-more').onclick=()=>loadArchive(false);
 for(const id of ['mi-refresh','mt-refresh','mj-refresh'])$(id).onclick=refresh;
 $('ma-refresh').onclick=()=>{if(!discardEdits())return;if(dirtyAsset())showVersion();return refresh()};
 window.addEventListener('beforeunload',event=>{if(dirtyAsset()){event.preventDefault();event.returnValue=''}});window.addEventListener('hashchange',refresh);setInterval(()=>{if(location.hash==='#automation-jobs'&&job&&['checking','executing','result_pending'].includes(job.job.status)&&!busy)void showJob(job.job.id).catch(e=>$('mj-status').textContent=e.message)},2000);controls();void refresh();
})();
