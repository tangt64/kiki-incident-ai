/* 단일 파일과 다중 파일 프로젝트를 위한 실행 없는 초안 편집기. */
(()=>{
 const $=id=>document.getElementById('codegen-'+id),base='/api/automation-code';let selected=null,busy=false,canWrite=false,sequence=0,files=[],activePath='';
 const name=e=>({ansible:'Ansible Playbook',terraform:'Terraform 구성',shell:'Shell 스크립트'})[e];
 const text=(tag,value)=>{const n=document.createElement(tag);n.textContent=value;return n};
 const project=()=>selected?.mode==='project';
 const normalized=v=>JSON.stringify([...v].sort((a,b)=>a.path.localeCompare(b.path)).map(f=>({path:f.path,content:f.content})));
 const dirty=()=>selected&&(project()?normalized(files)!==normalized(selected.files||[]):$('code').value!==selected.code);
 function controls(){
  for(const n of $('form').querySelectorAll('input,textarea,select,button'))n.disabled=busy||!canWrite;
  $('project-option').disabled=$('engine').value==='shell';if($('engine').value==='shell'&&$('mode').value==='project')$('mode').value='single';
  $('code').readOnly=busy||!canWrite;$('refresh').disabled=busy;$('validate').disabled=busy||!canWrite||!selected;
  $('download').disabled=$('bundle').disabled=busy||!selected||!!dirty();
  for(const b of $('list').querySelectorAll('button'))b.disabled=busy;
  for(const b of $('tree').querySelectorAll('button'))b.disabled=busy;
  for(const id of ['new-path','add-file','rename-file','delete-file'])$(id).disabled=busy||!canWrite||!project();
  $('dirty').textContent=dirty()?'미저장 변경이 있습니다. 아래 결과는 이전 저장본의 검사입니다. 전체 검사·저장 후 다운로드하세요.':'';
  $('report').dataset.stale=dirty()?'true':'false';$('validate').textContent=project()?'전체 파일·참조 검사·저장':'구문 검사·저장';$('bundle').textContent=project()?'프로젝트 ZIP 다운로드':'코드·검사 보고서 ZIP';$('download').textContent=project()?'선택 파일 다운로드':'코드 다운로드';
 }
 function setFile(p){const f=files.find(f=>f.path===p);if(!f)return;activePath=p;$('code').value=f.content;$('file-name').textContent=p;renderTree();controls()}
 function renderTree(){
  $('tree').replaceChildren();const root={dirs:new Map(),files:[]};
  for(const f of [...files].sort((a,b)=>a.path.localeCompare(b.path))){const parts=f.path.split('/');let n=root;for(const part of parts.slice(0,-1)){if(!n.dirs.has(part))n.dirs.set(part,{dirs:new Map(),files:[]});n=n.dirs.get(part)}n.files.push(f)}
  function walk(n){const ul=document.createElement('ul');for(const [folder,child]of n.dirs){const li=document.createElement('li'),details=document.createElement('details');details.open=true;details.append(text('summary',folder+'/'),walk(child));li.append(details);ul.append(li)}for(const f of n.files){const li=document.createElement('li'),b=document.createElement('button');b.type='button';b.textContent=f.path.split('/').at(-1);b.title=f.path;b.dataset.path=f.path;b.setAttribute('aria-current',String(f.path===activePath));const saved=selected?.files?.find(x=>x.path===f.path);if(!saved||saved.content!==f.content)b.textContent+=' · 미저장';b.onclick=()=>setFile(f.path);li.append(b);ul.append(li)}return ul}
  $('tree').append(walk(root));$('file-count').textContent=files.length+'개 파일';
 }
 function renderReport(v){
  $('report').replaceChildren(text('h4','저장본 검사 결과'));
  for(const c of v.report.checks){const row=text('p',`${{passed:'통과',failed:'실패',warning:'검토 필요',not_run:'미수행'}[c.status]||c.status} · ${c.name}: ${c.detail}`);row.dataset.state=c.status;$('report').append(row)}
  if(v.mode==='project'){
   const summary=text('p',`구문: ${v.report.syntax_valid?'통과':'오류'} · 정적 참조: ${v.report.references_valid?'오류 없음':'오류'} · 동적·외부 참조는 별도 미검증`);$('report').prepend(summary);
   for(const f of v.report.files||[]){const row=document.createElement('p'),b=text('button',f.path);b.type='button';b.onclick=()=>setFile(f.path);row.dataset.state=f.status;row.append(b,text('span',' · '+({passed:'통과',failed:'실패',not_run:'미수행'}[f.status]||f.status)+' · '+f.detail));$('report').append(row)}
   const details=document.createElement('details');details.open=(v.report.references||[]).some(x=>x.status==='failed');details.append(text('summary','참조 검사 '+(v.report.references||[]).length+'건'));
   for(const ref of v.report.references||[]){const row=text('p',`${{passed:'확인',failed:'오류',unverified:'미검증'}[ref.status]} · ${ref.from} → ${ref.target} (${ref.kind}) · ${ref.detail}`);row.dataset.state=ref.status;details.append(row)}$('report').append(details);
  }
  $('report').append(text('p','구문·참조 검사는 실행 승인이나 실환경 검증을 의미하지 않습니다.'));
 }
 function show(v){
  const previous=selected?.id===v.id?activePath:'';selected=v;$('detail').hidden=false;$('title').textContent=name(v.engine)+(project()?' 프로젝트':'')+' · '+(v.report.status==='invalid'?'구문·참조 오류':'검토 필요');
  $('meta').textContent=`개정 ${v.revision} · ${v.model} · ${v.source==='local_llm_edited'?'Local LLM 초안 편집본':'Local LLM 생성'} · ${new Date(v.created_at).toLocaleString('ko-KR')}${v.incident_id?' · Incident '+v.incident_id:' · Incident 연결 없음'}`;$('notes').textContent=v.notes;
  $('project-files').hidden=!project();$('file-name').hidden=!project();files=(v.files||[]).map(f=>({...f}));
  if(project()){activePath=files.some(f=>f.path===previous)?previous:files.find(f=>['site.yml','main.tf'].includes(f.path))?.path||files[0]?.path;setFile(activePath)}else{$('code').value=v.code;activePath=''}
  renderReport(v);controls();
 }
 async function list(){const rows=await call(base);$('list').replaceChildren();if(!rows.length)$('list').textContent='저장된 초안이 없습니다.';for(const v of rows){const b=document.createElement('button');b.type='button';b.className='codegen-draft';b.append(text('strong',name(v.engine)+(v.mode==='project'?' 프로젝트':'')),text('span',v.prompt.slice(0,100)),text('small',`${new Date(v.created_at).toLocaleString('ko-KR')} · ${v.report.status==='invalid'?'구문·참조 오류':'검토 필요'}`));b.onclick=async()=>{if(busy)return;if(dirty()&&!confirm('저장하지 않은 편집 내용을 버리고 선택할까요?'))return;const request=++sequence;busy=true;controls();try{const draft=await call(base+'/'+v.id);if(request===sequence)show(draft);$('status').textContent='저장된 초안을 불러왔습니다.'}catch(e){$('status').textContent=e.message}finally{busy=false;controls()}};$('list').append(b)}controls()}
 async function refresh(){if(busy)return;busy=true;controls();try{await authReady;const actor=await call('/api/session');canWrite=['admin','operator'].includes(actor.role);await list();$('status').textContent=canWrite?'Local LLM으로 단일 파일 또는 Role·Module 프로젝트 초안을 생성할 수 있습니다.':'조회 권한입니다. 생성·편집은 운영자 또는 관리자가 수행합니다.'}catch(e){canWrite=false;$('status').textContent=e.message}finally{busy=false;controls()}}
 $('engine').onchange=controls;
 $('form').onsubmit=async e=>{e.preventDefault();if(busy||!canWrite)return;if(dirty()&&!confirm('저장하지 않은 편집 내용을 버리고 새 초안을 생성할까요?'))return;busy=true;++sequence;controls();$('status').textContent='Local LLM이 초안을 생성하고 있습니다…';try{const v=await call(base,'POST',{engine:$('engine').value,mode:$('mode').value,prompt:$('prompt').value,environment:$('environment').value,incident_id:$('incident').value});show(v);await list();$('status').textContent='초안을 생성·저장했습니다. 파일별 검사·참조 결과와 미검증 항목을 확인하세요.'}catch(e){$('status').textContent='초안 생성 실패: '+e.message}finally{busy=false;controls()}};
 $('validate').onclick=async()=>{if(busy||!selected)return;busy=true;controls();$('status').textContent='코드를 실행하지 않고 구문·구조·참조를 검사합니다…';try{const body=project()?{files,sha256:selected.report.sha256}:{code:$('code').value,sha256:selected.report.sha256};const v=await call(base+'/'+selected.id+'/validate','POST',body);show(v);await list();$('status').textContent=v.report.status==='invalid'?'저장 완료 · 구문·구조 오류 또는 참조 오류를 수정하세요.':'검사·저장 완료 · 실환경 검증과 검토가 필요합니다.'}catch(e){$('status').textContent='검사·저장 실패: '+e.message}finally{busy=false;controls()}};
 function newPath(){const p=$('new-path').value.trim();if(!/^[A-Za-z0-9_][A-Za-z0-9_./-]*$/.test(p)||p.split('/').some(x=>!x||x==='.'||x==='..'))throw Error('프로젝트 내부의 안전한 상대 경로를 입력하세요.');if(files.some(f=>f.path.toLowerCase()===p.toLowerCase()&&f.path!==activePath))throw Error('동일한 파일 경로가 있습니다.');return p}
 $('add-file').onclick=()=>{try{if(busy||!canWrite||!project())return;const p=newPath();if(files.length>=24||files.some(f=>f.path.toLowerCase()===p.toLowerCase()))throw Error('파일은 최대 24개이며 경로가 중복될 수 없습니다.');files.push({path:p,content:''});$('new-path').value='';setFile(p)}catch(e){$('status').textContent=e.message}};
 $('rename-file').onclick=()=>{try{if(busy||!canWrite||!project())return;const p=newPath(),f=files.find(f=>f.path===activePath);if(f){f.path=p;$('new-path').value='';setFile(p)}}catch(e){$('status').textContent=e.message}};
 $('delete-file').onclick=()=>{if(busy||!canWrite||!project()||!confirm(activePath+' 파일을 초안에서 삭제할까요?'))return;files=files.filter(f=>f.path!==activePath);activePath=files[0]?.path||'';if(activePath)setFile(activePath);else{$('code').value='';$('file-name').textContent='파일 없음';renderTree();controls()}};
 async function download(bundle){if(busy||!selected||dirty())return;busy=true;controls();try{const r=await fetch(base+'/'+selected.id+'/download?sha256='+selected.report.sha256+(bundle?'&format=bundle':project()?'&file='+encodeURIComponent(activePath):''),{headers:authHeaders(),credentials:'same-origin'});if(!r.ok)throw Error(await r.text());const blob=await r.blob(),a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=bundle?(project()?'automation-project.zip':'automation-draft.zip'):project()?activePath.split('/').at(-1):({ansible:'playbook.yml',terraform:'main.tf',shell:'script.sh'})[selected.engine];document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),1000);$('status').textContent='다운로드 파일을 준비했습니다. 실행 전 별도 검토가 필요합니다.'}catch(e){$('status').textContent='다운로드 실패: '+e.message}finally{busy=false;controls()}}
 $('code').addEventListener('input',()=>{if(project()){const f=files.find(f=>f.path===activePath);if(f)f.content=$('code').value;renderTree()}controls()});$('download').onclick=()=>download(false);$('bundle').onclick=()=>download(true);$('refresh').onclick=refresh;window.addEventListener('hashchange',()=>{if(location.hash==='#codegen')void refresh()});controls();if(location.hash==='#codegen')void refresh();
window.addEventListener('codegen:open',async e=>{
 if(busy||dirty()&&!confirm('편집 중인 내용을 버리고 AI 초안을 열까요?'))return;
 location.hash='#codegen';
 busy=true;controls();
 try{await list();show(await call(base+'/'+encodeURIComponent(e.detail)));$('status').textContent='자동 생성 초안 · 대상과 백업, 원복 절차를 검토하세요.'}
 catch(error){$('status').textContent=error.message}
 finally{busy=false;controls()}
});
})();
