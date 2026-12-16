// 상세를 펼친 장애만 조회하고, 변경 요청은 명시적인 버튼 입력에서만 시작한다.
const incidentJobs = new Map();
function attachIncidentWorkspace(card, details, body, item) {
 const create = card.querySelector('[data-generate]');
 const plan = card.querySelector('.remediation-plan');
 const resolution = card.querySelector('[data-resolution]');
 const canWrite = ['admin','operator'].includes(incidentActor?.role);
 if(!canWrite){
  if(create)create.hidden=true;
  if(resolution){
   resolution.readOnly=true;
   for(const el of body.querySelectorAll('.actions button,input[type=checkbox]'))el.disabled=true;
  }
 }
 const root = document.createElement('section');
 root.className = 'incident-workspace';
 root.hidden = true;
 if(plan) plan.after(root);
 else if(resolution) resolution.before(root);
 else body.append(root);
 function add(parent, tag, text, cls='') {
  const el=document.createElement(tag);
  el.className=cls;
  el.textContent=text;
  parent.append(el);
  return el;
 }
 const head=add(root,'div','','workspace-row');
 add(head,'strong','대응 작업');
 const history=add(head,'select','');
 history.dataset.taskHistory='1';
 history.setAttribute('aria-label','저장된 대응 작업');
 const reload=add(head,'button','새로고침');
 reload.type='button';
 const status=add(root,'p','','meta');
 status.setAttribute('role','status');
 const panel=add(root,'div','');
 const base='/api/incidents/'+encodeURIComponent(item.id)+'/tasks';
 const path=id=>'/api/tasks/'+encodeURIComponent(id);
 const stamp=at=>new Date(at).toLocaleString('ko-KR');
 const engines={ansible:'Ansible',shell:'Shell',opentofu:'OpenTofu'};
 const phases={approve:'승인',check:'사전 점검',inspect:'읽기 전용 조사',execute:'실행 및 자동 검증',verify:'복구 검증',retry:'재진단'};
 let revision=0, timer, loading=false;
 card.taskPending=()=>loading||incidentJobs.has(item.id);
 function lock(value){
  history.disabled=reload.disabled=value;
  if(create)create.disabled=value||!canWrite;
  for(const b of panel.querySelectorAll('button'))b.disabled=value;
 }
 function schedule(){
  clearTimeout(timer);
  if(details.open&&card.isConnected)timer=setTimeout(()=>{if(details.open&&card.isConnected)load(history.value)},3000);
 }
 async function load(id='',notice=''){
  clearTimeout(timer);
  const n=++revision;
  loading=true;
  lock(true);
  try {
   const list=await call(base);
   if(n!==revision)return;
   history.replaceChildren();
   card.hasTask=!!list.length;
   if(create&&list.length)create.textContent='대응안 다시 생성';
   root.hidden=!list.length;
   if(!list.length)return;
   for(const ref of list){
    const opt=add(history,'option',(engines[ref.engine]||ref.engine)+' · '+stamp(ref.created_at)+' · '+ref.id.slice(-6));
    opt.value=ref.id;
   }
   if(list.some(r=>r.id===id))history.value=id;
   const result=await call(path(history.value));
   if(n!==revision)return;
   const t=result.task;
   if(t.incident_id!==item.id||t.id!==history.value)throw Error('작업과 장애가 일치하지 않습니다.');
   panel.replaceChildren();
   render(t,result.incident);
   status.textContent=notice||incidentJobs.get(item.id)||'';
   if(incidentJobs.has(item.id)||['checking','executing','verifying'].includes(t.activity))schedule();
  }catch(e){
   if(n!==revision)return;
   root.hidden=false;
   panel.replaceChildren();
   status.textContent=notice+' · 작업 조회 실패 · '+e.message;
  }finally{
   if(n===revision){loading=false;lock(incidentJobs.has(item.id))}
  }
 }
 card.showSavedTask=id=>load(id,'저장된 작업을 불러왔습니다.');
 details.addEventListener('toggle',()=>{
  if(details.open)load(history.value);
  else clearTimeout(timer);
 });
 reload.onclick=()=>load(history.value);
 history.onchange=()=>{if(plan)plan.replaceChildren();load(history.value)};
 async function perform(t,label,fn){
  if(card.taskPending()||!canWrite||!card.isConnected)return;
  incidentJobs.set(item.id,label+' 진행 중…');
  status.textContent=incidentJobs.get(item.id);
  lock(true);
  schedule();
  let note;
  try{note=await fn()||label+' 완료'}
  catch(e){note=label+' 중단 · '+e.message}
  finally{incidentJobs.delete(item.id)}
  if(card.isConnected)await load(t.id,note);
 }
 function render(t,i){
  const inspection=t.kind==='inspection';
  const recovered=t.kind==='repair'&&t.verification?.recovered&&i.verified_at&&i.status==='resolved';
  const running=['checking','executing','verifying','interrupted'].includes(t.activity);
  const outcome=({ready:'실행 전',inspected:'조사 완료 · 복구 판정 별도',failed:'실패',executed:'실행 완료 · 검증 필요',verification_failed:'복구 미확인',recovered:'복구 검증 완료',checking:'점검 중',executing:'실행 중',verifying:'검증 중',interrupted:'중단 · 상태 확인 필요'})[t.outcome]||t.outcome;
  add(panel,'p',[t.host,t.unit,outcome].join(' · '));
  if(t.block_reason)add(panel,'p',t.block_reason,'meta');
  if(i.verified_at&&canWrite)card.syncVerified?.();
  if(i.status==='resolved'){
   if(create)create.hidden=true;
   if(plan)plan.replaceChildren();
   const next=card.querySelector('.incident-next-step');
   if(next)next.textContent='해결 완료 · 해결 기록 확인';
  }
  const code=add(panel,'details','');
  add(code,'summary',(engines[t.engine]||t.engine)+' · 저장된 코드 보기');
  add(code,'pre',t.code);
  code.open=t.status==='pending';
  const actions=add(panel,'div','','workspace-row');
  function action(label,fn,primary=false){
   const b=add(actions,'button',label,primary?'primary':'secondary');
   b.type='button';
   b.onclick=()=>perform(t,label,fn);
  }
  async function run(step){
   status.textContent=phases[step]+' 진행 중…';
   incidentJobs.set(item.id,status.textContent);
   const result=await call(path(t.id)+'/'+step,'POST',['retry','verify'].includes(step)?{}:{engineer:incidentActorName(),fingerprint:t.fingerprint});
   if(['check','inspect','execute'].includes(step)&&result.exit_code!==0)throw Error('실행 로그를 확인하세요.');
   return result;
  }
  if(canWrite&&!running&&i.status!=='resolved'){
   if(inspection&&t.inspectable)action('조사 실행',async()=>{await run('inspect');return '조사 결과 저장 완료 · 복구 변경 없음'},true);
   if(t.kind==='repair'&&t.executable&&!t.block_reason&&t.status==='pending'){
    action('사전 점검',async()=>{await run('check')});
    action('승인 및 실행',async()=>{
     if(!confirm(t.host+' · '+t.unit+'\n저장된 '+engines[t.engine]+' 코드를 승인하고 사전 점검 후 실제 실행할까요?'))return '실행 취소';
     await run('approve');await run('check');await run('execute');
     return '실행 완료 · 아래 검증 결과를 확인하세요.';
    },true);
   }
   if(t.kind==='repair'&&t.status==='completed')action('복구 검증',async()=>{const v=await run('verify');return v.recovered?'복구 확인 완료':'복구 미확인'},true);
   if(t.kind==='repair'&&(t.status==='failed'||t.verification&&!t.verification.recovered)){
    action('재진단 및 후속 작업 생성',async()=>{
     const next=await run('retry');
     window.dispatchEvent(new CustomEvent('focus-incident',{detail:next.incident_id}));
     return '후속 작업 생성 완료';
    });
   }
  }
  if(recovered&&canWrite&&!item.live_demo&&!item.security_rule){
   if(resolution)action('AI 처리 내용 요약',async()=>{
    const draft=await call(path(t.id)+'/resolution-draft','POST',{});
    const field=document.getElementById(card.id)?.querySelector('[data-resolution]');
    if(!field||field.readOnly)throw Error('장애 상세를 다시 열어 주세요.');
    field.value=[field.value.trim(),draft.draft].filter(Boolean).join('\n\n');
    field.focus();
    return 'AI 초안을 추가했습니다. 내용을 검토한 뒤 직접 저장하세요.';
   });
   action('Museum 초안 등록',async()=>{
    if(!confirm('이 코드를 Museum 검토용 초안으로 등록할까요? 대상 서버에 종속된 값은 게시 전에 확인하세요.'))return '등록 취소';
    const file={ansible:'playbook.yml',shell:'run.sh',opentofu:'main.tf'}[t.engine];
    const form=new FormData();
    form.set('name','복구 절차 '+t.id);
    form.set('description','검증된 작업 · '+t.incident_id);
    form.set('engine',t.engine);form.set('entry',file);
    form.set('file',new Blob([t.code],{type:'text/plain'}),file);
    const r=await fetch('/api/museum/assets/import',{method:'POST',credentials:'same-origin',headers:authHeaders(),body:form});
    if(!r.ok)throw Error(await r.text());
    return 'Museum 초안 등록 완료 · '+(await r.json()).id;
   });
  }
  if(t.events?.length){
   const latest=t.events.at(-1);
   add(panel,'p',stamp(latest.at)+' · '+latest.message,'meta');
  }
  if(t.runs?.length){
   const log=add(panel,'details','');
   add(log,'summary','실행 기록 '+t.runs.length+'건');
   log.open=true;
   add(log,'pre',t.runs.map(r=>[stamp(r.at),phases[r.mode]||r.mode,'종료 코드 '+r.exit_code].join(' · ')+'\n'+r.output).join('\n\n'));
  }
  if(t.verification&&!inspection){
   add(panel,'p','실행 전 · '+(i.title||item.title)+' → 검증 결과 · '+(recovered?'복구 확인':'복구 미확인')+' · '+t.verification.state);
   add(panel,'pre',t.verification.details);
  }
  const feedback=(i.feedback||[]).filter(v=>v.verified);
  if(feedback.length){
   const kb=add(panel,'details','');
   add(kb,'summary','검증된 해결 기록 보기 · '+feedback.length+'건');
   for(const v of feedback)add(kb,'p',stamp(v.at)+' · '+v.resolution);
  }
  appendTaskLink(panel,t);
 }
}
