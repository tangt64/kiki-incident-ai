function appendTaskLink(box, task) {
  const link = document.createElement('a');
  link.className = 'saved-task-link';
  link.href = '#tasks';
  link.textContent = '작업 목록에 저장됨 · 이 작업 선택하기 →';
  link.onclick = () => window.dispatchEvent(new CustomEvent('select-generated-task', { detail: task.id }));
  box.append(link);
}

(() => {
  const element = id => document.getElementById(id);
  const kind=document.createElement('select');kind.id='tasks-kind';kind.setAttribute('aria-label','작업 종류');kind.innerHTML='<option value="">모든 작업 종류</option><option value="repair">복구 작업</option><option value="inspection">읽기 전용 조사안</option><option value="demo">데모 미리보기</option>';element('tasks-search').parentElement.before(kind);
  const pages=document.createElement('div');pages.className='task-actions';for(const [id,label] of [['tasks-previous','이전 50개'],['tasks-next','다음 50개']]){const b=document.createElement('button');b.id=id;b.type='button';b.textContent=label;pages.append(b)}element('tasks-list').after(pages);
  const engineName = engine => ({ ansible: 'Ansible Playbook', shell: 'Shell script', opentofu: 'OpenTofu' })[engine] || engine;
  const executionCaption=task=>(task.runs||[]).some(run=>run.mode==='execute'&&run.runbook==='generated-service-restart')?'해당 런북을 오토파일럿이 자동 실행한 결과입니다.\n\n':task.kind==='inspection'&&task.runs?.length?'해당 작업의 SSH 읽기 전용 조사 결과입니다.\n\n':'';
  const stateName = state => ({ pending: '대기·진행', completed: '실행 성공', failed: '실행 실패' })[state];
  const outcomeName = task => ({inspected:'조사 완료 · 복구 판정 별도',ready:'실행 전',checking:'사전 점검 중',executing:'원격 실행 중',verifying:'복구 확인 중',executed:'실행 성공 · 복구 확인 필요',recovered:'복구 확인 완료',verification_failed:'실행 성공 · 복구 확인 실패',interrupted:'중단 · 노드 확인 필요',failed:'실행 실패'})[task.outcome] || stateName(task.status);
  const kindName = task => ({repair:'복구 작업',inspection:'읽기 전용 조사안',demo:'데모 미리보기'})[task.kind] || '작업';
  let tasks = [], state = 'pending', selectedID = '', busy = false;
  let offset=0,total=0,stored=0,counts={},detailLoadedID='';
  let refreshSequence = 0, polling=false, contextPollAt=0;

  function selectTask(task) {
    selectedID = task.id;
    element('task-detail').hidden = false;
    element('task-title').textContent = `${engineName(task.engine)} · ${task.host}`;
    element('task-meta').textContent = `${kindName(task)} · ${task.unit} · ${task.incident_id} · ${outcomeName(task)} · 생성 ${new Date(task.created_at).toLocaleString('ko-KR')}`;
    element('task-condition').textContent = task.status === 'completed' ? `실행 성공 · 승인자 ${task.approved_by}${task.incident_status === 'resolved' ? ' · Incident 검증 완료' : ' · 실제 상태 검증 필요'}` : task.block_reason || (task.approved_by ? `승인자 ${task.approved_by} · 점검 성공 후 실행합니다.` : '대상과 코드를 확인하세요. 실행 버튼이 현재 사용자로 승인·점검·실행을 진행합니다.');
    if(task.code)element('task-code').textContent = task.code;
    else if(detailLoadedID!==task.id){element('task-code').textContent='저장된 코드 조회 중…';element('task-output').textContent='작업 기록 조회 중…'}
    renderProgress(task);
    element('task-incident-link').onclick=()=>window.dispatchEvent(new CustomEvent('focus-incident',{detail:task.incident_id}));
    loadContext(task.id);
    element('task-engineer').value = incidentActorName();
    element('task-engineer').readOnly = true;
    element('task-engineer').title = '승인은 현재 인증된 사용자로 기록됩니다.';
    const disabled = busy || detailLoadedID!==task.id || ['checking','executing','verifying','interrupted'].includes(task.activity) || task.status !== 'pending' || !task.executable || !!task.block_reason;
    element('task-check').disabled = disabled;
    element('task-run').disabled = task.inspectable ? busy : disabled; element('task-run').textContent=task.kind==='inspection'?'SSH 조사 실행':'선택 작업 실행'; element('task-check').hidden=task.kind==='inspection';
    element('task-verify').hidden = task.kind==='inspection'||task.status !== 'completed' || task.incident_status === 'resolved';
    element('task-verify').disabled = busy;
    element('task-retry').hidden=task.incident_status==='resolved'||!(task.status==='failed'||task.verification&&!task.verification.recovered);
    element('task-retry').disabled=busy;
    if(task.code)element('task-output').textContent = executionCaption(task)+(task.runs?.map(run => `${run.mode === 'execute' ? '실행' : '점검'} · ${new Date(run.at).toLocaleString('ko-KR')} · 종료 코드 ${run.exit_code}\n${run.output}`).join('\n\n') || '아직 실행 기록이 없습니다.');
    render();
  }

  function render() {
    const query = element('tasks-search').value.trim().toLowerCase();
    for (const value of ['pending', 'completed', 'failed']) {
      const button = element('tasks-' + value);
      button.textContent = `${stateName(value)} ${counts[value]||0}`;
      button.setAttribute('aria-pressed', String(state === value));
    }
    const list = element('tasks-list');
    list.replaceChildren();
    const rows = tasks.filter(task => task.status === state && (!query || `${task.host} ${task.unit} ${task.incident_id} ${task.engine} ${engineName(task.engine)}`.toLowerCase().includes(query)));
    for (const task of rows) {
      const button = document.createElement('button');
      button.type = 'button';
      button.disabled = busy;
      button.className = 'task-list-item' + (task.id === selectedID ? ' selected' : '');
      const title = document.createElement('strong');
      title.textContent = `${task.host} · ${task.unit}`;
      const detail = document.createElement('span');
      detail.textContent = `${engineName(task.engine)} · ${new Date(task.created_at).toLocaleString('ko-KR')} · ${task.incident_id}`;
      const status = document.createElement('small');
      status.className='operation-status';status.dataset.state=task.outcome;status.textContent = `${kindName(task)} · ${outcomeName(task)}`;
      button.append(title, detail, status);
      button.onclick = () => { selectTask(task); element('task-detail').scrollIntoView({ block: 'nearest', behavior: 'smooth' }); };
      list.append(button);
    }
    if (!rows.length) list.textContent = tasks.length ? '조건에 맞는 작업이 없습니다.' : 'Incident에서 대응안을 생성하면 여기에 저장됩니다.';
    element('tasks-status').textContent = `저장 ${stored}개 · 검색 결과 ${total}개 · ${total?offset+1:0}–${offset+rows.length}개 표시`;
    element('tasks-previous').disabled=offset===0||busy;element('tasks-next').disabled=offset+50>=total||busy;
  }

  async function load() {
    const sequence = ++refreshSequence;
    try {
      await loadIncidentActor();
      if(selectedID){const selected=await call(`/api/tasks/${encodeURIComponent(selectedID)}?view=summary`);state=selected.task.status;}
      const params=new URLSearchParams({view:'summary',status:state,offset:String(offset),limit:'50',q:element('tasks-search').value.trim(),kind:element('tasks-kind').value,selected:selectedID});
      const result = await call('/api/tasks?'+params);
      if (sequence !== refreshSequence) return;
      tasks = result.items;total=result.total;stored=result.stored;counts=result.counts;offset=result.offset;
      const selected = tasks.find(task => task.id === selectedID);
      if (selected) { state = selected.status; selectTask(selected); }
      else { element('task-detail').hidden = true; render(); }
    } catch (error) { element('tasks-status').textContent = '작업 조회 실패: ' + error.message; }
  }

  async function run(mode) {
    if (busy) return;
    const task = tasks.find(task => task.id === selectedID);
    if (!task) return;
    const engineer = element('task-engineer').value.trim();
    if (mode === 'execute' && !task.approved_by && !engineer) {
      element('task-output').textContent = '인증 정보를 확인하지 못했습니다. 다시 로그인한 후 실행하세요.';
      element('task-engineer').focus();
      return;
    }
    busy = true;
    const output = element('task-output');
    for (const id of ['task-check', 'task-run', 'task-verify','task-retry', 'tasks-refresh']) element(id).disabled = true;
    let transcript = '';
    const request = async step => {
      output.textContent = transcript + `${step === 'approve' ? '승인 기록' : step === 'check' ? '사전 점검' : '원격 실행'} 진행 중…`;
      const result = await call(`/api/tasks/${encodeURIComponent(task.id)}/${step}`, 'POST', { engineer, fingerprint: task.fingerprint });
      if (step !== 'approve') {
        transcript += `${step === 'check' ? '점검' : '실행'} · 종료 코드 ${result.exit_code}\n${result.output}\n\n`;
        output.textContent = transcript;
        if (result.exit_code !== 0) throw Error('실패했습니다. 출력과 대상 서버 상태를 확인하세요.');
      }
      return result;
    };
    try {
      if(task.kind==='inspection'){await request('inspect');transcript+='SSH 조사 결과가 저장됐습니다. 상태 변경이 필요한 경우 장애 재분석 후 복구안을 생성하세요.';return}
      if (mode === 'execute') await request('approve');
      await request('check');
      if (mode === 'execute') await request('execute');
      transcript += mode === 'execute' ? '실행완료 · 아래 복구 검증 결과를 확인하세요.' : '사전 점검 통과 · 실행 버튼으로 선택한 작업을 실행할 수 있습니다.';
    } catch (error) { transcript += '처리 중단: ' + error.message; }
    finally {
      busy = false;
      detailLoadedID='';
      element('tasks-refresh').disabled = false;
      await load();
      output.textContent = transcript;
    }
  }

  for (const value of ['pending', 'completed', 'failed']) element('tasks-' + value).onclick = () => { if (busy) return; state = value; offset=0;selectedID = ''; element('task-detail').hidden = true; load(); };
  let searchTimer;element('tasks-search').addEventListener('input',()=>{clearTimeout(searchTimer);searchTimer=setTimeout(()=>{offset=0;load()},250)});
  element('tasks-kind').onchange=()=>{offset=0;selectedID='';load()};
  element('tasks-previous').onclick=()=>{offset=Math.max(0,offset-50);selectedID='';load()};
  element('tasks-next').onclick=()=>{offset+=50;selectedID='';load()};
  element('tasks-refresh').onclick = ()=>{detailLoadedID='';load()};
  element('task-close').onclick = () => { if (busy) return; selectedID = ''; element('task-detail').hidden = true; render(); };
  element('task-check').onclick = () => run('check');
  element('task-run').onclick = () => run('execute');
  element('task-verify').onclick = async () => {
    const task = tasks.find(item => item.id === selectedID);
    if (!task || busy) return;
    busy = true;
    element('task-verify').disabled = true;
    try { const result=await call(`/api/tasks/${encodeURIComponent(task.id)}/verify`, 'POST', {}); busy=false; await load(); element('task-output').textContent=result.details; }
    catch (error) { element('task-output').textContent = '복구 검증 실패: ' + error.message; }
    finally { busy = false; element('task-verify').disabled = false; }
  };
  function renderProgress(task) {
    if(!changedRender('task-progress',[task.id,task.events,task.verification,task.status]))return;const list=element('task-progress');list.replaceChildren();
    for(const event of (task.events||[]).slice(-12)) {const item=document.createElement('li');item.textContent=`${new Date(event.at).toLocaleTimeString('ko-KR')} · ${event.message}`;list.append(item)}
    const v=task.verification;
    element('task-verification').textContent=task.kind==='inspection'?'SSH 읽기 전용 조사 결과를 기록합니다. 이 작업은 복구 변경이나 해결 완료 판정을 수행하지 않습니다.':v?`${v.recovered?'✓ 복구 검증 완료':'⚠ 복구 미확인'} · ${v.state||'상태 확인 실패'} · ${new Date(v.at).toLocaleString('ko-KR')}\n${v.details}`:task.status==='completed'?'이전 실행 기록입니다. 실제 복구 확인 버튼으로 원격 상태를 검증하세요.':task.kind==='inspection'?'SSH로 고정된 읽기 전용 검사 명령을 실행하고 결과를 기록합니다. 조사 실행은 복구 완료를 뜻하지 않습니다.':'실행 성공 후 서비스 상태를 두 번 확인하고 최근 journal을 수집합니다.';
  }
  async function loadContext(id) {
    try {
      const full=detailLoadedID!==id;
      const result=await call(`/api/tasks/${encodeURIComponent(id)}${full?'':'?view=summary'}`);if(selectedID!==id)return;
      if(full){detailLoadedID=id;element('task-code').textContent=result.task.code;const index=tasks.findIndex(t=>t.id===id);if(index>=0)tasks[index]=result.task;element('task-output').textContent=executionCaption(result.task)+(result.task.runs?.map(run=>`${run.mode==='execute'?'실행':'점검'} · 종료 코드 ${run.exit_code}\n${run.output}`).join('\n\n')||'아직 실행 기록이 없습니다.');}
      const t=result.task,disabled=busy||['checking','executing','verifying','interrupted'].includes(t.activity)||t.status!=='pending'||!t.executable||!!t.block_reason;
      const local=tasks.find(task=>task.id===id);if(local&&local.outcome!==t.outcome){local.outcome=t.outcome;local.activity=t.activity;local.status=t.status;local.block_reason=t.block_reason;render();}
      element('task-check').disabled=disabled;element('task-check').hidden=t.kind==='inspection';element('task-run').disabled=t.inspectable?busy:disabled;element('task-run').textContent=t.kind==='inspection'?'SSH 조사 실행':'선택 작업 실행';
      element('task-condition').textContent=t.block_reason||`${kindName(t)} · ${outcomeName(t)}${t.approved_by?' · 승인 '+t.approved_by:''}`;
      element('task-verify').hidden=t.kind==='inspection'||t.status!=='completed'||t.incident_status==='resolved';
      element('task-meta').textContent=`${kindName(result.task)} · ${result.task.host} · ${result.task.unit} · ${outcomeName(result.task)}`;
      renderProgress(result.task);
      const i=result.incident;if(!changedRender('task-context',[id,i,result.messages,result.task.parent_task_id]))return;const box=element('task-context');box.replaceChildren();
      const meta=document.createElement('p');meta.textContent=`${i.title} · 상태 ${i.status} · 승인 ${i.approved_by||'미승인'}${result.task.parent_task_id?' · 이전 작업 '+result.task.parent_task_id:''}`;box.append(meta);
      const diagnosis=document.createElement('p');diagnosis.textContent=i.diagnosis||'진단 전';box.append(diagnosis);
      for(const ev of (i.evidence||[]).slice(-8)){const p=document.createElement('p');p.textContent=`${ev.source} · ${ev.message}`;box.append(p)}
      const discussion=element('task-discussion');discussion.replaceChildren();
      for(const m of result.messages||[]){const p=document.createElement('p');p.textContent=`${({observer:'🔎 검사',proposer:'🛠 조치',auditor:'🛡 감사'})[m.role]||m.role||'기록'} · ${m.source==='execution'?'실행 기록':m.source||'규칙'} · ${m.text}`;discussion.append(p)}
      if(!discussion.childElementCount)discussion.textContent='이 작업에 연결된 협업 기록이 없습니다.';
    }catch(error){if(selectedID===id)element('task-context').textContent='근거 조회 실패: '+error.message}
  }
  element('task-retry').onclick=async()=>{
    const task=tasks.find(item=>item.id===selectedID);if(!task||busy)return;
    busy=true;selectTask(task);element('task-output').textContent='최신 SSH 상태·journal 재수집 및 새 대응안 생성 중…';
    try {const next=await call(`/api/tasks/${encodeURIComponent(task.id)}/retry`,'POST',{});selectedID=next.id;busy=false;await load();}
    catch(error){element('task-output').textContent='재진단 중단: '+error.message;}
    finally{busy=false;const current=tasks.find(item=>item.id===selectedID);if(current){element('task-retry').disabled=false;element('task-check').disabled=current.status!=='pending'||!current.executable||!!current.block_reason;element('task-run').disabled=element('task-check').disabled}}
  };
  setInterval(async()=>{
    if(location.hash!=='#tasks'||document.hidden||!selectedID||polling||Date.now()-contextPollAt<(busy?2000:15000))return;contextPollAt=Date.now();
    polling=true;try{await loadContext(selectedID)}finally{polling=false}
  },2000);
  window.addEventListener('select-generated-task', event => { selectedID = event.detail;offset=0;detailLoadedID='';element('tasks-kind').value='';element('tasks-search').value='';if (location.hash === '#tasks') load(); });
  window.addEventListener('hashchange', () => { if (location.hash === '#tasks') load(); });
  if (location.hash === '#tasks') load();
})();
