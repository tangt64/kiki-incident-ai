(() => {
 const $=id=>document.getElementById(id);
 const base='/api/daybreak/inventory-runs';
 const page=$('daybreak-inventory');
 const inventory=$('di-inventory'),nodes=$('di-nodes'),results=$('di-results'),report=$('di-report');
 const buttons={all:$('di-all'),selected:$('di-selected'),retry:$('di-retry')};
 const status=$('di-status'),notice=$('di-notice');
 const labels={queued:'검사 대기',waiting:'⏳ 작업 경합 · 대기',scanning:'검사 중',completed:'검사 완료',failed:'검사 실패',interrupted:'중단',skipped:'제외'};
 const retryable=row=>['failed','interrupted'].includes(row.state);
 const element=(tag,value)=>{const n=document.createElement(tag);if(value!==undefined)n.textContent=value;return n};
 let role='',scope=null,run=null,busy=false,polling=false,revision=0,renderedNodes='',renderedResults='';

 function setText(el, value){if(el.textContent!==value)el.textContent=value}
 function selection(){return [...nodes.querySelectorAll('input:checked')].map(input=>input.value)}
 function controls(){
  const blocked=!scope?.enabled||scope?.running||run?.state==='running'||busy||role!=='admin';
  const count=(scope?.nodes||[]).filter(row=>row.state==='queued').length;
  buttons.all.disabled=!!blocked||!count;
  buttons.selected.disabled=!!blocked||!selection().length;
  buttons.retry.hidden=!run?.nodes?.some(retryable);
  buttons.retry.disabled=!!blocked;
  inventory.disabled=busy;
  setText(notice,!inventory.value?'저장된 인벤토리를 선택하세요.':!scope?'검사 대상을 불러오는 중…':!scope.enabled?'설정에서 Daybreak와 설치 OS 패키지 CVE 검사를 활성화하세요.':
   scope.running&&run?.state!=='running'?'다른 Daybreak 검사가 진행 중입니다.':`대상 ${count}대 · 최대 ${scope.parallel}대 동시 검사`);
 }
 function renderTargets(){
  const rows=scope?.nodes||[];
  const signature=JSON.stringify([inventory.value,rows]);
  if(renderedNodes===signature)return;
  renderedNodes=signature;
  const chosen=new Set(selection());
  nodes.replaceChildren();
  for(const row of rows){
   const label=element('label'),check=element('input');
   check.type='checkbox';check.value=row.node_id;check.disabled=row.state==='skipped';
   check.checked=!check.disabled&&chosen.has(row.node_id);
   label.append(check,element('span',row.host+(row.reason?' · '+row.reason:'')));nodes.append(label);
  }
  if(!rows.length)nodes.append(element('p','인벤토리에 검사 대상이 없습니다.'));
 }
 async function showReport(row){
  const current=revision;
  report.hidden=false;setText(report,'CVE 보고서를 불러오는 중…');
  try{
   const data=await call('/api/daybreak/results/'+encodeURIComponent(row.host));
   if(current!==revision)return;
   if(data.at!==row.at){setText(report,'이 노드에 더 최근 검사 기록이 있습니다. 보안 검사 메뉴에서 최신 결과를 확인하세요.');return}
   report.replaceChildren(element('h3',row.host+' · 검사 보고서'),window.renderDaybreakCVE(data.cve_scan));
  }catch(error){if(current===revision)setText(report,error.message)}
 }
 function renderRun(){
  const rows=run?.nodes||[];
  const signature=JSON.stringify([run?.id,run?.state,rows]);
  if(renderedResults===signature)return;
  renderedResults=signature;
  results.replaceChildren();
  if(!run){status.textContent='';return}
  const count=state=>rows.filter(row=>row.state===state).length;
  status.textContent=`완료 ${count('completed')}대 · 실패·중단 ${rows.filter(retryable).length}대 · 검사 중 ${count('scanning')}대 · 경합 대기 ${count('waiting')}대 · 순번 대기 ${count('queued')}대 · 제외 ${count('skipped')}대`;
  for(const row of rows){
   const li=element('li'),badge=element('span',labels[row.state]||row.state);
   badge.className='daybreak-batch-badge';badge.dataset.state=row.state;
   li.append(element('strong',row.host),badge);
   if(row.cve_state==='complete')li.append(element('span','CVE '+row.cve_total+'건'));
   if(row.reason)li.append(element('small',row.reason));
   if(row.cve_state){
    const detail=element('button','CVE 보고서');detail.type='button';detail.className='secondary';
    detail.onclick=()=>showReport(row);li.append(detail);
   }
   results.append(li);
  }
 }
 async function refresh(force=false){
  if(polling||busy||location.hash!=='#inventories'||document.hidden||!inventory.value)return;
  polling=true;
  const current=revision,id=inventory.value;
  try{
   const next=await call(base+'?inventory_id='+encodeURIComponent(id));
   const nextRun=next.latest_run?await call(base+'/'+encodeURIComponent(next.latest_run)):null;
   if(current!==revision)return;
   scope=next;run=nextRun;renderTargets();renderRun();
  }catch(error){if(current===revision&&force)setText($('di-error'),error.message)}
  finally{polling=false;controls();if(current!==revision)refresh(true)}
 }
 function reset(){
  revision++;scope=run=null;renderedNodes=renderedResults='';nodes.replaceChildren();results.replaceChildren();report.hidden=true;
  status.textContent=$('di-error').textContent='';controls();refresh(true);
 }
 async function submit(mode){
  if(buttons[mode].disabled)return;
  busy=true;revision++;const current=revision;controls();
  report.hidden=true;setText($('di-error'),'');
  try{
   const data={inventory_id:inventory.value};
   if(mode==='selected')data.node_ids=selection();
   const next=await (mode==='retry'?call(base+'/'+encodeURIComponent(run.id)+'/retry','POST',{}):call(base,'POST',data));
   if(current!==revision)return;
   run=next;renderRun();
  }catch(error){if(current===revision)setText($('di-error'),error.message)}
  finally{busy=false;controls();refresh(true)}
 }
 function setInventories(detail){
  role=detail.role;
  const prior=inventory.value;
  const choices=detail.inventories;
  if(JSON.stringify([...inventory.options].map(o=>[o.value,o.textContent]))!==JSON.stringify([['','인벤토리 선택'],...choices.map(v=>[v.id,v.name])])){
   const first=element('option','인벤토리 선택');first.value='';inventory.replaceChildren(first);
   for(const entry of choices){const option=element('option',entry.name);option.value=entry.id;inventory.append(option)}
   inventory.value=choices.some(v=>v.id===prior)?prior:choices[0]?.id||'';
  }
  if(prior!==inventory.value)reset();
  else{controls();refresh(true)}
 }
 if(!page)return;
 inventory.onchange=reset;nodes.onchange=controls;
 for(const [mode,button] of Object.entries(buttons))button.onclick=()=>submit(mode);
 window.addEventListener('museum:inventories',event=>setInventories(event.detail));
 window.addEventListener('hashchange',()=>refresh(true));
 document.addEventListener('visibilitychange',()=>refresh());
 setInterval(()=>refresh(),2500);
 controls();
})();
