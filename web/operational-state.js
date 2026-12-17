/* Shared meanings for monitoring health, policy readiness and incident work. */
(()=>{
 const finiteDate=value=>{const n=Date.parse(value||'');return Number.isFinite(n)&&n>0?n:null};
 function incident(item,nodes,now=Date.now()){
  if(item.operational_scope)return item.operational_scope;
  if(item.status==='resolved')return 'done';
  if(item.cluster_provider)return 'review';
  if(!(nodes||[]).some(n=>n.registered&&n.host===item.host)||item.demo)return 'history';
  const node=(nodes||[]).find(n=>n.registered&&n.host===item.host);
  if(node?.node_id&&item.node_id!==node.node_id&&(item.node_id||node.previous_registration))return 'history';
  const seen=finiteDate(item.last_seen);
  if((item.response_decision?.need==='unnecessary'||item.state==='not_needed')&&seen&&now-seen<=900000&&seen-now<=60000)return 'review';
  if(!/^[a-zA-Z0-9][a-zA-Z0-9_.@-]*\.service$/.test(item.unit||'')&&!String(item.unit||'').startsWith('libpod-')&&item.key!==item.host+'|monitoring'&&item.unit)return 'review';
  return 'current';
 }
 function monitor(data,now=Date.now()){
  const m=data?.monitor;if(!m)return {state:'unknown',text:'감시 상태 미확인'};
  const last=finiteDate(m.last_run),interval=Math.max(1,Number(m.interval_seconds)||60)*1000;
  if(m.last_error)return {state:'failed',text:'감시 오류'};
  if(!last)return {state:'unknown',text:m.running?'첫 노드 점검 중':'첫 노드 점검 대기'};
  if(now-last>Math.max(180000,interval*3)||last-now>60000)return {state:'warning',text:'감시 점검 지연'};
  if(m.ai_configured===false)return {state:'warning',text:'감시 정상 · Local LLM 미설정'};
  const model=m.model_health;
  if(model){
   if(model.connection==='starting')return {state:'warning',text:'노드 감시 정상 · 모델 준비 중'};
   if(['unreachable','connection_error','probe_timeout','unavailable','misconfigured'].includes(model.connection))return {state:'warning',text:'노드 감시 정상 · 모델 서버 연결 확인'};
   if(model.queue==='saturated')return {state:'warning',text:'노드 감시 정상 · 분석 대기열 포화'};
   if(model.inference==='slow')return {state:'warning',text:'노드 감시 정상 · 추론 응답 지연'};
   if(model.inference==='failed')return {state:'warning',text:'노드 감시 정상 · 최근 추론 실패'};
  }else if(m.last_ai_error)return {state:'warning',text:'감시 정상 · LLM 분석 오류'};
  const ai=Math.max(finiteDate(model?.last_success)||0,finiteDate(m.last_ai_success)||0),aiInterval=Math.max(60,Number(m.ai_interval_seconds)||300)*1000;
  if(m.ai_configured===true&&(!ai||now-ai>Math.max(600000,aiInterval*3)))return {state:'warning',text:'노드 감시 정상 · LLM 분석 확인 필요'};
  return {state:'normal',text:m.running?'감시 정상 · 점검 중':'감시 정상 · 다음 주기 대기'};
 }
 function policyHosts(policy,nodes){
  const registered=[...new Set((nodes||[]).filter(n=>n.registered).map(n=>n.host))],hosts=[...new Set(policy.hosts||[])];
  const allowed=registered.filter(h=>!hosts.length||hosts.includes(h));
  return {allowed,missing:hosts.filter(h=>!registered.includes(h)),outside:registered.filter(h=>!allowed.includes(h))};
 }
 function snapshot(data,nodes,now=Date.now()){
  const p=data.policy||{},health=monitor(data,now),active=data.active_tasks||[];
  const {allowed,missing,outside}=policyHosts(p,nodes);
  let policy={state:'ready',text:p.mode==='autonomous'?'정책 활성 · 자율 복구':'정책 활성 · 승인 후 복구'};
  if(p.paused)policy={state:'blocked',text:'복구 정책 일시정지'};
  else if(!p.enabled)policy={state:'off',text:'자동 복구 꺼짐'};
  else if(p.mode==='observe')policy={state:'observe',text:'관찰·제안 모드'};
  else if(p.mode==='autonomous'&&!(p.policy_version&&p.policy_approved_by&&finiteDate(p.policy_approved_at)))policy={state:'blocked',text:'자율 복구 정책 승인 필요'};
  else if(!data.execution_ready)policy={state:'blocked',text:'복구 실행 설정 확인 필요'};
  else if(!allowed.length)policy={state:'blocked',text:'복구 허용 노드 없음'};
  else policy.text+=' · 허용 '+allowed.length+'대';
  const execution={state:active.length?'running':'idle',text:active.length?(p.paused||!p.enabled||p.mode==='observe'?'중지 요청 · 원격 상태 확인 중':'복구 작업 '+active.length+'건 진행 중'):'실행 중인 복구 작업 없음'};
  const state=health.state==='failed'?'failed':health.state!=='normal'?'warning':policy.state==='ready'?'enabled':policy.state==='off'?'off':'warning';
  const text=health.state!=='normal'?health.text:policy.state==='ready'?'오토에이전트 활성 · 감시 정상':policy.text;
  return {state,text,health,policy,execution,missing,allowed,outside};
 }
 const api={incident,monitor,policyHosts,snapshot};
 if(typeof module!=='undefined'&&module.exports)module.exports=api;
 if(typeof window!=='undefined')window.operationalState=api;
})();
