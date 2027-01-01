(() => {
 'use strict';
 const el=id=>document.getElementById(id);let busy=false,loaded=false;
 async function refresh(){
  if(demoEntry!=='lab'||busy||document.hidden||(location.hash!=='#demo'&&!window.realDemoPresentation?.enabled)||!isAuthenticated())return;
  busy=true;
  try{
   if(!loaded){const nodes=await call('/api/nodes');el('chaos-hosts').replaceChildren();for(const n of nodes.filter(n=>n.registered&&n.address&&!n.host.startsWith('demo-'))){const o=document.createElement('option');o.value=n.host;o.textContent=n.host+' · '+n.address;el('chaos-hosts').append(o)}loaded=true}
   const s=await call('/api/demo/chaos');window.dispatchEvent(new CustomEvent('chaos-state',{detail:s}));el('chaos-status').textContent=(s.running?'진행 중':'대기/완료')+' · '+s.stage+' · '+s.completed+'/'+s.limit+'회'+(s.host?' · '+s.host:'')+(s.stopping?' · 신규 생성 중지 요청됨':'')+(s.discussion?' · Local LLM '+({running:'토론 중',succeeded:'토론 완료',timeout:'시간 초과',unavailable:'연결 또는 대기열 확인 필요'}[s.discussion]||'토론 미완료 ('+s.discussion+')'):'')+(s.error?' · '+s.error:'');
   el('chaos-start').disabled=s.running;el('chaos-stop').disabled=!s.running||s.stopping;
   el('chaos-villain').textContent='카오스 → '+(s.host||'시험 노드 대기');
   el('chaos-pilot').textContent=s.running&&s.stage.includes('0%')?'0% 목표로 자동 운행중':(s.running?s.stage:'복구 기록 확인');
   el('chaos-incident').href=s.incident_id?'/?incident='+encodeURIComponent(s.incident_id)+'#incidents':'#incidents';
  }catch(e){window.dispatchEvent(new CustomEvent('chaos-state-error'));el('chaos-status').textContent='상태 조회 실패: '+e.message;el('chaos-start').disabled=true;el('chaos-pilot').textContent='상태 확인 불가'}finally{busy=false}
 }
 for(const id of ['chaos-hosts','chaos-cycles','chaos-discuss'])el(id).addEventListener('change',()=>{el('chaos-approved').checked=false})
 el('chaos-start').onclick=async()=>{if(demoEntry!=='lab')return;const hosts=Array.from(el('chaos-hosts').selectedOptions).map(o=>o.value);if(!hosts.length||!el('chaos-approved').checked){el('chaos-status').textContent='시험 노드를 선택하고 실제 장애 생성·복구에 동의하세요.';return}el('chaos-start').disabled=true;el('chaos-approved').checked=false;try{await call('/api/demo/chaos/start','POST',{hosts,cycles:Number(el('chaos-cycles').value),approved:true,discuss:el('chaos-discuss').checked});await refresh();if(el('chaos-follow').checked)window.realDemoPresentation.start()}catch(e){el('chaos-status').textContent='시연 시작 실패: '+e.message;el('chaos-start').disabled=false}};
 el('chaos-stop').onclick=async()=>{try{await call('/api/demo/chaos/stop','POST',{});await refresh()}catch(e){el('chaos-status').textContent='중지 요청 실패: '+e.message}};
 window.addEventListener('hashchange',refresh);el('token').addEventListener('input',()=>{loaded=false;refresh()});setInterval(refresh,3000);authReady.then(refresh);
})();
