(() => {
 'use strict';
 const el=id=>document.getElementById(id);
 const screens=[
  ['agent','AI 에이전트','전체 현황에서 장애·진행 작업을 확인하고, 노드를 선택해 대화와 접근 대상을 좁힙니다.'],
  ['incidents','장애목록','장애 근거와 분석 결과를 확인합니다. 현재 노드 상태와 미해결 기록은 구분합니다.'],
  ['tasks','생성 작업','조사안과 복구안을 구분하고, 승인·사전 점검·실행·검증 상태를 확인합니다.'],
  ['autopilot','오토파일럿','현재 대상 노드, 진행 작업과 보류 이유를 확인합니다. 화면 재생만으로 자동 복구 정책이 변경되지 않습니다.'],
  ['history','기록조회','실행 결과와 복구 검증을 확인합니다. 명령 성공만으로 장애 해결을 확정하지 않습니다.'],
  ['knowledge','해결 지식(KB)','검증된 해결 과정과 결과를 모아 다음 장애 분석에 활용합니다.'],
  ['nodes','노드 목록','등록 노드의 현재 상태와 SSH·수집 정보를 확인합니다.'],
  ['observability','모니터링','실제 수집된 메트릭과 로그를 확인합니다. 설치 완료와 데이터 유입은 별도 상태입니다.']
 ];
 let enabled=false,paused=false,index=0,timer=null,expected='',state=null,loading=false;
 function render(){
  el('live-demo-toolbar').hidden=!enabled;
  if(demoEntry==='tour'){
   document.querySelector('.app-shell').inert=enabled
   el('live-demo-controls').hidden=true
   el('live-demo-incident').hidden=true
  }
  document.body.classList.toggle('presenting-demo',enabled);
  el('live-demo-screen').textContent=(paused?'일시정지 · ':'실제 화면 · ')+screens[index][1];
  el('live-demo-pause').textContent=paused?'계속 보기':'일시정지';
  el('live-demo-state').textContent=demoEntry==='tour'?'운영 화면 시연 · 조회 전용':state?(state.error?'시연 오류 · '+state.error:(state.running?'실제 시연 진행 · ':'실제 시연 대기/완료 · ')+state.stage+' · '+state.completed+'/'+state.limit+'회'+(state.host?' · '+state.host:'')):'서버 상태 확인 중';
  el('live-demo-incident').disabled=!state?.incident_id;
 }
 function schedule(){clearTimeout(timer);if(enabled&&!paused&&!document.hidden)timer=setTimeout(next,Number(el('live-demo-speed').value)||15000)}
 async function show(){
  if(loading)return;loading=true;el('live-demo-next').disabled=true;
  const route=screens[index][0];expected='#'+route;location.hash=expected;el('live-demo-notice').textContent='실제 데이터 · '+screens[index][2]+' 화면 전환은 조회만 수행합니다.';render();
  try{if(route==='nodes'||route==='incidents')await refresh();}
  catch(e){paused=true;el('live-demo-notice').textContent='화면 조회 실패: '+e.message;render();}
  finally{loading=false;el('live-demo-next').disabled=false;schedule()}
 }
 async function next(){if(!enabled||loading)return;index=(index+1)%screens.length;await show()}
 function start(){
  if(window.practiceDemo?.active){el('live-demo-intro-status').textContent='실습 가이드를 닫은 후 자동 화면 순환을 시작하세요.';return}
  if(!isAuthenticated()){el('live-demo-intro-status').textContent='로그인 후 실제 화면 보기를 시작하세요.';return}
  enabled=true;paused=false;index=0;el('live-demo-notice').textContent='실제 데이터 · 화면 전환만으로 장애를 생성하거나 작업을 실행하지 않습니다.';show();
 }
 function stop(){if(demoEntry==='tour'){location.href='/demo.html#tour';return}enabled=false;paused=false;clearTimeout(timer);render();location.hash='#demo'}
 window.realDemoPresentation={get enabled(){return enabled},start};
 el('live-demo-start').onclick=start;
 el('live-demo-pause').onclick=()=>{paused=!paused;render();schedule()};
 el('live-demo-next').onclick=next;
 el('live-demo-end').onclick=stop;
 el('live-demo-controls').onclick=()=>{paused=true;expected='#demo';location.hash=expected;render();schedule()};
 el('live-demo-speed').onchange=schedule;
 el('live-demo-fullscreen').onclick=async()=>{try{if(document.fullscreenElement)await document.exitFullscreen();else await document.documentElement.requestFullscreen()}catch(e){el('live-demo-notice').textContent='전체 화면을 시작하지 못했습니다: '+e.message}};
 el('live-demo-incident').onclick=async()=>{
  if(!state?.incident_id)return;
  paused=true;index=screens.findIndex(s=>s[0]==='incidents');expected='#incidents';location.hash=expected;
  incidentNodeFilter='';incidentSearchQuery=state.incident_id;incidentView='open';
  el('incident-search').value=state.incident_id;el('incident-node-filter').value='';
  // Completed demo incidents must remain visible in the completed tab.
  try{const items=await call('/api/incidents');if(items.find(i=>i.id===state.incident_id)?.status==='resolved')incidentView='done';await refresh()}
  catch(e){el('live-demo-notice').textContent='시연 장애 조회 실패: '+e.message}
  render();schedule();
 };
 window.addEventListener('chaos-state',event=>{state=event.detail;render()});
 window.addEventListener('chaos-state-error',()=>{state=null;render();el('live-demo-state').textContent='실제 시연 상태 확인 불가'});
 window.addEventListener('hashchange',()=>{if(!enabled)return;if(location.hash!==expected){paused=true;const i=screens.findIndex(s=>'#'+s[0]===location.hash);if(i>=0)index=i;render();schedule()}});
 document.addEventListener('visibilitychange',schedule);
 render();
})();
