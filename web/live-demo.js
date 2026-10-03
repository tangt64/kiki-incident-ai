(() => {
 'use strict';
 const el=id=>document.getElementById(id);
 const screens=[['nodes','노드 목록'],['incidents','장애목록'],['tasks','생성 작업'],['agent','에이전트 협업'],['autopilot','오토파일럿'],['history','기록조회']];
 let enabled=false,paused=false,index=0,timer=null,expected='',state=null,loading=false;
 function render(){
  el('live-demo-toolbar').hidden=!enabled;
  document.body.classList.toggle('presenting-demo',enabled);
  el('live-demo-screen').textContent=(paused?'일시정지 · ':'실제 화면 · ')+screens[index][1];
  el('live-demo-pause').textContent=paused?'계속 보기':'일시정지';
  el('live-demo-state').textContent=state?(state.error?'시연 오류 · '+state.error:(state.running?'실제 시연 진행 · ':'실제 시연 대기/완료 · ')+state.stage+' · '+state.completed+'/'+state.limit+'회'+(state.host?' · '+state.host:'')):'서버 상태 확인 중';
  el('live-demo-incident').disabled=!state?.incident_id;
 }
 function schedule(){clearTimeout(timer);if(enabled&&!paused&&!document.hidden)timer=setTimeout(next,Number(el('live-demo-speed').value)||15000)}
 async function show(){
  if(loading)return;loading=true;
  const route=screens[index][0];expected='#'+route;location.hash=expected;render();
  try{if(route==='nodes'||route==='incidents')await refresh();}
  catch(e){paused=true;el('live-demo-notice').textContent='화면 조회 실패: '+e.message;render();}
  finally{loading=false;schedule()}
 }
 async function next(){if(!enabled||loading)return;index=(index+1)%screens.length;await show()}
 function start(){
  if(!isAuthenticated()){el('live-demo-intro-status').textContent='로그인 후 실제 화면 보기를 시작하세요.';return}
  enabled=true;paused=false;index=0;el('live-demo-notice').textContent='실제 데이터 · 화면 전환만으로 장애를 생성하거나 작업을 실행하지 않습니다.';show();
 }
 function stop(){enabled=false;paused=false;clearTimeout(timer);render();location.hash='#demo'}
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
  paused=true;index=1;expected='#incidents';location.hash=expected;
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
