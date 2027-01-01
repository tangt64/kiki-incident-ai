(() => {
 'use strict';
 const $=id=>document.getElementById(id),key='kiki-practice-v1';
 const steps=[
  ['nodes','접속 준비','노드 목록의 상세에서 SSH·sudo·최근 로그 수집 상태를 확인하세요. 실습 전용 노드 한 대를 선택합니다.'],
  ['demo','시험 장애 생성','동의 후 전용 시험 서비스 하나를 failed 상태로 만듭니다. 실제 서버에 영향을 주며, 기존 오토파일럿 정책에 따라 자동 처리될 수도 있습니다.'],
  ['incidents','근거 확인·분석','이 실습 장애의 journal·서비스 상태를 확인하고 장애 분석을 누르세요. 분석이 이미 있으면 결과와 복구 필요 여부를 확인합니다.'],
  ['tasks','런북 점검·실행','장애 대응안을 생성하고 저장된 작업을 선택하세요. 실행 승인 → 실행 전 점검 → 실행 순서로 진행합니다. 조사안은 복구안과 구분하세요.'],
  ['history','복구 검증·기록','이 장애 ID로 실행 기록을 찾으세요. 종료 코드뿐 아니라 원격 복구 검증을 확인합니다. 오류나 차단 사유가 있으면 다음 실습을 시작하지 마세요.'],
  ['knowledge','해결 과정 정리','원인·실행한 조치·검증 결과를 기록하세요. 실습 사례는 KB의 실습 사례 포함 옵션으로 확인하며 운영 RAG와 구분합니다.']
 ];
 let active=false,busy=false,polling=false,host='',incident='',step=0,verified=false;
 const intro=document.createElement('section');intro.className='demo-panel practice-intro';
 intro.innerHTML='<p class="demo-kicker">HANDS-ON · 실제 노드 실습</p><h2>직접 장애를 만들고 복구해 보세요</h2><p>노드 준비 → 시험 장애 → 분석 → 런북 실행 → 검증 → 해결 과정 정리. 화면을 자동으로 넘기지 않고 실제 작업을 따라갑니다.</p><label>실습 노드<select id="practice-host"><option value="">노드 불러오는 중</option></select></label><div class="form-actions"><button id="practice-start" type="button">실습 가이드 시작 / 이어하기</button><button id="practice-new" type="button" class="secondary">새 실습 준비</button></div><p id="practice-intro-status" class="meta" role="status">로그인 후 시험 노드를 선택하세요. 가이드 시작만으로 원격 명령을 실행하지 않습니다.</p>';
 $('view-demo').querySelector('.settings-link').after(intro);
 const panel=document.createElement('section');panel.id='practice-panel';panel.className='practice-panel';panel.hidden=true;panel.setAttribute('aria-label','실습 진행 가이드');
 panel.innerHTML='<div class="practice-heading"><strong id="practice-title"></strong><button id="practice-close" type="button" class="secondary">가이드 닫기</button></div><ol id="practice-steps" aria-label="실습 단계"></ol><p id="practice-instruction"></p><p id="practice-result" role="status" aria-live="polite"></p><div id="practice-consent"><label class="bootstrap-choice"><input id="practice-approved" type="checkbox">선택한 시험 노드에 전용 서비스 장애 1건을 생성하는 데 동의합니다.</label><button id="practice-create" type="button">실제 시험 장애 1건 생성</button></div><div class="form-actions"><button id="practice-open" type="button">해당 화면 열기</button><button id="practice-check" type="button" class="secondary">실제 결과 확인</button><button id="practice-back" type="button" class="secondary">이전 단계</button><button id="practice-next" type="button">화면 확인 · 다음 단계</button></div><small>단계 이동은 사용자 확인 표시입니다. 실습 성공은 서버의 복구 검증 기록으로만 판정합니다. 가이드 닫기는 실행 중인 작업을 취소하지 않습니다.</small>';
 $('view-demo').before(panel);
 function save(){try{sessionStorage.setItem(key,JSON.stringify({host,incident,step}))}catch{}}
 try{const s=JSON.parse(sessionStorage.getItem(key)||'null');if(s&&typeof s.host==='string'&&typeof s.incident==='string'){host=s.host;incident=s.incident;step=Math.max(0,Math.min(5,Number(s.step)||0))}}catch{}
 function render(){
  panel.hidden=!active;$('practice-title').textContent=`실습 ${step+1}/6 · ${host} · ${steps[step][1]}`;
  $('practice-instruction').textContent=steps[step][2];$('practice-steps').replaceChildren();
  steps.forEach((s,i)=>{const li=document.createElement('li');li.textContent=(i+1)+'. '+s[1];if(i===step){li.className='current';li.setAttribute('aria-current','step')}$('practice-steps').append(li)});
  $('practice-consent').hidden=step!==1||!!incident;
  $('practice-create').disabled=busy||!!incident||!$('practice-approved').checked;
  $('practice-back').disabled=busy||step===0;
  $('practice-next').disabled=busy||step===5||(step>=1&&!incident)||(step===4&&!verified);
  $('practice-next').textContent=step===4?'검증 확인 · 해결 과정 정리':'화면 확인 · 다음 단계';
  $('practice-check').disabled=busy||!incident;$('practice-host').disabled=active||!!incident;$('practice-new').disabled=busy;
 }
 async function load(){
  if(demoEntry!=='lab'||location.hash!=='#demo'||!isAuthenticated()||busy)return;
  try{const nodes=await call('/api/nodes');const select=$('practice-host');select.replaceChildren();
   const blank=document.createElement('option');blank.value='';blank.textContent='시험 노드를 선택하세요';select.append(blank);
   nodes.filter(n=>n.registered&&n.address&&!n.host.startsWith('demo-')).forEach(n=>{const o=document.createElement('option');o.value=n.host;o.textContent=n.host+' · '+n.address;select.append(o)});select.value=host;
   $('practice-intro-status').textContent=incident?'이어할 실습: '+host+' · '+incident:'SSH와 비대화형 sudo가 준비된 시험 노드를 선택하세요.';
  }catch(e){$('practice-intro-status').textContent='노드 조회 실패: '+e.message}
 }
 async function check(){
  if(!active||!incident||polling||document.hidden||!isAuthenticated())return;
  const id=incident;polling=true;
  try{const i=await call('/api/incidents/'+encodeURIComponent(id));if(incident!==id)return;
   verified=i.status==='resolved'&&!!i.verified_at;
   $('practice-result').textContent=id+' · '+(verified?'서버 복구 검증 완료 · 실행 기록을 확인하세요':i.status==='resolved'?'해결 표시됨 · 서버 복구 검증 기록은 미확인':'복구 검증 대기')+(i.diagnosis?' · 분석 결과 있음':' · 분석 대기');
  }catch(e){if(incident===id){verified=false;$('practice-result').textContent='실제 결과 확인 실패: '+e.message}}finally{polling=false;render()}
 }
 function open(){const route=steps[step][0];location.hash='#'+route;if(route==='incidents'&&incident)window.dispatchEvent(new CustomEvent('focus-incident',{detail:incident}));}
 $('practice-start').onclick=()=>{
  if(!isAuthenticated()){$('practice-intro-status').textContent='로그인 후 실습을 시작하세요.';return}
  if(!incident){host=$('practice-host').value;if(!host){$('practice-intro-status').textContent='시험 노드를 선택하세요.';return}}
  if(window.realDemoPresentation?.enabled){$('practice-intro-status').textContent='자동 화면 순환을 종료한 후 실습 가이드를 시작하세요.';return}
  $('practice-approved').checked=false;active=true;save();render();check();open();
 };
 $('practice-new').onclick=()=>{if((incident||active)&&!confirm('가이드의 실습 참조를 초기화할까요? 서버의 장애·작업·기록은 삭제하거나 중지하지 않습니다. 미해결 실습은 먼저 복구하세요.'))return;active=false;host='';incident='';step=0;verified=false;$('practice-approved').checked=false;$('practice-result').textContent='';save();render();load()};
 $('practice-close').onclick=()=>{active=false;$('practice-approved').checked=false;render()};
 $('practice-approved').onchange=render;$('practice-open').onclick=open;$('practice-check').onclick=check;
 $('practice-back').onclick=()=>{step=Math.max(0,step-1);save();render();open()};
 $('practice-next').onclick=()=>{if($('practice-next').disabled)return;step=Math.min(5,step+1);save();render();open();check()};
 $('practice-create').onclick=async()=>{
  if(demoEntry!=='lab'||step!==1||!active||busy||incident||!$('practice-approved').checked)return;
  busy=true;render();$('practice-result').textContent='시험 장애 생성 중 · '+host;
  try{const r=await call('/api/demo/fault','POST',{host,scenario:'runbook-live'});
   if(!r.incident_id)throw new Error('장애 ID가 반환되지 않았습니다. 장애목록을 확인하세요.');
   incident=r.incident_id;save();$('practice-result').textContent='시험 장애 생성 완료 · '+incident+' · 다음 단계에서 근거를 확인하세요.';
  }catch(e){$('practice-result').textContent='생성 결과 확인 필요: '+e.message+' 재시도 전 장애목록에서 중복 여부를 확인하세요.'}
  finally{busy=false;render()}
 };
 window.practiceDemo={get active(){return active}};
 window.addEventListener('hashchange',load);$('token').addEventListener('input',load);document.addEventListener('visibilitychange',check);setInterval(check,10000);render();authReady.then(load);
})();
