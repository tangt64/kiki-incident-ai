/* Universal operations UI uses the same authenticated API and sidebar router. */
(()=>{'use strict';
 const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n};
 function start(){
  viewInfo.universal=['자율 탐색·복구','Local LLM이 등록 자원을 조사하고 승인된 범위에서 복구합니다.'];
  const panel=el('section',undefined,'view');panel.id='view-universal';panel.hidden=true;
  const heading=el('div',undefined,'section-heading'),intro=el('div');intro.append(el('h2','자율 탐색·복구'),el('p','자동 발견 → 상태 확인 → Local LLM 도구 선택 → 정책 검사 → 복구 → 연속 재검증'));const refresh=el('button','새로고침');refresh.type='button';heading.append(intro,refresh);panel.append(heading);
  const notice=el('p','로그인 후 상태를 확인합니다.','meta');notice.setAttribute('role','status');panel.append(notice);
  const form=el('form',undefined,'universal-policy');
  const check=(name,text)=>{const label=el('label'),input=el('input');input.type='checkbox';input.name=name;label.append(input,document.createTextNode(' '+text));form.append(label);return input};
  const enabled=check('enabled','자동 탐색·진단 활성화'),repair=check('repair','승인한 범위의 자동 복구 허용');
  const scopeLabel=el('label','탐색 대상'),scope=el('select');scope.multiple=true;scope.size=5;scope.setAttribute('aria-label','탐색 대상');scopeLabel.append(scope);form.append(scopeLabel);
  const resourceLabel=el('label','자동 복구를 허용할 서비스 이름 패턴'),patterns=el('input');patterns.placeholder='예: kiki-lab-*.service';resourceLabel.append(patterns);form.append(resourceLabel);
  const intervalLabel=el('label','점검 간격 (초)'),interval=el('input');interval.type='number';interval.min='30';interval.max='86400';interval.value='60';intervalLabel.append(interval);form.append(intervalLabel);
  const actions=el('div',undefined,'form-actions'),save=el('button','정책 적용'),run=el('button','지금 탐색·진단');save.type='submit';run.type='button';const stop=el('button','긴급 중지','danger');stop.type='button';actions.append(save,run,stop);form.append(actions);panel.append(form);
  panel.append(el('p','탐색 대상을 비우면 등록된 대상 전체를 읽기 전용으로 조사합니다. 자동 복구에는 명시한 대상·이름 패턴, 서버 실행 설정, 승인된 오토파일럿 정책이 모두 필요합니다. 같은 장애 구간은 자동 실행을 한 번만 시도하며, 지속 정상·냉각 시간 확인 후 새 장애 구간을 허용합니다. Kubernetes·OpenStack은 현재 자산 조사만 지원합니다.','meta'));
  const capability=el('p',undefined,'meta'),records=el('div',undefined,'universal-records');panel.append(capability,records);document.getElementById('view-services').before(panel);
  const existing=document.querySelector('a.nav-link[href="#services"]'),link=existing.cloneNode(true);link.href='#universal';link.dataset.view='universal';link.querySelector('span').textContent='자율 탐색·복구';existing.after(link);
  let busy=false,policy=null,dirty=false;form.addEventListener('input',()=>dirty=true);
  async function load(){if(busy||!isAuthenticated())return;busy=true;try{const [data,session]=await Promise.all([call('/api/universal'),call('/api/session')]);policy=data.policy;const admin=session.role==='admin';for(const n of [enabled,repair,patterns,interval,scope,save,run,stop])n.disabled=!admin;run.disabled=!admin||data.running||!policy.enabled;
   if(!dirty){enabled.checked=policy.enabled;repair.checked=policy.auto_repair;interval.value=policy.interval_seconds;patterns.value=(policy.repair_patterns||[]).join(', ');scope.replaceChildren();for(const t of data.targets){const o=el('option',t.id+' · '+t.provider);o.value=t.id;o.selected=(policy.targets||[]).includes(t.id);scope.append(o)}}
   notice.textContent=data.running?'자동 탐색·진단 진행 중':(data.last_error||'상태 조회 완료 · '+(policy.enabled?'자동 조사 활성화':'자동 조사 비활성'));capability.textContent=(data.legacy_attempt_review_required?'이전 실행 기록 '+data.unmapped_attempt_count+'건의 자원 확인 필요 · 자동 복구 보류 · ':'')+'서버 자동 복구 실행 '+(data.execution_enabled?'허용':'꺼짐')+' · Linux systemd · Kubernetes/OpenStack 읽기 전용';records.replaceChildren();
   const names={held:'판단 보류',recovered:'재시작 후 런타임 정상 확인',observed_healthy:'현재 정상 관측',execution_failed:'실행 실패·결과 확인 필요',verification_failed:'복구 검증 실패',verification_pending:'복구 확인 대기',discovery_failed:'탐색 실패',unsupported:'지원 제공자 없음',limited:'수집 한도 초과'};
   for(const r of [...(data.records||[])].reverse()){const row=el('details',undefined,'universal-record '+(r.state==='recovered'?'universal-ok':r.state.includes('failed')?'universal-error':''));row.append(el('summary',r.resource.target.id+' · '+(r.resource.name||'자원 탐색')+' · '+(names[r.state]||r.state)),el('p',r.reason),el('p',r.completed?'기록 시각 '+new Date(r.completed).toLocaleString('ko-KR'):'진행 중','meta'));for(const c of r.choices||[])row.append(el('p','AI 제안: '+c.action+' · '+c.reason));for(const e of r.evidence||[])row.append(el('pre',JSON.stringify({state:e.state,diagnostics_status:e.diagnostics_status,at:e.at,facts:e.facts},null,2)));records.append(row)}if(!data.records?.length)records.append(el('p','아직 자동 조사 기록이 없습니다.'));}
   catch{notice.textContent='상태 조회 실패 · 로그인과 권한을 확인하세요.'}finally{busy=false}}
  form.onsubmit=async event=>{event.preventDefault();save.disabled=true;try{await call('/api/universal/policy','PUT',{enabled:enabled.checked,auto_repair:repair.checked,targets:[...scope.selectedOptions].map(o=>o.value),repair_patterns:patterns.value.split(',').map(s=>s.trim()).filter(Boolean),interval_seconds:Number(interval.value),cooldown_seconds:policy?.cooldown_seconds||300});dirty=false;await load();notice.textContent='적용되었습니다.'}catch(error){notice.textContent='적용 실패 · '+error.message}finally{save.disabled=false}};
  stop.onclick=async()=>{try{await call('/api/universal/stop','POST',{});dirty=false;await load();notice.textContent='중지되었습니다. 이미 전달된 원격 작업은 노드에서 확인하세요.'}catch(error){notice.textContent=error.message}};
  run.onclick=async()=>{run.disabled=true;try{await call('/api/universal/run','POST',{});notice.textContent='자동 탐색·진단을 시작했습니다.'}catch(error){notice.textContent='시작 실패 · '+error.message}};refresh.onclick=load;
  window.addEventListener('hashchange',()=>{if(location.hash==='#universal')load()});setInterval(()=>{if(location.hash==='#universal')load()},5000);if(location.hash==='#universal'){selectView();load()}
 }
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start,{once:true});else start();
})();
