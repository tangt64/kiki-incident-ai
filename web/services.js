/* Service profiles share the existing authenticated API and recovery policy engine. */
(() => {
  'use strict';
  const $ = id => document.getElementById('services-' + id);
  const node = (tag, text, cls) => {
    const e = document.createElement(tag);
    if (text !== undefined) e.textContent = text;
    if (cls) e.className = cls;
    return e;
  };
  const copy = value => JSON.parse(JSON.stringify(value));
  const names = {normal:'정상', starting:'시작 중', unhealthy:'기능 이상', stopped:'중지', missing:'누락', unknown:'확인 불가', passed:'통과', failed:'실패', skipped:'생략', not_configured:'검사 미설정', valid:'일치', drift:'불일치', invalid:'오류', reserved:'예약', executing:'실행 중', verifying:'검증 중', verified:'복구 검증 완료', interrupted:'중단', mounted:'마운트됨', unmounted:'마운트 없음', running:'실행 중', present:'존재', start:'시작', restart:'재시작', mount:'마운트', add_replica:'replica 추가', replicated:'복제 정상', replica_missing:'replica 누락', watch:'감시', preflight:'실행 전', verification:'복구 후'};
  const label = value => names[value] || value || '미확인';
  const time = value => !value || value.startsWith('0001-') ? '없음' : new Date(value).toLocaleString('ko-KR');
  const stale = o => !!o && (!!o.stale || !Number.isFinite(Date.parse(o.at)) || Date.now() - Date.parse(o.at) > 180000 || Date.parse(o.at) > Date.now() + 5000);
  const kind = value => ({'podman-container':'Podman', 'nfs-mount':'NFS 마운트', 'nfs-export':'NFS export','rabbitmq-stream':'RabbitMQ stream'}[value] || value);
  const url = id => '/api/service-profiles/' + encodeURIComponent(id);
  let profiles = [], observations = [], selected = '', detail = null, capabilities = {}, execution = false;
  let preflight = null;
  let generation = 0, loading = false, pending = false, editing = null, review = null;
  const active = () => location.hash === '#services';
  const canManage = () => capabilities.manage_profiles === true;
  const canInspect = () => capabilities.inspect === true;
  const canRecover = () => capabilities.manage_recovery === true;
  function notice(text, error = false) {
    $('notice').textContent = text;
    $('notice').className = error ? 'error' : 'meta';
  }
  function actionNotice(text, error = false) {
    $('action-status').textContent = text;
    $('action-status').className = error ? 'error' : 'meta';
  }
  function badge(value, stale = false) {
    return node('span', stale ? '과거 근거' : label(value), 'services-badge services-state-' + (stale ? 'unknown' : value || 'unknown'));
  }
  function grantState(g) {
    if (!g?.id) return '승인 없음';
    if (g.revoked_at && !g.revoked_at.startsWith('0001-')) return '철회됨';
    if (Date.parse(g.expires_at) <= Date.now()) return '만료됨';
    return '유효한 승인';
  }
  function summaryRow(box, title, value) {
    const row = node('div', undefined, 'services-fact');
    row.append(node('dt', title), node('dd', String(value ?? '없음'))); box.append(row);
  }
  function renderList() {
    const query = $('search').value.trim().toLowerCase(), filter = $('kind').value;
    const rows = profiles.filter(p => (!filter || p.resource.kind === filter) && [p.id,p.name,p.resource.host,p.resource.name,p.resource.owner,p.resource.mode].join(' ').toLowerCase().includes(query));
    $('count').textContent = `${rows.length} / ${profiles.length}개 프로필`;
    $('list').replaceChildren();
    if (!rows.length) $('list').append(node('p', profiles.length ? '검색 조건에 맞는 프로필이 없습니다.' : '등록된 서비스 프로필이 없습니다. 관리자는 새 프로필을 추가할 수 있습니다.', 'meta'));
    for (const p of rows) {
      const o = observations.find(v => v.profile_id === p.id), row = node('article', undefined, 'services-profile');
      const button = node('button', p.name, 'services-select'); button.type = 'button'; button.setAttribute('aria-pressed', String(selected === p.id));
      button.onclick = () => select(p.id);
      row.append(button, node('p', `${kind(p.resource.kind)} · ${p.resource.host} · ${p.resource.name}`, 'meta'));
      if(p.resource.kind === 'rabbitmq-stream')row.append(node('p',`vhost ${p.resource.namespace} · ${p.rabbitmq?.runtime} · 대상 ${p.rabbitmq?.target_node}`, 'meta'));
      if (p.resource.kind === 'podman-container') row.append(node('p', `${p.resource.mode} · 소유자 ${p.resource.owner}`, 'meta'));
      row.append(badge(o?.state, stale(o)), node('small', ` ${p.observation_enabled ? '감시 켜짐' : '감시 꺼짐'} · ${p.mode === 'autonomous' ? '자동 복구 프로필' : '관찰 프로필'}`));
      $('list').append(row);
    }
  }
  function renderAttempts(box, attempts) {
    box.replaceChildren();
    if (!attempts?.length) { box.append(node('p','복구 이력이 없습니다.','meta')); return; }
    for (const a of attempts) {
      const row = node('article', undefined, 'services-record');
      row.append(node('strong', `${a.profile_id} · ${label(a.action)} · ${label(a.state)}`), node('p', `${a.resource?.host || a.address} · ${a.resource?.name || ''} · ${time(a.at)}`, 'meta'));
      row.append(node('p', `SSH ${a.connection_user || '미기록'} · UID ${a.uid ?? '미기록'} · 시도 ${a.number} · 명령 ${a.command_succeeded ? '성공' : '성공 미확인'} · 검증 근거 ${(a.verification_ids || []).length}개`));
      if (a.reason) row.append(node('p', a.reason, a.state === 'failed' ? 'error' : 'meta'));
      const d = node('details'); d.append(node('summary','실행·승인·검증 식별자'),node('pre',JSON.stringify(a,null,2))); row.append(d);box.append(row);
    }
  }
  function renderDetail() {
    $('detail').hidden = !detail;
    if (!detail) return;
    const {view:v} = detail, p = v.profile, o = v.observation || {}, b = v.budget || {}, g = v.grant || {};
    $('detail-title').textContent = p.name;
    $('identity').textContent = `${p.id} · ${p.resource.host} · ${kind(p.resource.kind)} · ${p.resource.name}${p.resource.mode ? ' · ' + p.resource.mode + ' / ' + p.resource.owner : ''}`;
    const facts = $('facts'); facts.replaceChildren();
    summaryRow(facts,'상태',o.id ? `${label(o.state)}${stale(o) ? ' · 과거 근거' : ''}` : '관찰 기록 없음');
    summaryRow(facts,'기능 검사',label(o.functional_state)); summaryRow(facts,'설정 검증',label(o.configuration_state));
    summaryRow(facts,'관찰 완료',time(o.completed_at)); summaryRow(facts,'SSH 접속',detail.target?.user ? `${detail.target.user}@${detail.target.address}` : (detail.target?.error || '대상 확인 필요'));
    if(p.resource.kind === 'rabbitmq-stream'){summaryRow(facts,'RabbitMQ vhost',p.resource.namespace);summaryRow(facts,'클러스터 / 버전',`${p.rabbitmq.cluster_name} / ${p.rabbitmq.expected_version}`);summaryRow(facts,'실행 환경',`${p.rabbitmq.runtime} ${p.rabbitmq.container_mode || ''} ${p.rabbitmq.container_owner || p.rabbitmq.broker_user}`);summaryRow(facts,'stream 고유 ID',o.rabbitmq?.stream_id);summaryRow(facts,'replica / 지정 대상',`${(o.rabbitmq?.members || []).join(', ')} / ${p.rabbitmq.target_node}`);summaryRow(facts,'writer / epoch / committed offset',`${o.rabbitmq?.writer || '?'} / ${o.rabbitmq?.epoch ?? '?'} / ${o.rabbitmq?.committed_offset ?? '?'}`);}
    summaryRow(facts,'실행 계정',`${o.owner || 'SSH 관찰 계정'} · UID ${o.uid ?? '미확인'}`);
    summaryRow(facts,'정책',`${p.mode} · 허용 ${(p.recovery.allowed_actions || []).join(', ') || '없음'}`);
    summaryRow(facts,'자원별 대기 상한',`${detail.admission?.waiting_limit ?? (p.admission?.max_waiting || 2)}개 · 자원 간 순환 배정 / 같은 자원 FIFO`);
    summaryRow(facts,'실패 / 임계치',`${b.failures || 0} / ${p.recovery.failure_threshold}`);
    summaryRow(facts,'시도 / 제한',`${b.attempts || 0} / ${p.recovery.max_attempts}`);
    summaryRow(facts,'쿨다운',`${p.recovery.cooldown_seconds}초 · 최근 시도 ${time(b.last_attempt_at)}`);
    summaryRow(facts,'복구 후 검증',`${p.recovery.verify_timeout_seconds}초 안에 연속 2회 · 간격 ${p.recovery.verify_interval_seconds}초`);
    summaryRow(facts,'의존성',v.dependencies_ready ? '준비됨' : '준비되지 않음');
    summaryRow(facts,'승인',`${grantState(g)}${g.id ? ' · ' + g.approved_by : ''}`);
    summaryRow(facts,'승인 만료',time(g.expires_at));
    if (g.revoked_by) summaryRow(facts,'승인 철회',`${g.revoked_by} · ${time(g.revoked_at)}`);
    $('policy').textContent = `${detail.execution_enabled ? '전역 복구 실행 켜짐' : '전역 복구 실행 꺼짐'} · ${detail.policy_eligible ? '저장된 근거의 복구 조건 충족' : '복구 대기: ' + (detail.reason || '조건 확인 필요')} · 실행 시 서버가 운영 정책·SSH 권한·최신 상태를 다시 검사합니다.`;
    $('findings').replaceChildren();
    for (const f of [...(o.findings || []), ...(o.checks || []).map(c => ({area:c.from,code:c.kind,state:c.state,detail:c.detail}))]) {
      const row = node('li'); row.append(badge(f.state), node('span',` ${f.area} / ${f.code}: ${f.detail || ''}`)); $('findings').append(row);
    }
    if (o.error) $('findings').append(node('li',o.error,'error'));
    for (const limit of o.limits || []) $('findings').append(node('li','진단 한계: ' + limit,'meta'));
    if (!$('findings').children.length) $('findings').append(node('li','진단 근거가 없습니다.','meta'));
    $('plan').hidden = !p.goal;
    $('plan').disabled = pending || !canInspect() || !o.id || stale(o);
    $('goal-plan').hidden = !p.goal;
    if (p.goal) { const latest = detail.goalPlans?.plans?.[0]; $('plan-summary').textContent = `${p.goal.objective} · 성공 조건: ${p.goal.success_conditions.join(', ')} · 최근 계획: ${latest?.state || '없음'}${latest?.plan ? ' / ' + latest.plan.decision + ' / ' + (latest.plan.action || '조치 없음') + ' · ' + latest.plan.reason : ''}${latest?.error ? ' · ' + latest.error : ''} · 현재 승인 가능한 계획: ${detail.goalPlans?.reviewable_plan_id ? '있음' : '없음'}`; }
    if (p.goal) $('plan-result').textContent = JSON.stringify({goal:p.goal,reviewable_plan_id:detail.goalPlans?.reviewable_plan_id || '',plans:detail.goalPlans?.plans || [],note:'제안만 생성합니다. 승인 후에도 별도 복구 실행 검토가 필요합니다.'},null,2);
    $('inspect').disabled = pending || !canInspect();
    $('dry-run').disabled = pending || capabilities.dry_run !== true;
    renderPreflight();
    $('edit').disabled = $('delete').disabled = pending || !canManage();
    $('approve').disabled = pending || !canRecover() || p.mode !== 'autonomous' || !o.id || stale(o) || !o.runtime_verified || !!p.goal && !detail.goalPlans?.reviewable_plan_id;
    $('revoke').disabled = pending || !canRecover() || grantState(g) !== '유효한 승인';
    $('recover').disabled = pending || !canRecover() || !detail.execution_enabled || !detail.policy_eligible;
    $('approvals').replaceChildren();
    if (!detail.approvals?.length) $('approvals').append(node('p','승인 이력이 없습니다.','meta'));
    for (const grant of detail.approvals || []) {
      const row = node('article',undefined,'services-record');
      row.append(node('strong',`${grantState(grant)} · ${grant.approved_by}`),node('p',`승인 ${time(grant.approved_at)} · 만료 ${time(grant.expires_at)}`,'meta'));
      row.append(node('p',`${grant.connection_user}@${grant.address} · UID ${grant.uid} · ${grant.id}`));
      if (grant.revoked_by) row.append(node('p',`철회 ${time(grant.revoked_at)} · ${grant.revoked_by}`,'meta'));
      const d = node('details'); d.append(node('summary','승인한 버전·관찰·인스턴스'),node('pre',JSON.stringify(grant,null,2)));row.append(d);$('approvals').append(row);
    }
    renderAttempts($('history'),detail.attempts);
    $('observations').replaceChildren();
    for (const item of detail.observations || []) {
      const row = node('details'); row.append(node('summary',`${time(item.completed_at)} · ${label(item.purpose || 'watch')} · ${label(item.state)} · 기능 ${label(item.functional_state)}`),node('pre',JSON.stringify(item,null,2))); $('observations').append(row);
    }
    if (!detail.observations?.length) $('observations').append(node('p','관찰 이력이 없습니다.','meta'));
  }
  const preflightNames = {goal_plan:'검토한 목표 계획',target:'대상·계정 설정',execution_enabled:'전역 실행 허용',execution_policy:'운영 정책·실행 시간',live_observation:'실시간 관찰',profile:'프로필 복구 정책',observation:'관찰 유효성',action:'허용된 복구 동작',approval:'인스턴스 승인·유효 기간',dependencies:'의존성',in_flight:'동시 복구',threshold:'실패 임계치',attempt_limit:'시도 제한',cooldown:'쿨다운',credential_approval:'SSH 승인 일치',provider:'복구 제공자',broker_privilege_policy:'RabbitMQ 권한 정책',mount_privilege_policy:'NFS 권한 정책',observed_policy_scope:'컨테이너 정책 범위',ssh:'SSH 접속·사용자',execution_identity:'실행 UID·도구·권한',sudo_authorization:'sudo 복구 명령 허용'};
  function preflightCurrent(result, v) {
    return !!result && (!v.profile.goal || !!v.plan && result.plan_id === v.grant?.plan_id) && result.profile_id === v.profile.id && result.profile_version === v.profile.version && (result.grant_id || '') === (v.grant?.id || '') && (result.observation_id || '') === (v.observation?.id || '') && Date.now() - Date.parse(result.checked_at) < 180000;
  }
  function renderPreflight() {
    const box = $('preflight-result'); box.replaceChildren();
    if (!preflight) {box.append(node('p','아직 실행하지 않았습니다.','meta')); return;}
    if (!preflightCurrent(preflight,detail.view)) {box.append(node('p','이전 점검 결과입니다. 근거가 변경되었거나 3분이 지났습니다. 다시 점검하세요.','error')); return;}
    box.append(node('strong',({eligible:'현재 복구 실행 조건 충족 · 실제 실행 없음',blocked:'복구 차단 · 조건 확인 필요',no_recovery_needed:'정상 상태 · 현재 복구 불필요'})[preflight.outcome] || '확인 필요'));
    box.append(node('p',`점검 ${time(preflight.completed_at)} · SSH ${preflight.ssh_user || '미확인'}@${preflight.address || '미확인'} · 예정 동작 ${preflight.action ? label(preflight.action) : '없음'} · 실행 ${preflight.executed ? '있음' : '없음'}`,'meta'));
    const list = node('ul');
    for (const check of preflight.checks || []) {const item=node('li');item.append(badge(check.state),node('span',` ${preflightNames[check.code] || check.code}: ${check.detail}`));list.append(item);}
    box.append(list);
    box.append(node('p','이 시점의 결과이며 복구 성공 보장은 아닙니다. 실행 시 조건을 다시 확인하고 복구 후 연속 2회 검증합니다. SSH/sudo 감사 로그와 진단 잠금 파일이 남을 수 있습니다.','meta'));
    const raw = node('details');raw.append(node('summary','점검 근거·진단 한계'),node('pre',JSON.stringify(preflight,null,2)));box.append(raw);
  }
  async function fetchDetail(id, epoch) {
    const [d, history] = await Promise.all([call(url(id) + '/recovery'), call(url(id) + '/observations?limit=100')]);
    if (epoch !== generation || id !== selected || !active()) return;
    const goalPlans = d.view.profile.goal ? await call(url(id) + '/goal-plans') : null;
    if (epoch !== generation || id !== selected || !active()) return;
    detail = {...d,goalPlans, observations:history.observations || []}; renderDetail();
  }
  async function select(id) {
    selected = id; detail = null; preflight = null; const epoch = ++generation; $('detail').hidden = true; renderList();
    notice('프로필 상세 조회 중…');
    try { await fetchDetail(id,epoch); if (epoch === generation) notice('프로필 상세를 조회했습니다.'); }
    catch (e) { if (epoch === generation) notice('상세 조회 실패: ' + e.message,true); }
  }
  async function load() {
    if (!active() || loading || pending || !$('editor').hidden || $('confirm').open) return;
    if (!isAuthenticated()) { reset(); notice('로그인하거나 API 토큰을 입력하세요.'); return; }
    loading = true; const epoch = ++generation; notice('상태 조회 중…');
    try {
      const [data, runtime, observer] = await Promise.all([call('/api/service-profiles'), call('/api/service-recovery'), call('/api/service-observer')]);
      if (epoch !== generation || !active()) return;
      profiles = data.profiles || []; observations = data.latest_observations || []; capabilities = data.capabilities || {}; execution = !!runtime.execution_enabled;
      $('runtime').textContent = `${observer.enabled === false ? '감시기 꺼짐' : '감시기 사용 가능'} · 전역 복구 실행 ${execution ? '켜짐' : '꺼짐'} · ${canManage() ? '관리자' : canInspect() ? '운영자: 진단 가능' : '조회 권한'} · 화면 갱신 30초`;
      $('workers').textContent = `감시 ${observer.running ? '수집 중' : '대기'} · 최근 ${time(observer.last_run)} · 복구 작업 ${runtime.scheduler?.active || 0}개 · 최근 ${time(runtime.scheduler?.last_run)}${observer.last_error ? ' · 감시 오류: ' + observer.last_error : ''}${runtime.scheduler?.last_error ? ' · 복구 안내: ' + runtime.scheduler.last_error : ''}`;
      if (observer.admission_policy) $('workers').textContent += ` · 관찰 ${observer.active_observations}개 · 대기 ${observer.waiting_observations}/${observer.waiting_limit} · 자원 간 순환 배정`;
      $('new').disabled = !canManage(); renderList(); renderAttempts($('recent'),runtime.attempts);
      if (!profiles.some(p => p.id === selected)) { selected = ''; detail = null; $('detail').hidden = true; }
      if (selected) await fetchDetail(selected,epoch);
      if (epoch === generation) notice('상태 조회 완료 · ' + new Date().toLocaleTimeString('ko-KR'));
    } catch (e) { if (epoch === generation) { capabilities = {}; detail = null; $('new').disabled = true; $('detail').hidden = true; notice('조회 실패: ' + e.message,true); } }
    finally { loading = false; }
  }
  function template(type) {
    const p = {id:'',name:'',resource:{host:'',kind:type,name:''},credential_profile:'',manager:'direct',mode:'observe',observation_enabled:false,expected_state:type === 'podman-container' ? 'running' : type === 'nfs-mount' ? 'mounted' : type === 'rabbitmq-stream' ? 'replicated' : 'present',startup_grace_seconds:30,health_max_age_seconds:300,checks:[],dependencies:[],recovery:{enabled:false,allowed_actions:[],failure_threshold:3,cooldown_seconds:300,max_attempts:1,verify_timeout_seconds:90,verify_interval_seconds:3}};
    if (type === 'podman-container') { p.resource.mode = 'rootless'; p.resource.owner = ''; p.checks = [{kind:'http',from:'node',address:'http://127.0.0.1:8080/health',timeout_seconds:3}]; }
    else if (type === 'rabbitmq-stream') {p.resource.namespace='/';p.rabbitmq={runtime:'native',broker_user:'rabbitmq',tool_directory:'/usr/sbin',broker_node:'rabbit@node1',cluster_name:'',expected_version:'4.2.9',expected_nodes:['rabbit@node1','rabbit@node2','rabbit@node3'],target_node:'rabbit@node3',use_sudo:false};}
    else {
      p.nfs = {server:'',version:'4.2',transport:'tcp',port:2049,network_timeout_seconds:3,read_as_root:false};
      if (type === 'nfs-mount') Object.assign(p.nfs,{export_path:'',fstab_policy:'required',required_options:['rw','hard'],forbidden_options:['soft'],mount_recovery:{use_sudo:false,options:['rw','hard','vers=4.2','proto=tcp','nosuid','nodev'],timeout_seconds:10}});
      else p.nfs.clients = [{client:'192.0.2.0/24',required_options:['rw','sync','root_squash'],forbidden_options:['no_root_squash']}];
    }
    p.admission = {max_waiting:2};
    return p;
  }
  const fieldNames = ['id','name','host','target','credential','manager','mode','expected','runtime-mode','owner','failure','cooldown','attempts','verify-timeout','verify-interval','startup','freshness','dependencies','checks','nfs','namespace','rabbitmq'];
  function fillEditor(p, isNew) {
    editing = {profile:copy(p), isNew}; ++generation;
    const values = {id:p.id,name:p.name,host:p.resource.host,target:p.resource.name,credential:p.credential_profile || '',manager:p.manager,mode:p.mode,expected:p.expected_state,'runtime-mode':p.resource.mode || 'rootless',owner:p.resource.owner || '',failure:p.recovery.failure_threshold,cooldown:p.recovery.cooldown_seconds,attempts:p.recovery.max_attempts,'verify-timeout':p.recovery.verify_timeout_seconds,'verify-interval':p.recovery.verify_interval_seconds,startup:p.startup_grace_seconds || 0,freshness:p.health_max_age_seconds || 300,dependencies:(p.dependencies || []).join(', '),checks:JSON.stringify(p.checks || [],null,2),nfs:JSON.stringify(p.nfs || {},null,2),namespace:p.resource.namespace || '/',rabbitmq:JSON.stringify(p.rabbitmq || {},null,2)};
    for (const name of fieldNames) $('field-' + name).value = values[name];
    $('field-goal').value = p.goal ? JSON.stringify(p.goal,null,2) : '';
    $('field-max-waiting').value = p.admission?.max_waiting || 2;
    $('field-id').disabled = !isNew; $('field-kind').value = p.resource.kind; $('field-kind').disabled = !isNew;
    $('field-observe').checked = p.observation_enabled;
    for (const a of ['start','restart','mount','add_replica']) $('action-' + a).checked = p.recovery.allowed_actions?.includes(a) || false;
    $('editor-title').textContent = isNew ? '새 서비스 프로필' : p.name + ' 프로필 수정';
    $('editor').hidden = false; updateEditor(); $('field-name').focus();
  }
  function updateEditor() {
    const k = $('field-kind').value, podman = k === 'podman-container';
    $('podman-fields').hidden = !podman; $('nfs-fields').hidden = !k.startsWith('nfs-'); $('rabbitmq-fields').hidden = k !== 'rabbitmq-stream';
    $('field-owner').required = podman;
    for (const option of $('field-manager').options) option.disabled = !podman && option.value !== 'direct';
    if (!podman) $('field-manager').value = 'direct';
    $('field-mode').disabled = k === 'nfs-export';
    $('actions').hidden = k === 'nfs-export';
    for (const a of ['start','restart','mount','add_replica']) $('action-' + a).parentElement.hidden = podman ? !['start','restart'].includes(a) : k === 'rabbitmq-stream' ? a !== 'add_replica' : a !== 'mount';
    $('recovery-fields').disabled = $('field-mode').value !== 'autonomous';
    for (const o of $('field-expected').options) o.hidden = !({ 'podman-container':['running','stopped'],'nfs-mount':['mounted','unmounted'],'nfs-export':['present'],'rabbitmq-stream':['replicated']}[k] || []).includes(o.value);
    if (podman && $('field-runtime-mode').value === 'rootful') { $('field-owner').value = 'root'; $('field-owner').readOnly = true; }
    else $('field-owner').readOnly = false;
  }
  function readEditor() {
    const p = copy(editing.profile), k = $('field-kind').value;
    for (const name of ['id','name','manager','mode']) p[name] = $('field-' + name).value.trim();
    p.resource = {...p.resource,kind:k,host:$('field-host').value.trim(),name:$('field-target').value.trim()};
    if (k === 'podman-container') Object.assign(p.resource,{mode:$('field-runtime-mode').value,owner:$('field-owner').value.trim()});
    else { delete p.resource.mode; delete p.resource.owner; }
    p.credential_profile = $('field-credential').value.trim();p.expected_state = $('field-expected').value;
    p.observation_enabled = $('field-observe').checked;
    const maxWaiting = Number($('field-max-waiting').value);
    if (!Number.isInteger(maxWaiting) || maxWaiting < 1 || maxWaiting > 4) throw Error('자원별 대기 상한은 1~4개여야 합니다.');
    p.admission = {...p.admission,max_waiting:maxWaiting};
    p.startup_grace_seconds = Number($('field-startup').value); p.health_max_age_seconds = Number($('field-freshness').value);
    p.dependencies = $('field-dependencies').value.split(',').map(v => v.trim()).filter(Boolean);
    p.checks = JSON.parse($('field-checks').value);
    if (!Array.isArray(p.checks)) throw Error('기능 검사는 JSON 배열이어야 합니다.');
    if (k.startsWith('nfs-')) { p.nfs = JSON.parse($('field-nfs').value); if (!p.nfs || Array.isArray(p.nfs) || typeof p.nfs !== 'object') throw Error('NFS 설정은 JSON 객체여야 합니다.'); }
    else delete p.nfs;
    if (k === 'rabbitmq-stream') {p.resource.namespace=$('field-namespace').value;p.rabbitmq=JSON.parse($('field-rabbitmq').value);if(!p.rabbitmq || Array.isArray(p.rabbitmq) || typeof p.rabbitmq!=='object')throw Error('RabbitMQ 정책은 JSON 객체여야 합니다.');}else{delete p.rabbitmq;delete p.resource.namespace;delete p.resource.scope;}
    p.recovery = {...p.recovery,enabled:p.mode === 'autonomous',allowed_actions:p.mode === 'autonomous' ? ['start','restart','mount','add_replica'].filter(a => !$('action-' + a).parentElement.hidden && $('action-' + a).checked) : []};
    for (const [field,key] of Object.entries({failure:'failure_threshold',cooldown:'cooldown_seconds',attempts:'max_attempts','verify-timeout':'verify_timeout_seconds','verify-interval':'verify_interval_seconds'})) p.recovery[key] = Number($('field-' + field).value);
    if (p.mode === 'autonomous' && !p.observation_enabled) throw Error('자동 복구에는 주기 감시를 켜야 합니다.');
    if (p.mode === 'autonomous' && !p.recovery.allowed_actions.length) throw Error('허용할 복구 동작을 선택하세요.');
    const goal = $('field-goal').value.trim();
    if (goal) {p.goal = JSON.parse(goal);if (!p.goal || Array.isArray(p.goal) || typeof p.goal !== 'object') throw Error('목표 계약은 JSON 객체여야 합니다.');} else delete p.goal;
    delete p.updated_at;
    return p;
  }
  function openReview(action, payload) {
    if (pending || !canManage()) return;
    review = {action,payload:copy(payload),isNew:action === 'save' && editing?.isNew};
    $('confirm-title').textContent = ({save:'프로필 저장 검토',approve:'자동 복구 승인 검토',revoke:'승인 철회',recover:'복구 실행 검토',delete:'프로필 삭제'})[action];
    const v = payload.view;
    $('confirm-note').textContent = action === 'approve' && v?.profile.goal ? '표시된 목표·계획·관찰·대상을 승인합니다. 주기 자동 실행은 하지 않으며 별도의 복구 실행 검토가 필요합니다.' : action === 'approve' ? '승인이 저장되면 조건 충족 시 주기 복구가 바로 실행될 수 있습니다. 표시된 프로필 버전·관찰·대상·SSH 계정을 확인하세요.' : action === 'recover' ? '대상 서버에 복구 명령을 실행합니다. 서버가 실패 임계치·쿨다운·시도 제한·운영 정책을 다시 검사합니다.' : action === 'save' ? '프로필 변경 시 기존 승인은 무효화됩니다. 주기 감시를 켜면 대상 서버에 SSH 진단을 수행합니다.' : action === 'delete' ? '프로필을 삭제하고 기존 승인을 무효화합니다. 복구 이력은 유지됩니다.' : '이 프로필의 승인을 철회합니다. 이미 실행 중인 원격 명령이 즉시 취소되는 것은 아닙니다.';
    $('confirm-data').textContent = JSON.stringify(v ? {target:payload.target,profile:v.profile,observation:v.observation,budget:v.budget,grant:v.grant,goal_plan:payload.goalPlans} : payload,null,2);
    $('ttl-box').hidden = action !== 'approve'; $('ttl').value = '3600';
    $('confirm-status').textContent = ''; $('confirm-submit').disabled = false; $('confirm-submit').textContent = action === 'approve' ? '검토한 대상 승인' : action === 'recover' ? '검토한 대상 복구 실행' : '확인 후 적용';
    $('confirm').showModal();
  }
  async function applyReview(e) {
    e.preventDefault(); if (!review || pending) return;
    const current = copy(review), action = current.action;
    const ttl = Number($('ttl').value);
    if (action === 'approve' && (!Number.isInteger(ttl) || ttl < 120 || ttl > 86400)) { $('confirm-status').textContent = '승인 유효 기간은 120~86400초입니다.'; return; }
    pending = true; $('confirm-submit').disabled = true; $('confirm-cancel').disabled = true;
    try {
      const v = current.payload.view, id = action === 'save' ? current.payload.id : v.profile.id;
      if (action === 'save') await call(url(id),'PUT',current.payload,current.isNew ? {'If-None-Match':'*'} : {'If-Match':'"' + current.payload.version + '"'});
      if (action === 'approve') await call(url(id) + '/recovery/approve','POST',{ttl_seconds:ttl,profile_version:v.profile.version,observation_id:v.observation.id,...(v.profile.goal ? {plan_id:current.payload.goalPlans?.reviewable_plan_id} : {})});
      if (action === 'revoke') await call(url(id) + '/recovery/revoke','POST',{});
      if (action === 'recover') await call(url(id) + '/recover','POST',{profile_version:v.profile.version,observation_id:v.observation.id,grant_id:v.grant.id,...(v.profile.goal ? {plan_id:v.grant.plan_id} : {})});
      if (action === 'delete') await call(url(id),'DELETE',undefined,{'If-Match':'"' + v.profile.version + '"'});
      selected = action === 'delete' ? '' : id; review = null; $('confirm').close();
      if (action === 'save') { editing = null; $('editor').hidden = true; }
      actionNotice('요청을 처리했습니다. 복구 실행 결과는 검증 상태와 이력을 확인하세요.');
    } catch (err) { $('confirm-status').textContent = '요청 실패: ' + err.message + ' · 취소 후 새로고침하여 최신 상태를 확인하세요.'; }
    finally { pending = false; $('confirm-cancel').disabled = false; /* Never retry an uncertain mutation with a second click. */ }
    if (!$('confirm').open) await load();
  }
  function reset() {
    ++generation; preflight = null; profiles = []; observations = []; selected = ''; detail = null; capabilities = {}; editing = null; review = null;
    $('new').disabled = true; $('detail').hidden = $('editor').hidden = true;
    if ($('confirm').open) $('confirm').close();
    $('runtime').textContent = '인증 후 감시·복구 상태를 확인합니다.'; $('recent').replaceChildren(); renderList();
    $('workers').textContent = '';
    actionNotice('');
  }
  document.addEventListener('DOMContentLoaded', async () => {
    $('refresh').onclick = load; $('search').oninput = renderList; $('kind').onchange = renderList;
    $('new').onclick = () => { if (canManage()) fillEditor(template('podman-container'),true); };
    $('edit').onclick = () => { if (canManage() && detail) fillEditor(detail.view.profile,false); };
    $('field-kind').onchange = () => { if (editing?.isNew) fillEditor(template($('field-kind').value),true); };
    $('field-mode').onchange = $('field-runtime-mode').onchange = updateEditor;
    $('cancel-edit').onclick = () => { editing = null; $('editor').hidden = true; load(); };
    $('form').onsubmit = e => { e.preventDefault(); if (!canManage()) return; try { openReview('save',readEditor()); } catch (err) { notice('입력 확인: ' + err.message,true); } };
    for (const action of ['approve','revoke','recover','delete']) $(action).onclick = () => { if (detail && canRecover()) openReview(action,detail); };
    $('inspect').onclick = async () => {
      if (!detail || pending || !canInspect()) return;
      const id = selected; pending = true; renderDetail(); notice('대상 서버 SSH 진단 중…');
      try { await call(url(id) + '/inspect','POST',{}); actionNotice('진단을 완료했습니다.'); }
      catch (e) { actionNotice('진단 실패: ' + e.message,true); }
      finally { pending = false; detail = null; $('detail').hidden = true; await load(); }
    };
    $('plan').onclick = async () => {
      if (!detail || pending || !canInspect()) return;
      const id = selected, v = detail.view;
      pending=true;renderDetail();
      try {await call(url(id)+'/goal-plans','POST',{profile_version:v.profile.version,observation_id:v.observation.id});actionNotice('계획 분석을 비동기로 접수했습니다. 상태 새로고침으로 결과를 확인하세요. 실행 없음');}
      catch(e){actionNotice('계획 요청 실패: '+e.message,true);}
      finally {pending=false;await load();}
    };
    $('dry-run').onclick = async () => {
      if (!detail || pending || capabilities.dry_run !== true) return;
      const id = selected, version = detail.view.profile.version, epoch = generation;
      pending = true; preflight = null; renderDetail(); notice('사전 점검 중… 복구 명령은 실행하지 않습니다.');
      try {
        const result = await call(url(id) + '/recovery/dry-run','POST',{profile_version:version,...(detail.view.profile.goal ? {plan_id:detail.view.grant.plan_id || ''} : {})});
        if (epoch === generation && id === selected && active()) {preflight=result;await fetchDetail(id,epoch);actionNotice('사전 점검 완료 · 실제 복구 실행 없음');}
      } catch (e) {if (epoch === generation) actionNotice('사전 점검 실패: ' + e.message,true);}
      finally {pending=false;renderDetail();if (epoch === generation) notice('상태 조회 완료 · 사전 점검 결과 확인');}
    };
    $('confirm-form').onsubmit = applyReview;
    $('confirm-cancel').onclick = () => { if (!pending) { review = null; $('confirm').close(); } };
    $('confirm').addEventListener('cancel',e => { if (pending) e.preventDefault(); else review = null; });
    document.getElementById('token').addEventListener('input',() => { reset(); load(); });
    window.addEventListener('hashchange',() => { if (active()) load(); else { ++generation; if (!pending && $('confirm').open) $('confirm').close(); } });
    document.addEventListener('visibilitychange',() => { if (!document.hidden) load(); });
    setInterval(() => { if (!document.hidden) load(); },30000);
    await authReady; load();
  });
})();
