(() => {
  'use strict';

  const $ = id => document.getElementById(id);
  const stages = [
    { icon: '◉', label: '감지', tag: 'JOURNAL · METRICS', title: '이상 신호를 감지합니다', role: 'collector' },
    { icon: '◇', label: '연결', tag: 'CORRELATION', title: '근거를 하나의 Incident로 묶습니다', role: 'collector' },
    { icon: '⌕', label: '검사', tag: 'OBSERVER', title: '검사 에이전트가 원인을 좁힙니다', role: 'observer' },
    { icon: '⚒', label: '제안', tag: 'PROPOSER', title: '조치 에이전트가 런북을 제안합니다', role: 'proposer' },
    { icon: '⬡', label: '감사', tag: 'AUDITOR', title: '감사 에이전트가 근거와 위험을 확인합니다', role: 'auditor' },
    { icon: '▣', label: '실행', tag: 'APPROVED RUNBOOK', title: '승인된 절차를 실행합니다', role: 'executor' },
    { icon: '✓', label: '검증', tag: 'VERIFICATION', title: '서비스 상태를 다시 확인합니다', role: 'observer' },
  ];
  const scenarios = [
    {
      name: '서비스 장애', host: 'rocky-app-01', unit: 'web-api.service', severity: '장애',
      evidence: ['journal: web-api.service entered failed state', 'systemctl: web-api.service = failed', '최근 5분 HTTP 오류율 38%', '조치 후보: 서비스 상태 확인 후 재시작', '감사: 원인 로그·승인·롤백 경로 확인', 'systemctl restart web-api.service', '검증: active · HTTP 오류율 정상화'],
      description: ['애플리케이션 서비스가 종료됐습니다. journal 오류와 메트릭을 함께 확인합니다.', '동일 노드·서비스의 이벤트를 묶어 중복 알림을 줄입니다.', '종료 시각과 오류 증가 시점이 일치합니다. 서비스 실패가 주된 원인으로 보입니다.', '최근 journal을 보존하고 서비스 재시작과 상태 확인을 제안합니다.', '재시작은 일시적인 복구일 수 있습니다. 반복 실패 여부를 반드시 확인해야 합니다.', '담당자 승인과 사전 점검을 거친 복구 절차가 실행되는 장면입니다.', '서비스가 active이고 오류율이 낮아진 것을 확인해 완료합니다.'],
      dialogue: [null, null, ['검사', 'journal의 실패 시점과 HTTP 오류 급증이 겹칩니다. 서비스 상태를 먼저 확인하겠습니다.'], ['조치', '재시작을 제안합니다. 실행 전에 상태와 최근 로그를 보존하겠습니다.'], ['감사', '동의합니다. 다만 재시작 후 다시 실패하면 자동 반복은 중단하고 원인을 조사해야 합니다.'], ['운영자', '근거와 사전 점검을 확인했습니다. 이번 조치를 승인합니다.'], ['검사', '서비스가 active입니다. 오류율도 기준 아래로 돌아왔습니다.']],
      code: '---\n- hosts: rocky-app-01\n  tasks:\n    - name: Restore reviewed service\n      ansible.builtin.systemd_service:\n        name: web-api.service\n        state: restarted\n    - name: Verify active state\n      ansible.builtin.command: systemctl is-active web-api.service\n      changed_when: false',
    },
    {
      watchOnly:true, name: '자원 경고', host: 'rocky-db-02', unit: 'node-exporter.service', severity: '주의',
      evidence: ['Prometheus: 메모리 사용률 91%', 'journal: OOM 징후 없음', '최근 15분 증가 추세', '제안: 상위 메모리 프로세스 조사', '감사: 근거 부족, 변경 명령 보류', '읽기 전용 점검만 수행', '검증: 증가 추세 멈춤 · 관찰 지속'],
      description: ['메모리 사용률이 임계값을 넘었습니다. 즉시 장애로 단정하지 않습니다.', '메트릭과 journal 기록을 같은 노드의 한 경고로 연결합니다.', 'OOM 기록은 없습니다. 어떤 프로세스가 늘었는지 추가 근거가 필요합니다.', '상위 프로세스와 메모리 추이를 읽기 전용으로 조사하자고 제안합니다.', '서비스 재시작에는 반대합니다. 원인과 대상이 확인되지 않았습니다.', '변경 없이 조사 명령만 실행하고 결과를 Incident에 남깁니다.', '사용률 추이를 다시 확인합니다. 위험이 지속되면 담당자에게 전달합니다.'],
      dialogue: [null, null, ['검사', '메모리 사용률은 높지만 OOM은 없습니다. 범인 프로세스는 아직 모릅니다.'], ['조치', '캐시를 정리하거나 서비스를 재시작하면 빠를 수 있습니다.'], ['감사', '반대합니다. 원인 근거가 없고 캐시 정리는 성능을 악화시킬 수 있습니다. 먼저 읽기 전용 조사만 하세요.'], ['운영자', '감사 의견을 채택합니다. 변경 명령 없이 상태만 점검합니다.'], ['검사', '증가 추세가 멈췄습니다. 경고 상태로 계속 관찰합니다.']],
      code: '# 읽기 전용 조사 예시\nfree -m\nps -eo pid,comm,%mem --sort=-%mem | head -15\njournalctl -p warning -n 50 --no-pager',
    },
    {
      name: '런북 복구', host: 'rocky-lab-03', unit: 'demo-worker.service', severity: '장애',
      evidence: ['systemd: demo-worker.service = failed', 'journal: exit-code 1', 'SSH 점검: 원격 failed 확인', 'Ansible · Shell · OpenTofu 대응안 생성', '감사: 대상·지문·승인 확인', '사전 점검 0 · 실행 0', '원격 상태: inactive · Incident 완료'],
      description: ['실습 노드의 전용 서비스가 실패했습니다.', '원격 상태와 journal 근거를 Incident에 연결합니다.', '실패 상태가 확인됐고 복구 대상 서비스가 명확합니다.', '동일한 검증된 조치를 세 가지 실행 형식으로 제공합니다.', '대상 노드와 생성물 지문을 확인합니다. 승인 없는 실행은 허용하지 않습니다.', '선택한 엔진으로 점검한 뒤 승인된 조치를 실행합니다.', 'SSH로 실패 상태가 해제됐는지 확인하고 완료 기록을 남깁니다.'],
      dialogue: [null, null, ['검사', '원격 systemd에서 failed를 확인했습니다. 실습 전용 서비스입니다.'], ['조치', 'Ansible, Shell, OpenTofu 중 실행 방식을 선택할 수 있습니다.'], ['감사', '찬성합니다. 대상과 지문이 일치하고 사전 점검이 성공한 경우에만 실행하세요.'], ['운영자', 'Ansible 방식을 승인하고 실행하겠습니다.'], ['검사', '원격 상태가 inactive입니다. 실패 상태 정리를 확인했습니다.']],
      code: '---\n- hosts: rocky-lab-03\n  tasks:\n    - name: Clear failed training unit\n      ansible.builtin.command:\n        argv: [systemctl, reset-failed, demo-worker.service]\n    - name: Verify cleared state\n      ansible.builtin.command:\n        argv: [systemctl, is-failed, demo-worker.service]\n      changed_when: false',
    },
  ];

  scenarios.push({
    name:'오토파일럿 · 복구 우선',host:'rocky-api-04',unit:'payment-api.service',severity:'심각',repairFirst:true,
    evidence:['journal: payment-api.service 실패 · 사용자 요청 중단','실행 가능한 심각 장애를 대기열 첫 번째에 배치','SSH: failed 확인 · 등록 노드와 최신 근거 일치','승인된 서비스 재시작 런북 선택 · 추가 토론 대기 생략','감사 통과 · 대상·지문·승인·반복 실행 제한 유지','실행 에이전트 → rocky-api-04:22 · Ansible 실행','시연 검증: active 확인 · 반복 실패 점검 필요'],
    description:['장애 복구 우선 모드에서 사용자 요청 중단이 감지됐습니다.','승인·감사 조건을 만족하는 심각 장애를 자원 경고보다 먼저 처리합니다.','검사 에이전트가 SSH로 현재 실패 상태와 대상 주소를 확인합니다.','추가 LLM 토론을 기다리지 않고 승인된 복구 절차를 우선 준비합니다.','감사 조건을 통과해야 실행합니다. 복구 우선 모드도 승인이나 근거를 생략하지 않습니다.','실행 에이전트가 지정 노드에 접근해 사전 점검 후 승인된 런북을 한 번 실행합니다.','active 검증 성공을 기록합니다. 실제 운영의 해결 확정은 담당자 확인과 별도로 구분합니다.'],
    dialogue:[null,['오토파일럿','실행 가능한 심각 장애를 먼저 처리하겠습니다. 메모리 경고는 뒤에서 조사합니다.'],['검사','대상 노드와 서비스의 현재 실패 상태를 확인했습니다.'],['조치','승인된 재시작 런북이 있습니다. 복구 우선 모드로 실행 준비를 시작합니다.'],['감사','최신 근거·대상·담당자·복구안 승인이 일치합니다. 사전 점검을 허용합니다.'],['실행','rocky-api-04:22에 SSH로 연결합니다. Ansible 사전 점검을 통과한 파일을 실행합니다.'],['오토파일럿','active 검증이 성공했습니다. 같은 장애의 반복 실행은 차단하고 결과를 기록합니다.']],
    code:'---\n- hosts: rocky-api-04\n  become: true\n  tasks:\n    - ansible.builtin.systemd_service:\n        name: payment-api.service\n        state: restarted\n    - ansible.builtin.command: systemctl is-active payment-api.service\n      changed_when: false'
  },{
    name:'복구 우선 · 실행 보류',host:'rocky-db-05',unit:'database.service',severity:'심각',repairFirst:true,blocked:true,
    evidence:['journal: database.service 실패 · configuration error','심각 장애지만 안전한 재시작 후보에서 제외','SSH 조사: 설정 파일 검증 실패','재시작으로 해결되지 않는 오류 · 설정 복구 조사 필요','감사 차단: 검증된 변경 절차 없음','원격 변경 명령 미실행 · 보류 사유 기록','담당자 조사 필요 · 장애 미해결 유지'],
    description:['복구 우선 모드에서도 모든 장애를 즉시 해결할 수는 없습니다.','심각도보다 실제 실행 조건을 먼저 확인합니다. 다른 실행 가능한 복구는 계속 진행합니다.','설정 오류가 있어 서비스 재시작만으로 해결되지 않습니다.','검증된 설정 복구 절차가 없으므로 변경을 제안하지 않습니다.','감사 에이전트가 실행을 차단하고 구체적인 보류 이유를 기록합니다.','실행 에이전트는 원격 변경을 하지 않습니다. 작업 기록에는 실행 보류로 표시합니다.','정상으로 표시하지 않고 미해결로 유지합니다. 담당자에게 원인과 다음 조사 항목을 전달합니다.'],
    dialogue:[null,['오토파일럿','이 장애는 실행 조건이 부족합니다. 다른 실행 가능한 복구를 먼저 처리하겠습니다.'],['검사','설정 파일 오류를 확인했습니다. 재시작으로 해결되지 않습니다.'],['조치','설정 조사 절차가 필요합니다. 검증되지 않은 설정을 자동으로 덮어쓰지 않겠습니다.'],['감사','현재 자동 실행에 반대합니다. 복구 우선 모드여도 검증된 절차가 없습니다.'],['실행','원격 변경을 실행하지 않았습니다. 보류 사유와 대상 노드를 기록합니다.'],['오토파일럿','미해결 상태로 유지합니다. 담당자는 설정 검사 결과를 확인하고 복구안을 검토하세요.']],
    code:'# 시연용 읽기 전용 조사 예시\nsystemctl status database.service --no-pager\njournalctl -u database.service -n 50 --no-pager\n# 설정 변경 및 재시작은 실행 보류'
  });
  const incidentStates = ['수집 중', '접수', '분석 완료', '대응안 생성', '승인 검토', '실행 완료', '검증 완료'];
  const incidentActions = ['근거 수집', '중복 이벤트 연결', '원인 분석', '런북 검토', '감사·승인 확인', '점검·실행 기록', '원격 상태 검증'];

  let scenarioIndex = 0;
  let stageIndex = 0;
  let cycles = 1;
  let running = true;
  let timer = null;
  let initialized = false;

  function active() { return location.hash === '#demo' && !document.hidden && $('demo-legacy').open; }
  function schedule() {
    clearTimeout(timer);
    if (running && active()) timer = setTimeout(advance, Number($('demo-speed').value));
  }
  function render() {
    const scenario = scenarios[scenarioIndex];
    const stage = stages[stageIndex];
    $('demo-loop-scenario').value=String(scenarioIndex);$('demo-policy').textContent=scenario.repairFirst?'시연 정책: 장애 복구 우선 · 최신 근거·승인·감사 유지 · 같은 장애 자동 실행 1회':'시연 정책: 근거 기반 검토 · 점검·승인 후 실행';const queue=partialRegion('demo-repair-queue');for(const [name,state] of (scenario.repairFirst?[[scenario.host,scenario.blocked?'실행 보류 · 설정 오류':'1순위 · 심각 장애 복구'],['rocky-db-02','다음 조사 · 자원 경고']]:[[scenario.host,'현재 시나리오']])){const row=document.createElement('div');row.className='auto-stat';const label=document.createElement('span'),status=document.createElement('strong');label.textContent=name;status.textContent=state;row.append(label,status);queue.append(row)}commitPartial(queue);
    $('demo-scenario-name').textContent = scenario.name;
    $('demo-cycle-count').textContent = `${cycles}회차 · ${scenario.host}`;
    $('demo-loop-label').textContent = running ? '자동 재생 중' : '일시정지';
    $('demo-play').textContent = running ? '일시정지' : '계속 재생';
    $('demo-play').setAttribute('aria-label', running ? '데모 일시정지' : '데모 계속 재생');
    $('demo-stage-number').textContent = `${String(stageIndex + 1).padStart(2, '0')} / 07`;
    $('demo-stage-tag').textContent = stage.tag;
    $('demo-stage-icon').textContent = stage.icon;
    $('demo-stage-title').textContent = scenario.blocked&&stageIndex>=4?['감사 조건 미충족 · 실행 보류','원격 변경 미실행 · 사유 기록','장애 미해결 · 담당자 조사 필요'][stageIndex-4]:stage.title;
    $('demo-stage-description').textContent = scenario.description[stageIndex];
    $('demo-evidence').textContent = `${scenario.host} · ${scenario.evidence[stageIndex]}`;
    $('demo-progress-fill').style.width = `${(stageIndex + 1) / stages.length * 100}%`;
    $('view-demo').querySelector('.demo-progress').setAttribute('aria-valuenow', String(stageIndex + 1));
    $('demo-code-title').textContent = scenario.blocked&&stageIndex>=4?'변경 실행 보류 · 읽기 전용 조사 예시':stageIndex < 3 ? '대응안 준비 중' : stageIndex === 4 ? '감사 검토 중' : stageIndex === 5 ? '승인된 실행 예시' : '검증 완료 · 실행 예시';
    $('demo-code').textContent = stageIndex < 3 ? '# 근거가 모이면 대응 절차를 표시합니다.' : scenario.code;
    $('demo-pipeline').replaceChildren(...stages.map((entry, index) => {
      const node = document.createElement('div');
      node.className = `demo-pipeline-step${index < stageIndex ? ' done' : ''}${index === stageIndex ? ' current' : ''}`;
      node.innerHTML = `<span aria-hidden="true">${entry.icon}</span><small>${entry.label}</small>`;
      return node;
    }));
    const box = $('demo-dialogue');
    box.replaceChildren();
    for (let i = 2; i <= stageIndex; i++) {
      const line = scenario.dialogue[i];
      if (!line) continue;
      const item = document.createElement('div');
      item.className = `demo-speech ${stages[i].role}`;
      const speaker = document.createElement('strong');
      speaker.textContent = `${({ 검사: '⌕', 조치: '⚒', 감사: '⬡', 운영자: '▣', 실행:'▶', 오토파일럿:'🤖' })[line[0]]} ${line[0]}`;
      const text = document.createElement('p');
      text.textContent = line[1];
      item.append(speaker, text);
      box.append(item);
    }
    if($('demo-order').value==='random'){const line=document.createElement('div');line.className='demo-speech chaos';const title=document.createElement('strong'),text=document.createElement('p');title.textContent='😈 카오스 에이전트 · 시뮬레이션';text.textContent=stageIndex<6?'무작위 시나리오: '+scenario.host+'의 '+scenario.name+'를 만들었어요. 복구 과정은 시연 데이터입니다.':'이번 시연이 끝났어요. 다음 무작위 장애를 준비합니다.';line.append(title,text);box.append(line);if(stageIndex>=2){const pilot=document.createElement('div');pilot.className='demo-speech autopilot';pilot.textContent=scenario.blocked?'🤖 실행 보류 · 미해결 유지':scenario.watchOnly?'🤖 자원 경고 관찰 · 변경 보류':'🤖 0% 목표로 자동 운행중 · 시뮬레이션';box.append(pilot)}}
    if (!box.childElementCount) box.textContent = '근거가 수집되면 에이전트 검토가 시작됩니다.';
    box.scrollTop = box.scrollHeight;
    $('demo-intro').textContent = `${scenario.host} · ${scenario.unit} · ${scenario.severity} · 전체 대응 흐름을 반복 재생합니다.`;
    const incidentState = scenario.blocked&&stageIndex>=4?'실행 보류 · 미해결':scenario.watchOnly && stageIndex === 6 ? '관찰 중' : incidentStates[stageIndex];
    $('demo-incident-id').textContent = `DEMO-${String(scenarioIndex + 1).padStart(3, '0')} · ${cycles}회차`;
    $('demo-incident-title').textContent = `${scenario.host} · ${scenario.name}`;
    $('demo-incident-status').textContent = incidentState;
    $('demo-incident-status').dataset.state = scenario.blocked&&stageIndex>=4?'blocked':stageIndex === 6 ? scenario.watchOnly ? 'watching' : 'resolved' : stageIndex >= 5 ? 'executing' : 'open';
    $('demo-incident-host').textContent = scenario.host;
    $('demo-incident-unit').textContent = scenario.unit;
    $('demo-incident-evidence').textContent = `${Math.min(stageIndex + 1, 6)}건 · ${scenario.severity}`;
    $('demo-incident-action').textContent = scenario.blocked&&stageIndex>=4?'변경 미실행 · 담당자 조사 필요':scenario.watchOnly && stageIndex >= 4 ? '변경 보류 · 읽기 전용 조사' : incidentActions[stageIndex];
    const timeline = $('demo-incident-timeline');
    timeline.replaceChildren();
    for (let index = 0; index <= stageIndex; index++) {
      const item = document.createElement('li');
      const marker = document.createElement('span');
      marker.textContent = String(index + 1).padStart(2, '0');
      const detail = document.createElement('span');
      detail.textContent = `${stages[index].label} · ${scenario.blocked&&index>=4?'실행 보류 · 미해결':index === 6 && scenario.watchOnly ? '관찰 지속' : incidentActions[index]}`;
      item.className = index === stageIndex ? 'current' : '';
      item.append(marker, detail);
      timeline.append(item);
    }
  }
  function advance() {
    if (stageIndex < stages.length - 1) stageIndex++;
    else {
      stageIndex = 0;
      scenarioIndex = $('demo-order').value==='random' ? (scenarioIndex+1+Math.floor(Math.random()*(scenarios.length-1)))%scenarios.length : (scenarioIndex + 1) % scenarios.length;
      if (scenarioIndex === 0) cycles++;
    }
    render();
    schedule();
  }
  function onLocationChange() {
    if (active()) {
      if (!initialized) { initialized = true; render(); }
      schedule();
    } else clearTimeout(timer);
  }
  for(const [index,scenario] of scenarios.entries()){const option=document.createElement('option');option.value=String(index);option.textContent=scenario.name;$('demo-loop-scenario').append(option)}
  $('demo-loop-scenario').addEventListener('change',()=>{clearTimeout(timer);scenarioIndex=Number($('demo-loop-scenario').value);stageIndex=0;render();schedule()});
  $('demo-play').addEventListener('click', () => { running = !running; render(); schedule(); });
  $('demo-next').addEventListener('click', advance);
  $('demo-reset').addEventListener('click', () => { clearTimeout(timer); scenarioIndex=0; stageIndex=0; cycles=1; running=true; render(); schedule(); });
  $('demo-speed').addEventListener('change', schedule);
  $('demo-fullscreen').addEventListener('click', async () => {
    if (document.fullscreenElement) await document.exitFullscreen();
    else await $('view-demo').requestFullscreen();
  });
  document.addEventListener('fullscreenchange', () => { $('demo-fullscreen').textContent = document.fullscreenElement ? '전체 화면 종료' : '전체 화면'; });
  document.addEventListener('visibilitychange', onLocationChange);
  window.addEventListener('hashchange', onLocationChange);
  $('demo-legacy').addEventListener('toggle', onLocationChange);
  onLocationChange();
})();
