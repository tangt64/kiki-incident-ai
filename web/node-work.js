let nodeWorkSnapshot=new Map(),nodeWorkAvailable=false;
const workLabels={idle:'대기',queued:'작업 대기열',checking:'🔎 점검 중',analyzing:'🧠 분석 중',auditing:'🛡 감사 중',executing:'⚙ 복구 실행 중',verifying:'✓ 복구 검증 중',blocked:'미해결 작업 · 처리 보류',ready:'실행 대기'};
function nodeWorkElapsed(at,now=Date.now()){const n=Math.max(0,Math.floor((now-new Date(at).getTime())/1000));return Number.isFinite(n)?n<60?n+'초':Math.floor(n/60)+'분 '+n%60+'초':'시간 확인 중';}
function nodeWorkBlock(host){
 const row=nodeWorkSnapshot.get(host),box=document.createElement('div');box.className='node-work-view';
 if(!nodeWorkAvailable){box.textContent='작업 상태 확인 불가 · 이전 기록을 현재 활동으로 표시하지 않습니다.';box.dataset.state='unknown';return box;}
 if(!row){box.textContent='작업 상태 확인 대기';return box;}
 box.dataset.state=row.active?'active':row.stage;const head=document.createElement('strong');head.textContent=(workLabels[row.stage]||row.stage)+(row.active?' · '+nodeWorkElapsed(row.started_at):'');box.append(head);
 const role={observer:'검사',proposer:'조치',auditor:'감사',executor:'실행',autopilot:'오토파일럿'}[row.role]||row.role;
 if(row.active){const text=document.createElement('small');text.textContent=[role&&role+' 에이전트',row.engine,row.unit||row.action].filter(Boolean).join(' · ');box.append(text);}
 
 if(row.last_result){const recent=document.createElement('small');recent.className='node-work-recent';recent.textContent='최근 결과: '+row.last_result+(row.last_at?' · '+new Date(row.last_at).toLocaleString('ko-KR'):'');box.append(recent);}
 if(row.incident_id||row.history?.length){const detail=document.createElement('details'),caption=document.createElement('summary');caption.textContent=row.stage==='blocked'?'보류 이유 · 작업 기록':'작업 단계 · 기록';detail.append(caption);
  if(row.unit){const target=document.createElement('p');target.textContent='작업 대상: '+row.unit;detail.append(target)}
  if(!row.active&&row.reason){const why=document.createElement('p');why.textContent=row.reason;detail.append(why);if(row.next){const next=document.createElement('p');next.textContent='다음 조치: '+row.next;detail.append(next)}}
  for(const event of row.history||[]){const line=document.createElement('p');line.textContent=new Date(event.at).toLocaleTimeString('ko-KR')+' · '+(workLabels[event.stage]||event.stage)+' · '+event.result;detail.append(line);}
  const link=document.createElement('a');link.href='#autopilot-history';link.textContent='자동 작업 기록 보기';detail.append(link);box.append(detail);
 }return box;
}
function renderNodeWork(rows){nodeWorkAvailable=true;nodeWorkSnapshot=new Map(rows.map(row=>[row.host,row]));updateNodeWorkCards();if(typeof watchSnapshot!=='undefined'&&watchSnapshot.items.length)renderWatchInspections(new Map(watchSnapshot.items.map(i=>[i.host,i])),watchSnapshot.status);}
function updateNodeWorkCards(){for(const card of document.querySelectorAll('#nodes .node[data-host]')){const block=nodeWorkBlock(card.dataset.host),old=card.querySelector('.node-work-view');if(old){if(old.outerHTML!==block.outerHTML){const opened=old.querySelector('details')?.open;const details=block.querySelector('details');if(details)details.open=!!opened;old.replaceWith(block)}}else card.append(block);}}
function nodeWorkUnavailable(){nodeWorkAvailable=false;updateNodeWorkCards();if(typeof watchSnapshot!=='undefined'&&watchSnapshot.items.length)renderWatchInspections(new Map(watchSnapshot.items.map(i=>[i.host,i])),watchSnapshot.status);}
