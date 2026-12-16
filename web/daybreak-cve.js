/* OS package vulnerability evidence is separate from configuration findings. */
(() => {
 'use strict';
 const advisoryStates={fixed:'수정판 제공 · 설치 버전 업데이트 필요',affected:'영향 있음',fix_deferred:'수정 보류',end_of_life:'지원 종료',will_not_fix:'수정 계획 없음',under_investigation:'조사 중',unknown:'정보 없음'};
 const states={complete:'검사 완료',disabled:'꺼짐',unavailable:'검사기 미준비',stale:'DB 시각 확인 필요',unsupported:'지원 제한',error:'검사 실패'};
 const make=(tag,text)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n};
 window.daybreakCoverage=s=>{
  const records=s.results||[];
  const rows=s.scope?records.filter(r=>Object.hasOwn(s.scope,r.host)&&s.scope[r.host]===r.address):records;
  const total=s.scope?Object.keys(s.scope).length:rows.length;
  if(!total)return (s.policy?.cve_enabled===false?'CVE 검사 꺼짐':'CVE 검사')+' · '+(s.scope?'정책 대상 없음':'검사 기록 없음');
  if(!rows.length)return (s.policy?.cve_enabled===false?'CVE 검사 꺼짐':'CVE 검사')+' · 정책 대상 '+total+'대 · 검사 기록 없음';
  const complete=rows.filter(r=>!r.error&&r.cve_scan?.state==='complete');
  const limited=rows.filter(r=>!r.error&&r.cve_scan?.state==='unsupported'&&r.cve_scan.package_count>0);
  const risks=[...complete,...limited].reduce((sum,r)=>sum+(r.cve_scan.by_severity?.CRITICAL||0)+(r.cve_scan.by_severity?.HIGH||0),0);
  const label=s.scope?'정책 대상':'기록 기준';
  return (s.policy?.cve_enabled===false?'CVE 검사 꺼짐 · 최근 결과 · ':'CVE ') +label+' 검사 완료 '+complete.length+'/'+total+'대'+(limited.length?' · 지원 제한 '+limited.length+'대':'')
   +(risks||complete.length?' · 확인된 긴급/높음 '+risks+'건':' · 위험 건수 확인 불가');
 };
 window.daybreakCVESummary=c=>c?'CVE '+(states[c.state]||'확인 불가')+(c.state==='complete'?' · '+c.total+'건 (긴급 '+(c.by_severity?.CRITICAL||0)+' · 높음 '+(c.by_severity?.HIGH||0)+')':' · 탐지 범위 확인 필요'):'CVE 미검사';
 window.renderDaybreakCVE=c=>{
  const box=make('section');box.className='daybreak-cve';box.append(make('h4','설치 패키지 CVE'));
  if(!c){box.append(make('p','이 기록에는 CVE 검사 결과가 없습니다. 설정에서 활성화한 뒤 재검사하세요.'));return box}
  const status=make('p',window.daybreakCVESummary(c));status.dataset.state=c.state;status.className='daybreak-cve-state';box.append(status);
  box.append(make('p',c.reason||'설치 OS 패키지와 로컬 취약점 DB를 대조한 결과입니다. 전체 취약점 부재를 보증하지 않습니다.'));
  const update=c.db_update||{};
  const facts=make('dl');facts.className='cve-db-facts';
  const fact=(name,value)=>facts.append(make('dt',name),make('dd',value));
  if(c.state!=='disabled'){
   fact('유닛 저장소',update.repository==='default'?'Trivy 기본 저장소':!update.repository||update.repository==='unknown'?'확인 불가':update.repository);
   if(update.reload_pending)fact('설정 적용','유닛 다시 읽기 필요');
   const outcome={success:'성공',failed:'실패',running:'실행 중',unknown:'확인 불가'};
   fact('DB 갱신 작업', (outcome[update.state]||'확인 불가')+(update.finished_at?' · '+update.finished_at:''));
   fact('DB 기준 시각',Number.isFinite(Date.parse(c.db_updated_at))?new Date(c.db_updated_at).toLocaleString('ko-KR'):'확인 불가');
   if(c.package_count>0)fact('검사 범위',[c.os_family,c.os_version].filter(Boolean).join(' ')+' · 패키지 '+c.package_count+'개');
   if(c.scanner_version)fact('검사기','Trivy '+c.scanner_version);
   box.append(facts);
  }
  if(c.state!=='complete'&&!(c.state==='unsupported'&&c.package_count>0&&c.total>0))return box;
  box.append(make('p','CRITICAL '+(c.by_severity?.CRITICAL||0)+' · HIGH '+(c.by_severity?.HIGH||0)+' · MEDIUM '+(c.by_severity?.MEDIUM||0)+' · LOW '+(c.by_severity?.LOW||0)+' · UNKNOWN '+(c.by_severity?.UNKNOWN||0)));
  if(c.truncated)box.append(make('p','전체 '+c.total+'건 중 심각도순 최대 200건을 보관했습니다. 검색·필터는 보관한 결과 범위에 적용됩니다.'));
  const controls=make('div');controls.className='form-actions';const query=make('input');query.type='search';query.placeholder='CVE 번호 또는 패키지 검색';query.setAttribute('aria-label','CVE 또는 패키지 검색');
  const severity=make('select');severity.setAttribute('aria-label','CVE 심각도');for(const s of ['전체','CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN']){const option=make('option',s);option.value=s;severity.append(option)}controls.append(query,severity);box.append(controls);
  const list=make('div'),pager=make('div');pager.className='form-actions';const previous=make('button','이전 CVE'),next=make('button','다음 CVE'),position=make('span');previous.type=next.type='button';pager.append(previous,position,next);box.append(list,pager);let page=0;
  function render(){const needle=query.value.toLowerCase(),rows=(c.vulnerabilities||[]).filter(v=>(severity.value==='전체'||v.severity===severity.value)&&(v.cve+' '+v.package).toLowerCase().includes(needle));page=Math.max(0,Math.min(page,Math.ceil(rows.length/20)-1));list.replaceChildren();for(const v of rows.slice(page*20,page*20+20)){const row=make('article');row.className='daybreak-cve-row';row.dataset.severity=v.severity;const title=make('strong',v.cve+' · '+v.severity);row.append(title,make('p',v.package+' · 설치 '+v.installed_version),make('p','수정 버전: '+(v.fixed_version||'제공 정보 없음')+' · '+(advisoryStates[v.status]||'공급자 상태 '+v.status)),make('p',v.title),make('small','출처: '+v.source));if(/^CVE-\d{4}-\d{4,}$/.test(v.cve)){const link=make('a','CVE 상세');link.href='https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(v.cve);link.target='_blank';link.rel='noopener noreferrer';row.append(link)}list.append(row)}if(!rows.length)list.append(make('p','이 검사·필터 범위에서 CVE 발견 사항이 없습니다.'));position.textContent=(page+1)+' / '+Math.max(1,Math.ceil(rows.length/20))+' · '+rows.length+'건';previous.disabled=page===0;next.disabled=(page+1)*20>=rows.length}
  query.oninput=severity.onchange=()=>{page=0;render()};previous.onclick=()=>{page--;render()};next.onclick=()=>{page++;render()};render();return box;
 };
})();
