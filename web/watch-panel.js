// Presentation only: reuse existing polling and preserve partial updates.
let watchSnapshot={status:{},items:[]};
function watchState(item,status,now=Date.now()){
 const at=new Date(item.at).getTime(),limit=Math.max((status.interval_seconds||60)*3000,180000);
 return !Number.isFinite(at)||now-at>limit?'stale':(['normal','warning','critical'].includes(item.status)?item.status:'unknown');
}
function watchMetric(value){return typeof value==='number'&&Number.isFinite(value)&&value>=0?Math.min(100,value):null;}
function watchSummary(text){return String(text||'').split('\n').map(line=>line.replace(/^\s*(?:[-*]|\d+\.)\s+/,'').replace(/\*\*|`|^#+\s*/g,'').trim()).filter(line=>line&&!/^(관측 사실|원인 추정|권장 조치)[:：]?$/.test(line)).slice(0,2).join(' ');}
function watchElement(tag,cls,text){const el=document.createElement(tag);el.className=cls;if(text!==undefined)el.textContent=text;return el;}
function initWatchPanel(){
 const view=document.getElementById('view-agent');if(!view||document.getElementById('watch-overview'))return;
 const heading=view.querySelector('.section-heading h2');if(heading?.firstChild?.nodeType===3)heading.firstChild.textContent='감시 현황 ';
 const overview=watchElement('div','watch-overview');overview.id='watch-overview';overview.setAttribute('aria-label','현재 감시 요약');
 for(const [id,label] of [['state','감시 상태'],['nodes','최근 노드 상태'],['llm','AI 분석'],['cycle','점검 주기']]){
  const stat=watchElement('div','watch-stat');stat.append(watchElement('span','watch-stat-label',label));const value=watchElement('strong','watch-stat-value','확인 중');value.id='watch-'+id;stat.append(value);overview.append(stat);
 }
 document.getElementById('agent-status').before(overview);
 const toolbar=watchElement('div','watch-toolbar');const input=watchElement('input','watch-search');input.id='watch-search';input.type='search';input.placeholder='노드 이름 검색';input.setAttribute('aria-label','최근 점검 노드 검색');
 const label=watchElement('label','watch-filter-label','상태');label.htmlFor='watch-filter';const filter=watchElement('select','watch-filter');filter.id='watch-filter';
 for(const [value,name] of [['all','전체'],['critical','장애'],['warning','주의'],['normal','정상'],['unknown','근거 부족'],['stale','수집 지연']]){const opt=document.createElement('option');opt.value=value;opt.textContent=name;filter.append(opt);}
 const count=watchElement('span','watch-result-count');count.id='watch-result-count';count.setAttribute('role','status');toolbar.append(input,label,filter,count);document.getElementById('inspection-list').before(toolbar);
 input.addEventListener('input',()=>renderWatchInspections(new Map(watchSnapshot.items.map(i=>[i.host,i])),watchSnapshot.status));filter.addEventListener('change',()=>renderWatchInspections(new Map(watchSnapshot.items.map(i=>[i.host,i])),watchSnapshot.status));
 const access=document.getElementById('agent-node-access'),title=view.querySelector('.agent-node-access-title');
 if(access&&title){const details=watchElement('details','watch-access-details'),summary=watchElement('summary','','에이전트별 접근 기록');details.append(summary);title.before(details);const intro=title.nextElementSibling;details.append(title);if(intro)details.append(intro);details.append(access);}
}
function renderWatchStatus(status,inspections){
 initWatchPanel();const latest=new Map();for(const item of inspections)if(!latest.has(item.host))latest.set(item.host,item);
 const counts={normal:0,warning:0,critical:0,unknown:0,stale:0};for(const item of latest.values())counts[watchState(item,status)]++;
 const hasRun=new Date(status.last_run).getFullYear()>2000;const at=hasRun?new Date(status.last_run).getTime():NaN,stale=Number.isFinite(at)&&Date.now()-at>Math.max((status.interval_seconds||60)*3000,180000);
 const state=document.getElementById('watch-state');state.textContent=status.last_error?'점검 오류':status.running?'노드 점검 중':stale?'점검 지연':hasRun?'다음 점검 대기':'첫 점검 대기';state.dataset.state=status.last_error?'error':status.running?'running':stale?'stale':'idle';
 document.getElementById('watch-nodes').textContent=latest.size?`정상 ${counts.normal} · 주의 ${counts.warning} · 장애 ${counts.critical}`:'수집 기록 없음';
 document.getElementById('watch-nodes').title=`근거 부족 ${counts.unknown} · 수집 지연 ${counts.stale}`;
 document.getElementById('watch-llm').textContent=!status.ai_configured?'규칙 기반 점검':status.last_ai_error?'최근 분석 오류':status.last_ai_success?'최근 분석 성공':'응답 확인 대기';
 document.getElementById('watch-llm').dataset.state=status.last_ai_error?'error':'idle';
 document.getElementById('watch-cycle').textContent=`${status.interval_seconds||'—'}초마다`;
 const line=document.getElementById('agent-status');line.textContent=(hasRun?'마지막 점검 '+new Date(status.last_run).toLocaleString('ko-KR'):'아직 완료한 점검 없음')+` · 근거 부족 ${counts.unknown}대 · 수집 지연 ${counts.stale}대`;
 if(status.last_error||status.last_ai_error){line.textContent+=' · '+(status.last_error||status.last_ai_error);line.dataset.state='error';}else line.dataset.state='normal';
}
function renderWatchInspections(latest,status){
 initWatchPanel();watchSnapshot={status,items:[...latest.values()]};
 const query=document.getElementById('watch-search').value.trim().toLowerCase(),filter=document.getElementById('watch-filter').value;
 const items=watchSnapshot.items.filter(item=>(!query||item.host.toLowerCase().includes(query))&&(filter==='all'||watchState(item,status)===filter));
 if(typeof nodeWorkSnapshot!=='undefined')items.sort((a,b)=>Number(!!nodeWorkSnapshot.get(b.host)?.active)-Number(!!nodeWorkSnapshot.get(a.host)?.active));
 document.getElementById('watch-result-count').textContent=`${items.length} / ${latest.size}대`;
 const list=partialRegion('inspection-list');
 for(const item of items){
  const state=watchState(item,status),label={normal:'정상',warning:'주의',critical:'장애',unknown:'근거 부족',stale:'수집 지연'}[state];
  const card=watchElement('article','inspection-card watch-node '+state);card.dataset.key=item.host;
  const head=watchElement('div','watch-node-head'),identity=watchElement('div','watch-node-identity');identity.append(watchElement('span','watch-node-icon',{normal:'✓',warning:'!',critical:'!',unknown:'?',stale:'◷'}[state]),watchElement('strong','',item.host));head.append(identity,watchElement('span','watch-node-state',label));card.append(head);
  card.append(watchElement('small','watch-node-time',new Date(item.at).toLocaleString('ko-KR')+' · '+inspectionAIText(item,status.ai_configured)));
  const metrics=watchElement('div','watch-metrics');for(const [key,name] of [['cpu_percent','CPU'],['memory_percent','메모리'],['disk_percent','디스크']]){
   const value=watchMetric(item.metrics?.[key]),metric=watchElement('div','watch-metric');metric.append(watchElement('span','',name),watchElement('strong','',value===null?'—':value.toFixed(1)+'%'));
   const bar=watchElement('span','watch-meter');bar.setAttribute('aria-hidden','true');bar.style.setProperty('--level',(value||0)+'%');if(value!==null&&value>=85)bar.classList.add('high');metric.append(bar);metrics.append(metric);
  }card.append(metrics);if(typeof nodeWorkBlock==='function')card.append(nodeWorkBlock(item.host));
  const summary=watchElement('p','analysis watch-analysis',watchSummary(item.analysis)||'수집된 서비스 상태와 지표를 기준으로 점검했습니다.');card.append(summary);
  const details=watchElement('details','watch-evidence'),caption=watchElement('summary','','분석 · 근거 '+(item.evidence||[]).length+'건');details.append(caption);
  details.append(watchElement('p','',item.analysis||'AI 분석 결과가 없습니다. 아래 수집 근거를 확인하세요.'));
  const uncertainty=inspectionUncertainty(item);if(uncertainty)details.append(watchElement('small','',uncertainty));
  for(const ev of (item.evidence||[]).slice(-8)){details.append(watchElement('p','',`${ev.source} · ${ev.message}`));}card.append(details);list.append(card);
 }
 if(!items.length)list.append(watchElement('p','watch-empty',latest.size?'검색 조건에 맞는 노드가 없습니다.':'저장된 점검 기록이 없습니다.'));
 commitPartial(list);
}
document.addEventListener('DOMContentLoaded',initWatchPanel);
