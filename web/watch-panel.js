// Presentation only: reuse existing polling and preserve partial updates.
let watchSnapshot={status:{},items:[]};
let watchPage=0,watchSelectedHost='';
function watchState(item,status,now=Date.now()){
 if(item.status==='unknown'&&new Date(item.at).getFullYear()<2000)return 'unknown';
 const at=new Date(item.at).getTime(),limit=status.inspection_freshness_seconds>0?status.inspection_freshness_seconds*1000:Math.max((status.interval_seconds||60)*3000,180000);
 return !Number.isFinite(at)||now-at>limit?'stale':(['normal','warning','critical'].includes(item.status)?item.status:'unknown');
}
function watchInterval(seconds){
 if(!Number.isFinite(seconds)||seconds<=0)return '—';
 if(seconds%3600===0)return seconds/3600+'시간';
 return seconds%60===0?seconds/60+'분':seconds+'초';
}
function watchMetric(value){return typeof value==='number'&&Number.isFinite(value)&&value>=0?Math.min(100,value):null;}
function watchSummary(text){return String(text||'').split('\n').map(line=>line.replace(/^\s*(?:[-*]|\d+\.)\s+/,'').replace(/\*\*|`|^#+\s*/g,'').trim()).filter(line=>line&&!/^(관측 사실|원인 추정|권장 조치)[:：]?$/.test(line)).slice(0,2).join(' ');}
function watchFleetPage(items,status,options){
 const {query='',filter='all',group='all',selectedHost='',works=new Map()}=options,active=h=>!!works.get(h)?.active;
 const grouped=items.filter(i=>(!selectedHost||i.host===selectedHost)&&(!query||i.host.toLowerCase().includes(query))&&(typeof fleetMatches!=='function'||fleetMatches(i.host,document.getElementById('fleet-dimension')?.value||'',document.getElementById('fleet-dimension')?.value==='favorite'?'yes':document.getElementById('fleet-value')?.value||''))&&(filter==='all'||watchState(i,status)===filter)&&(group==='all'||group==='active'&&active(i.host)||group==='attention'&&watchState(i,status)!=='normal'));
 const priority=i=>(active(i.host)?10:0)+({critical:5,warning:4,stale:3,unknown:2,normal:1}[watchState(i,status)]||0);
 grouped.sort((a,b)=>priority(b)-priority(a)||a.host.localeCompare(b.host,undefined,{numeric:true}));
 const page=Math.max(0,Math.min(options.page||0,Math.ceil(grouped.length/12)-1));return {grouped,page,items:grouped.slice(page*12,(page+1)*12)};
}
function watchElement(tag,cls,text){const el=document.createElement(tag);el.className=cls;if(text!==undefined)el.textContent=text;return el;}
function initWatchPanel(){
 const view=document.getElementById('view-agent');if(!view||document.getElementById('watch-overview'))return;
 const heading=view.querySelector('.section-heading h2');if(heading?.firstChild?.nodeType===3)heading.firstChild.textContent='감시 현황 ';
 const overview=watchElement('div','watch-overview');overview.id='watch-overview';overview.setAttribute('aria-label','현재 감시 요약');
 for(const [id,label] of [['state','감시 상태'],['nodes','최근 노드 상태'],['llm','모델 연결'],['cycle','점검 주기']]){
  const stat=watchElement('div','watch-stat');stat.append(watchElement('span','watch-stat-label',label));const value=watchElement('strong','watch-stat-value','확인 중');value.id='watch-'+id;stat.append(value);overview.append(stat);
 }
 document.getElementById('agent-status').before(overview);
 const model=watchElement('p','meta');model.id='watch-model-health';model.setAttribute('role','status');overview.after(model);
 const load=watchElement('p','meta');load.id='watch-model-attempts';load.hidden=true;model.after(load);
 const gpu=watchElement('p','meta');gpu.id='watch-gpu';load.after(gpu);
 const toolbar=watchElement('div','watch-toolbar');const input=watchElement('input','watch-search');input.id='watch-search';input.type='search';input.placeholder='노드 이름 검색';input.setAttribute('aria-label','최근 점검 노드 검색');
 const label=watchElement('label','watch-filter-label','상태');label.htmlFor='watch-filter';const filter=watchElement('select','watch-filter');filter.id='watch-filter';
 for(const [value,name] of [['all','전체'],['critical','장애'],['warning','주의'],['normal','정상'],['unknown','근거 부족'],['stale','수집 지연']]){const opt=document.createElement('option');opt.value=value;opt.textContent=name;filter.append(opt);}
 const count=watchElement('span','watch-result-count');count.id='watch-result-count';count.setAttribute('role','status');toolbar.append(input,label,filter,count);document.getElementById('inspection-list').before(toolbar);
 const redraw=()=>{watchPage=0;renderWatchInspections(new Map(watchSnapshot.items.map(i=>[i.host,i])),watchSnapshot.status)};
 input.addEventListener('input',redraw);filter.addEventListener('change',redraw);
 const group=watchElement('select','watch-filter');group.id='watch-group';group.setAttribute('aria-label','작업 그룹');for(const [v,t] of [['all','모든 작업'],['active','작업 중'],['attention','확인 필요']]){const o=document.createElement('option');o.value=v;o.textContent=t;group.append(o)}toolbar.append(group);group.onchange=redraw;
 const paging=watchElement('div','watch-pagination');paging.id='watch-pagination';for(const [id,text,delta] of [['watch-prev','이전',-1],['watch-next','다음',1]]){const b=watchElement('button','',text);b.type='button';b.id=id;b.onclick=()=>{watchPage+=delta;renderWatchInspections(new Map(watchSnapshot.items.map(i=>[i.host,i])),watchSnapshot.status)};paging.append(b)}const page=watchElement('span','meta');page.id='watch-page-label';paging.append(page);document.getElementById('inspection-list').after(paging);
 const access=document.getElementById('agent-node-access'),title=view.querySelector('.agent-node-access-title');
 if(access&&title){const details=watchElement('details','watch-access-details'),summary=watchElement('summary','','에이전트별 접근 기록');details.append(summary);title.before(details);const intro=title.nextElementSibling;details.append(title);if(intro)details.append(intro);details.append(access);}
}
function watchAnalysisText(item,configured){
 const states={previous_pending:'이전 점검 분석 대기·진행 중',cooldown:'중복 분석 생략 · 다음 주기 대기',queued:'AI 분석 대기',running:'AI 분석 중',failed:'AI 분석 실패',cancelled:'AI 분석 취소',interrupted:'AI 분석 중단 · 새 근거 대기',stale:'과거 근거 분석',superseded:'최신 근거 분석 대기',reused:'이전 관측의 AI 분석'};
 if(states[item.analysis_state])return states[item.analysis_state]+(item.analysis_error?' · '+item.analysis_error:'');
 return inspectionAIText(item,configured);
}
function renderWatchStatus(status,inspections){
 initWatchPanel();const latest=new Map();for(const item of inspections)if(!latest.has(item.host))latest.set(item.host,item);
 const counts={normal:0,warning:0,critical:0,unknown:0,stale:0};for(const item of latest.values())counts[watchState(item,status)]++;
 const hasRun=new Date(status.last_run).getFullYear()>2000;const at=hasRun?new Date(status.last_run).getTime():NaN,stale=Number.isFinite(at)&&Date.now()-at>Math.max((status.interval_seconds||60)*3000,180000);
 const state=document.getElementById('watch-state');state.textContent=status.last_error?'점검 오류':status.running?'노드 점검 중':stale?'점검 지연':hasRun?'다음 점검 대기':'첫 점검 대기';state.dataset.state=status.last_error?'error':status.running?'running':stale?'stale':'idle';
 document.getElementById('watch-nodes').textContent=latest.size?`정상 ${counts.normal} · 주의 ${counts.warning} · 장애 ${counts.critical}`:'수집 기록 없음';
 document.getElementById('watch-nodes').title=`근거 부족 ${counts.unknown} · 수집 지연 ${counts.stale}`;
 const queue=status.analysis_queue||{};
 const model=status.model_health;
 const connection={disabled:'규칙 기반 점검',checking:'연결 확인 중',ready:'모델 서버 연결 정상',starting:'모델 준비 중',unreachable:'연결 실패 · 서버·터널 확인',connection_error:'연결 오류',probe_timeout:'연결 확인 시간 초과',probe_unsupported:'연결 확인 API 미지원',probe_forbidden:'연결 확인 권한 필요',misconfigured:'모델 주소 설정 오류',unavailable:'모델 서버 사용 불가'}[model?.connection];
 const inference={slow:'추론 응답 지연',failed:'최근 추론 실패',responding:'최근 추론 성공',untested:'추론 응답 확인 대기'}[model?.inference];
 const ai=document.getElementById('watch-llm');
 ai.textContent=model?(connection||'모델 상태 확인 중'):!status.ai_configured?'규칙 기반 점검':status.last_ai_error?'최근 분석 오류':status.last_ai_success?'최근 분석 성공':'응답 확인 대기';
 ai.dataset.state=model?(['unreachable','connection_error','probe_timeout','misconfigured','unavailable','probe_forbidden'].includes(model.connection)?'error':'idle'):status.last_ai_error?'error':'idle';
 const modelLine=document.getElementById('watch-model-health');
 if(modelLine){modelLine.hidden=!model||model.connection==='disabled';modelLine.textContent=model?[model.model,inference,model.queue==='saturated'?'분석 대기열 포화':model.queue==='active'?'분석 중':'',`실행 ${queue.running||0} · 대기 ${queue.queued||0}`,model.last_success?'마지막 정상 응답 '+new Date(model.last_success).toLocaleString('ko-KR'):'정상 응답 기록 없음'].filter(Boolean).join(' · '):'';}
 const gpu=model?.gpu, gpuLine=document.getElementById('watch-gpu');
 gpuLine.replaceChildren(watchElement('strong','','모델 PC · GPU 0　'));
 if(gpu&&Date.now()-Date.parse(gpu.at)<60000){
  const meter=document.createElement('meter');meter.max=100;meter.value=gpu.percent;meter.setAttribute('aria-label','GPU 사용률');
  const usage=watchElement('span','', ' '+gpu.percent+'%');usage.prepend(meter);
  gpuLine.append(usage,watchElement('span','','VRAM '+gpu.used_mib.toLocaleString()+' / '+gpu.total_mib.toLocaleString()+' MiB'),watchElement('span','',gpu.watts+' W'),watchElement('time','',new Date(gpu.at).toLocaleTimeString('ko-KR')));
 }else gpuLine.append(gpu?'측정 지연':'측정값 없음');
 if(model?.limit){
 const mean=model.mean_response_ms?(model.mean_response_ms/1000).toFixed(1)+'초':'기록 없음';
 const load=gpu&&Date.now()-Date.parse(gpu.at)<45000?' · GPU 이동평균 '+model.gpu_mean+'%':'';
 gpuLine.append(watchElement('span','','추론 '+model.active+'/'+model.limit+' · 대기 '+model.waiting+'건'+load+' · 토론 평균 응답 '+mean+' · 시간 초과 (대기 '+model.wait_timeouts+' / 응답 '+model.model_timeouts+')'));
 }
 gpuLine.title='모델 PC의 첫 번째 GPU 전체 사용량입니다. 다른 앱도 포함됩니다.';
 const attempts=model?.agent_attempts,load=document.getElementById('watch-model-attempts');
 load.hidden=!attempts||model.connection==='disabled';
 if(!load.hidden){
  const counts=[['노드 진단',attempts.node],['협업 토론',attempts.discussion],['자율 탐색',attempts.universal]];
  const label=watchElement('strong','','서버 시작 후 모델 호출 시도');
  load.replaceChildren(label,...counts.map(([name,count])=>watchElement('span','',name+' '+count+'회')));
  load.title='세 기능의 누적 호출 시도입니다. 사용자 질문, 연결 점검, 임베딩, 모델 서버 내부 재시도는 제외합니다.';
 }
 document.getElementById('watch-cycle').textContent=`관측 ${watchInterval(status.interval_seconds)} · AI ${watchInterval(status.ai_interval_seconds)}`;
 const line=document.getElementById('agent-status');line.textContent=(hasRun?'마지막 점검 '+new Date(status.last_run).toLocaleString('ko-KR'):'아직 완료한 점검 없음')+` · 근거 부족 ${counts.unknown}대 · 수집 지연 ${counts.stale}대`;
 if(status.last_error||!model&&status.last_ai_error){line.textContent+=' · '+(status.last_error||status.last_ai_error);line.dataset.state='error';}else line.dataset.state='normal';
}
function renderWatchInspections(latest,status){
 initWatchPanel();watchSnapshot={status,items:[...latest.values()]};
 const query=document.getElementById('watch-search').value.trim().toLowerCase(),filter=document.getElementById('watch-filter').value;
 const result=watchFleetPage(watchSnapshot.items,status,{query,filter,group:document.getElementById('watch-group').value,selectedHost:watchSelectedHost,page:watchPage,works:typeof nodeWorkSnapshot!=='undefined'?nodeWorkSnapshot:new Map()});const grouped=result.grouped,pageItems=result.items;watchPage=result.page;
 document.getElementById('watch-prev').disabled=watchPage===0;document.getElementById('watch-next').disabled=(watchPage+1)*12>=grouped.length;
 document.getElementById('watch-page-label').textContent=`${watchPage+1} / ${Math.max(1,Math.ceil(grouped.length/12))}페이지 · ${grouped.length}대`;
 document.getElementById('watch-result-count').textContent=`${grouped.length} / ${latest.size}대`;
 const list=partialRegion('inspection-list');
 for(const item of pageItems){
  const state=watchState(item,status),label={normal:'정상',warning:'주의',critical:'장애',unknown:'근거 부족',stale:'수집 지연'}[state];
  const card=watchElement('article','inspection-card watch-node '+state);card.dataset.key=item.host;
  const head=watchElement('div','watch-node-head'),identity=watchElement('div','watch-node-identity');identity.append(watchElement('span','watch-node-icon',{normal:'✓',warning:'!',critical:'!',unknown:'?',stale:'◷'}[state]),watchElement('strong','',item.host));head.append(identity,watchElement('span','watch-node-state',label));card.append(head);
  const chat=watchElement('button','watch-node-chat','대화 · 작업 보기');chat.type='button';chat.onclick=()=>selectWatchHost(item.host);head.append(chat);
  if(typeof fleetFavoriteNodes!=='undefined'){const favorite=watchElement('button','fleet-favorite',fleetFavoriteNodes.has(item.host)?'★':'☆');favorite.type='button';favorite.setAttribute('aria-label',item.host+' 즐겨찾기');favorite.setAttribute('aria-pressed',String(fleetFavoriteNodes.has(item.host)));favorite.onclick=()=>{if(fleetFavoriteNodes.has(item.host))fleetFavoriteNodes.delete(item.host);else fleetFavoriteNodes.add(item.host);try{localStorage.setItem('kiki-favorite-nodes',JSON.stringify([...fleetFavoriteNodes]))}catch{}renderWatchInspections(latest,status)};head.append(favorite)}
  if(typeof fleetProfiles!=='undefined'&&fleetProfiles[item.host])card.append(watchElement('small','meta',['environment','role','service'].map(k=>fleetProfiles[item.host][k]).filter(Boolean).join(' · ')));
  card.append(watchElement('small','watch-node-time',(new Date(item.at).getFullYear()>2000?new Date(item.at).toLocaleString('ko-KR'):'아직 수집 기록 없음')+' · '+watchAnalysisText(item,status.ai_configured)));
  const metrics=watchElement('div','watch-metrics');for(const [key,name] of [['cpu_percent','CPU'],['memory_percent','메모리'],['disk_percent','디스크']]){
   const value=watchMetric(item.metrics?.[key]),metric=watchElement('div','watch-metric');metric.append(watchElement('span','',name),watchElement('strong','',value===null?'—':value.toFixed(1)+'%'));
   const bar=watchElement('span','watch-meter');bar.setAttribute('aria-hidden','true');bar.style.setProperty('--level',(value||0)+'%');if(value!==null&&value>=85)bar.classList.add('high');metric.append(bar);metrics.append(metric);
  }card.append(metrics);if(typeof nodeWorkBlock==='function')card.append(nodeWorkBlock(item.host));
  const summary=watchElement('p','analysis watch-analysis',watchSummary(item.analysis)||'수집된 서비스 상태와 지표를 기준으로 점검했습니다.');card.append(summary);
  const details=watchElement('details','watch-evidence'),caption=watchElement('summary','','분석 · 근거 '+inspectionEvidenceCount(item)+'건');details.dataset.inspection=item.id||'';details.append(caption);
  const analysis=watchElement('p','',item.analysis||'아직 분석 기록이 없습니다.');details.append(analysis);
  details.addEventListener('toggle',async()=>{if(!details.open||details.dataset.loaded)return;details.dataset.loaded='loading';const body=watchElement('div','meta','상세 근거 조회 중…');details.append(body);try{const rows=await call('/api/inspections?host='+encodeURIComponent(item.host));const last=rows.find(row=>row.id===item.id);
  if(last?.analysis)analysis.textContent=last.analysis;
  body.textContent=last?(last.evidence||[]).slice(-8).map(e=>e.source+' · '+e.message).join('\n')||'상세 근거가 없습니다.':'해당 점검 기록이 없습니다. 새로고침 후 확인하세요.';details.dataset.loaded='yes'}catch(e){body.textContent=e.message;delete details.dataset.loaded}});
  const uncertainty=inspectionUncertainty(item);if(uncertainty)details.append(watchElement('small','',uncertainty));
  for(const ev of (item.evidence||[]).slice(-8)){details.append(watchElement('p','',`${ev.source} · ${ev.message}`));}card.append(details);list.append(card);
 }
 if(!grouped.length)list.append(watchElement('p','watch-empty',latest.size?'검색 조건에 맞는 노드가 없습니다.':'저장된 점검 기록이 없습니다.'));
 commitPartial(list);
 if(typeof refreshWatchConsole==='function')refreshWatchConsole();
}
document.addEventListener('DOMContentLoaded',initWatchPanel);
