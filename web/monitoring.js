// Render only real Prometheus samples. Server verification and browser rendering are separate stages.
(()=>{
 let busy=false,sequence=0,pending=false,initial=true,lastRun=null;
 const el=id=>document.getElementById(id);
 const metricLabels={cpu_percent:'CPU 사용률',memory_percent:'메모리 사용률',disk_percent:'루트 디스크 사용률',up:'Exporter 가용성'};
 function note(parent,text,tag='p'){const item=document.createElement(tag);item.textContent=text;parent.append(item);return item}
 function value(source){const sample=source?.data?.result?.[0]?.value;if(!sample)return null;const v=Number(sample[1]);return Number.isFinite(v)?{v,at:Number(sample[0])}:null}
 window.renderMonitoringStages=(parent,stages)=>{
  parent=partialRegion(parent);
  const labels={complete:'확인 완료',ready:'화면 조회 준비',waiting:'대기',failed:'실패',unverified:'미확인',not_applicable:'해당 없음'};
  for(const stage of stages){const row=document.createElement('li');row.dataset.status=stage.status;note(row,`${stage.status==='complete'?'✓':stage.status==='failed'?'!':'○'} ${stage.label}`,'strong');note(row,labels[stage.status]||stage.status);note(row,stage.detail,'small');parent.append(row)}commitPartial(parent);
 };
 function renderChart(data,metric){
  const chart=partialRegion('monitoring-live-chart');note(chart,metricLabels[metric]+' · 최근 15분','h3');
  const history=data.sources.history,points=(history?.data?.result?.[0]?.values||[]).filter(p=>p.length===2&&Number.isFinite(Number(p[0]))&&Number.isFinite(Number(p[1])));
  if(!points.length){note(chart,history?.error||'시계열 수집 대기 · 기록이 없는 구간은 0으로 표시하지 않습니다.');commitPartial(chart);return false}
  const ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg'),max=metric==='up'?1:100;
  svg.setAttribute('viewBox','0 0 600 170');svg.setAttribute('role','img');svg.setAttribute('aria-label',metricLabels[metric]+' 실제 시계열');svg.classList.add('observability-chart');
  for(const y of [0,max/2,max]){const line=document.createElementNS(ns,'line');line.setAttribute('x1',35);line.setAttribute('x2',600);line.setAttribute('y1',145-y/max*130);line.setAttribute('y2',145-y/max*130);line.setAttribute('stroke','#dbe3ec');svg.append(line);const label=document.createElementNS(ns,'text');label.setAttribute('x',0);label.setAttribute('y',149-y/max*130);label.setAttribute('font-size',12);label.textContent=metric==='up'?String(y):y+'%';svg.append(label)}
  const start=Number(points[0][0]),span=Math.max(1,Number(points.at(-1)[0])-start),line=document.createElementNS(ns,'polyline');
  line.setAttribute('points',points.map(p=>`${35+(Number(p[0])-start)/span*565},${145-Math.min(max,Math.max(0,Number(p[1])))/max*130}`).join(' '));line.setAttribute('fill','none');line.setAttribute('stroke','#2462d5');line.setAttribute('stroke-width',3);svg.append(line);chart.append(svg);
  note(chart,`${new Date(start*1000).toLocaleTimeString('ko-KR')} ~ ${new Date(Number(points.at(-1)[0])*1000).toLocaleTimeString('ko-KR')} · ${points.length}개 실제 샘플${metric==='up'?' · 1=수집 가능, 0=수집 실패':''}`);
  const fresh=Date.now()/1000-Number(points.at(-1)[0])<=120;
  if(!fresh)note(chart,'오래된 시계열 · 현재 연결 상태를 확인하세요.');
  commitPartial(chart);return fresh;
 }
 async function refreshLive(){
  if(location.hash!=='#observability'||document.hidden)return;
  if(busy){pending=true;return}
  const host=el('monitoring-live-node').value,metric=el('monitoring-live-metric').value;if(!host)return;
  busy=true;pending=false;const request=++sequence;el('monitoring-refresh').disabled=true;el('monitoring-live-status').textContent=host+' · '+metricLabels[metric]+' 실제 데이터 조회 중…';
  try{
   const data=await call('/api/observability/live?host='+encodeURIComponent(host)+'&metric='+encodeURIComponent(metric));
   if(request!==sequence||host!==el('monitoring-live-node').value||metric!==el('monitoring-live-metric').value)return;
   el('monitoring-live-status').textContent=`${data.host} · ${data.address} · 조회 ${new Date(data.at).toLocaleTimeString('ko-KR')} · 30초마다 갱신 · SSH → 노드 내부 Prometheus / Loki`;
   const cards=partialRegion('monitoring-live-cards');const actualSample=value(data.sources.last_sample);
   for(const [key,label] of [['cpu_percent','CPU'],['memory_percent','메모리'],['disk_percent','루트 디스크'],['up','Exporter 수집']]){
    const source=data.sources[key],sample=value(source),card=document.createElement('article');card.className='monitoring-card';note(card,label,'h3');
    const sampleTime=key==='up'?sample?.at:actualSample?.v,stale=sample&&(!sampleTime||Date.now()/1000-sampleTime>120);
    note(card,source?.error?'연결 실패':!sample?'수집 대기':stale?'오래된 데이터':key==='up'?(sample.v===1?'수집 정상':'수집 실패'):sample.v.toFixed(1)+'%','strong');
    note(card,source?.error||(!sample?'실제 시계열이 없습니다. 서비스와 scrape 설정을 확인하세요.':sampleTime?'샘플 '+new Date(sampleTime*1000).toLocaleTimeString('ko-KR'):'샘플 시각 미확인'));cards.append(card);
   }
   const chartReady=renderChart(data,metric);
   const alerts=partialRegion('monitoring-live-alerts');note(alerts,'Prometheus 알림 상태','h3');const alertSource=data.sources.alerts;
   if(alertSource?.error)note(alerts,alertSource.error);else {const items=alertSource?.data?.alerts||[];if(!items.length)note(alerts,'활성 알림 없음 · 규칙 적용 상태는 위의 완료 단계에서 확인하세요.');for(const a of items)note(alerts,`${a.state==='firing'?'🔴':'🟡'} ${a.labels?.alertname||'알림'} · ${a.state} · ${a.annotations?.summary||''}`)}
   const logs=partialRegion('monitoring-live-logs');const source=data.sources.logs;let logReady=false;
   if(source?.error)note(logs,'Loki 연결 실패: '+source.error);else {const lines=(source?.data?.result||[]).flatMap(s=>(s.values||[]).map(v=>({at:v[0],text:v[1],unit:s.stream?.unit||''}))).sort((a,b)=>a.at<b.at?1:-1).slice(0,30);logReady=lines.length>0;if(!lines.length)note(logs,'최근 15분 journal 로그 없음 · Alloy 수집 및 job="journal" 라벨을 확인하세요.');for(const line of lines)note(logs,`${new Date(Number(line.at)/1e6).toLocaleTimeString('ko-KR')} ${line.unit} ${line.text}`,'pre')}
   commitPartial(cards);commitPartial(alerts);commitPartial(logs);
   const config=data.configuration||{},stages=(data.stages||[]).map(s=>({...s})),display=stages.find(s=>s.key==='display');
   if(display?.status==='ready'&&(config.stack==='loki'?logReady:chartReady)){display.status='complete';display.detail=config.stack==='loki'?'실제 최근 로그를 이 화면에 연결했습니다.':'선택한 '+metricLabels[metric]+' 실제 그래프 표시 확인';}
   window.renderMonitoringStages(el('monitoring-live-stages'),stages);
   if(lastRun?.host===data.host&&lastRun.configuration?.metric===metric&&lastRun.stages?.length){
    const runStages=lastRun.stages.map(s=>({...s})),runDisplay=runStages.find(s=>s.key==='display');
    if(display?.status==='complete'&&runDisplay){runDisplay.status='complete';runDisplay.detail=display.detail}
    window.renderMonitoringStages(el('observability-run-stages'),runStages);
   }
   el('monitoring-rule-detail').textContent=config.promql?`설정한 감시 조건: ${metricLabels[config.metric]||config.metric} · 지속 ${config.duration} · ${config.promql}${config.metric!==metric?' · 현재 그래프는 별도 선택한 지표입니다.':''}`:'저장된 알림 조건 없음 · 구성 생성·설치에서 감시 조건을 등록하세요.';
  }catch(error){el('monitoring-live-status').textContent='실제 데이터 조회 실패: '+error.message;clearData();}
  finally{busy=false;el('monitoring-refresh').disabled=false;if(pending||host!==el('monitoring-live-node').value||metric!==el('monitoring-live-metric').value){pending=false;refreshLive()}}
 }
 function clearData(){for(const id of ['monitoring-live-cards','monitoring-live-chart','monitoring-live-alerts','monitoring-live-logs','monitoring-live-stages'])el(id).replaceChildren();el('monitoring-rule-detail').textContent=''}
 async function openLive(){
  if(location.hash!=='#observability')return;
  try{const nodes=await call('/api/nodes'),select=el('monitoring-live-node'),old=select.value;select.replaceChildren();for(const node of nodes.filter(n=>n.registered&&n.address)){const option=document.createElement('option');option.value=node.host;option.textContent=node.host+' · '+node.address;select.append(option)}if([...select.options].some(o=>o.value===old))select.value=old;
   if(initial){initial=false;const params=new URLSearchParams(location.search);if([...select.options].some(o=>o.value===params.get('monitor_host')))select.value=params.get('monitor_host');if(metricLabels[params.get('monitor_metric')])el('monitoring-live-metric').value=params.get('monitor_metric');else await selectSavedMetric()}
   if(!select.value)el('monitoring-live-status').textContent='SSH 접속이 설정된 실제 노드를 등록하세요.';await refreshLive()
  }catch(error){el('monitoring-live-status').textContent='노드 조회 실패: '+error.message}
 }
 async function selectSavedMetric(){const host=el('monitoring-live-node').value;try{const runs=await call('/api/observability/runs'),run=[...runs].reverse().find(r=>r.host===host&&r.mode==='execute'&&metricLabels[r.configuration?.metric]);if(host===el('monitoring-live-node').value)el('monitoring-live-metric').value=run?.configuration?.metric||'memory_percent'}catch{}}
 window.addEventListener('hashchange',openLive);
 window.addEventListener('monitoring-run',event=>{lastRun=event.detail});
 window.addEventListener('monitoring-plan',event=>{sequence++;el('monitoring-live-node').value=event.detail.host;if(metricLabels[event.detail.metric_key])el('monitoring-live-metric').value=event.detail.metric_key;clearData();refreshLive()});
 el('monitoring-refresh').onclick=refreshLive;
 el('monitoring-live-metric').onchange=()=>{sequence++;clearData();refreshLive()};
 el('monitoring-live-node').onchange=async()=>{sequence++;clearData();await selectSavedMetric();refreshLive()};
 setInterval(refreshLive,30000);document.addEventListener('visibilitychange',()=>{if(!document.hidden)refreshLive()});openLive();
})();
