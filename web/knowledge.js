let knowledgeEntries=[],knowledgeBusy=false,autopilotBadgeBusy=false;
function kbElement(tag,text,cls){const e=document.createElement(tag);e.textContent=text;if(cls)e.className=cls;return e}
function kbDetail(parent,label,text){const d=document.createElement('details');d.append(kbElement('summary',label),kbElement('pre',text||'기록 없음'));parent.append(d)}
function renderKnowledge(){
 const list=$('knowledge-list');list.replaceChildren();const q=$('knowledge-search').value.trim().toLowerCase(),status=$('knowledge-status-filter').value,unit=$('knowledge-unit').value,training=$('knowledge-training').checked;
 const rows=knowledgeEntries.filter(e=>(training||!e.training)&&(status==='all'||e.verified===(status==='verified'))&&(!unit||e.unit===unit)&&(!q||[e.id,e.host,e.address,e.unit,e.title,e.diagnosis,e.resolution,e.author].join(' ').toLowerCase().includes(q))).sort((a,b)=>new Date(b.at)-new Date(a.at));
 $('knowledge-count').textContent=`전체 ${knowledgeEntries.length}건 · 표시 ${rows.length}건 · 검증은 담당자가 기록한 결과입니다.`;
 for(const e of rows){const card=kbElement('article','','history-item');card.id='kb-'+e.id.replace(':','-');card.append(kbElement('strong',(e.unit||e.title)+' · '+(e.verified?'검증 기록 있음':'검증 대기')+(e.training?' · 실습 사례':'')),kbElement('p',`${e.id} · 버전 ${e.version} · 작성자 ${e.author} · ${new Date(e.at).toLocaleString('ko-KR')}`,'meta'));
  card.append(kbElement('p',`적용 환경: ${e.host}${e.address?' ('+e.address+')':''} · OS·버전·설정 정보는 별도 확인 필요`,'meta'));
  card.append(kbElement('p','RAG 사용: '+({eligible:'사용 대상',excluded:'관리자 제외',unverified:'검증 대기',superseded:'이전 버전',training:'실습 사례 제외',unresolved:'미해결 사례 제외'}[e.rag_state]||'상태 미확인'),'meta'));
  card.append(kbElement('h4','해결 절차·결과'),kbElement('p',e.resolution));
  card.append(kbElement('p',e.verified?`검증자 ${e.verified_by} · 검증 기록 시각 ${new Date(e.at).toLocaleString('ko-KR')}`:'검증된 RAG 검색 대상에 포함되지 않습니다.','meta'));
  kbDetail(card,'증상·수집 근거',e.evidence.map(v=>`[${v.source} · ${new Date(v.time).toLocaleString('ko-KR')}] ${v.message}`).join('\n'));
  kbDetail(card,'당시 분석·원인 가설 (확정 원인 아님)',e.diagnosis);
  if(e.runs?.length)kbDetail(card,'연결된 런북·스크립트 실행 기록',e.runs.map(r=>`${r.runbook} · ${r.mode} · 종료 코드 ${r.exit_code}\n${r.output}`).join('\n\n'));
  const links=kbElement('div','','autopilot-toolbar');const original=kbElement('a','원본 장애·해결 기록');original.href='#incidents';original.onclick=()=>window.dispatchEvent(new CustomEvent('focus-incident',{detail:e.incident_id}));const tasks=kbElement('a','생성 작업에서 코드 확인');tasks.href='#tasks';links.append(original,tasks);card.append(links);list.append(card)
 }
 if(!rows.length)list.textContent='조건에 맞는 해결 지식이 없습니다. 장애의 해결 결과를 검증해 저장하면 여기에 표시됩니다.';
 const focus=new URLSearchParams(location.search).get('knowledge');if(focus){const entry=document.getElementById('kb-'+focus.replace(':','-'));entry?.scrollIntoView({block:'start'})}
}
async function loadKnowledge(){if(knowledgeBusy||!isAuthenticated())return;knowledgeBusy=true;try{knowledgeEntries=await call('/api/knowledge');const prior=$('knowledge-unit').value;$('knowledge-unit').replaceChildren(new Option('전체 서비스',''));for(const unit of [...new Set(knowledgeEntries.map(e=>e.unit).filter(Boolean))].sort())$('knowledge-unit').append(new Option(unit,unit));$('knowledge-unit').value=prior;renderKnowledge()}catch(e){$('knowledge-count').textContent='KB 조회 실패: '+e.message}finally{knowledgeBusy=false}}
function appendKnowledgeReferences(card,item){
 if(!item.knowledge_references?.length)return;const box=kbElement('details');box.append(kbElement('summary','LLM 분석에 제공한 검증된 KB · '+item.knowledge_references.length+'건'));
 for(const ref of item.knowledge_references){const row=kbElement('p'),a=kbElement('a',ref.id);a.href='/?knowledge='+encodeURIComponent(ref.id)+'#knowledge';row.append(a,document.createTextNode(' · '+ref.reason+' · '+ref.caution));box.append(row)}box.append(kbElement('p','검색 결과를 LLM에 제공한 기록입니다. 적용 적합성이나 원인 확정을 보장하지 않으며 실행 승인과 별개입니다.','meta'));card.append(box)
}
async function loadAutopilotBadge(){
 await authReady;if(autopilotBadgeBusy)return;const badge=$('agent-autopilot-badge'),detail=$('agent-autopilot-detail'),sidebar=$('sidebar-autopilot-status');if(!isAuthenticated()){if(typeof teamActivityUnavailable==='function')teamActivityUnavailable();badge.textContent='오토파일럿 · 인증 필요';detail.textContent='';delete sidebar.dataset.mode;sidebar.dataset.state='unknown';sidebar.querySelector('span:last-child').textContent=sidebar.title='오토에이전트 · 로그인 필요';return}autopilotBadgeBusy=true;
 try{const [data,nodes]=await Promise.all([call('/api/autopilot/status'),call('/api/nodes')]);if(!data.monitor)data.monitor=await call('/api/agent/status');const status=operationalState.snapshot(data,nodes),tasks=data.active_tasks||[];
  if(typeof updateBurstBubble==='function')updateBurstBubble(data);
  badge.dataset.state=status.state;badge.textContent=status.text;detail.textContent=status.execution.text+(tasks.length?' · '+tasks.map(t=>`${t.host} · ${t.stage}`).join(' / '):'');
  const mode=data.policy?.paused?'paused':status.execution.state==='running'?'recovering':status.health.state==='normal'?'monitoring':'unknown';
  const modes={paused:'복구 일시정지',recovering:'복구 작업 중',monitoring:'감시 중'};
  sidebar.dataset.mode=mode;
  sidebar.dataset.state=status.state==='enabled'?'running':status.state;sidebar.querySelector('span:last-child').textContent=[modes[mode],status.text].filter(Boolean).join(' · ');sidebar.title=[modes[mode],status.health.text,status.policy.text,status.execution.text,status.missing.length?'미등록 허용 노드: '+status.missing.join(', '):''].filter(Boolean).join(' · ');
 }catch(e){if(typeof teamActivityUnavailable==='function')teamActivityUnavailable();badge.dataset.state='unknown';badge.textContent='🤖 오토파일럿 · 상태 확인 실패';detail.textContent=e.message;delete sidebar.dataset.mode;sidebar.dataset.state='unknown';sidebar.querySelector('span:last-child').textContent='오토에이전트 상태 확인 실패';sidebar.title=e.message}finally{autopilotBadgeBusy=false}
}
window.addEventListener('DOMContentLoaded',()=>{
 $('knowledge-refresh').onclick=loadKnowledge;for(const id of ['knowledge-search','knowledge-status-filter','knowledge-unit','knowledge-training'])$(id).addEventListener(id==='knowledge-search'?'input':'change',renderKnowledge);
 const open=()=>{if(location.hash==='#knowledge')loadKnowledge();loadAutopilotBadge()};window.addEventListener('hashchange',open);$('token').addEventListener('input',open);open();setInterval(()=>{if(!document.hidden)loadAutopilotBadge()},15000)
});
