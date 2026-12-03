// Reuses compact watch summaries, existing activity polling and the cursor-based conversation feed.
function selectWatchHost(host){
 if(typeof clearConversationReference==='function'&&conversationReference&&conversationReference.host!==host)clearConversationReference();
 watchSelectedHost=host;const select=document.getElementById('watch-conversation-host');if(select)select.value=host;
 conversationCursor='';conversationCache=[];conversationLoaded=false;document.getElementById('conversation-list').replaceChildren();
 watchPage=0;renderVersions.delete('agent-activities');if(typeof agentActivities!=='undefined')renderAgentActivities(agentActivities);renderWatchInspections(new Map(watchSnapshot.items.map(i=>[i.host,i])),watchSnapshot.status);refreshWatchConsole();loadConversation();
}
function refreshWatchConsole(){
 const select=document.getElementById('watch-conversation-host');if(!select)return;
 const signature=watchSnapshot.items.map(i=>i.host).sort().join('|');if(select.dataset.nodes!==signature){select.dataset.nodes=signature;select.replaceChildren();const all=document.createElement('option');all.value='';all.textContent='전체 노드';select.append(all);for(const item of [...watchSnapshot.items].sort((a,b)=>a.host.localeCompare(b.host,undefined,{numeric:true}))){const o=document.createElement('option');o.value=item.host;o.textContent=item.host;select.append(o)}select.value=watchSelectedHost;if(watchSelectedHost&&!watchSnapshot.items.some(i=>i.host===watchSelectedHost)){watchSelectedHost='';select.value=''}}
 const scoped=watchSelectedHost?watchSnapshot.items.filter(i=>i.host===watchSelectedHost):watchSnapshot.items;
 const counts={normal:0,warning:0,critical:0,unknown:0,stale:0};for(const i of scoped)counts[watchState(i,watchSnapshot.status)]++;
 document.getElementById('watch-fleet-summary').textContent=`${watchSelectedHost||'전체 '+scoped.length+'대'} · 🔴 장애 ${counts.critical} · 🟡 주의 ${counts.warning} · 🟢 정상 ${counts.normal} · ⚪ 미수집 ${counts.unknown} · ◷ 수집 지연 ${counts.stale}`;
 const tasks=document.getElementById('watch-current-work');tasks.replaceChildren();const active=typeof agentActivities!=='undefined'?agentActivities.filter(a=>a.state==='running'&&(!watchSelectedHost||a.targets?.some(t=>t.host===watchSelectedHost))):[];
 for(const a of active.slice(0,8)){const row=document.createElement('p');row.textContent=(conversationRoles[a.role]?.[0]||a.role)+' → '+(a.targets||[]).map(t=>t.host).slice(0,3).join(', ')+' · '+a.action;tasks.append(row)}if(!active.length)tasks.textContent='현재 진행 중인 작업 없음 · 최근 기록은 아래에서 확인하세요.';
 document.getElementById('conversation-question').placeholder=watchSelectedHost?watchSelectedHost+'의 상태·복구·보안 검사에 대해 질문하세요.':'예: 지금 확인해야 할 노드는? Daybreak의 높은 위험은?';
 applyWatchConversationFilter();
}
function applyWatchConversationFilter(){
 const mode=document.getElementById('watch-conversation-mode')?.value||'all';for(const row of document.querySelectorAll('#conversation-list .conversation-message')){
 const important=/(장애|실패|위험|반대|검증|critical|warning|failed)/i.test(row.querySelector('p')?.textContent||'');
 row.hidden=mode==='questions'?!['user','assistant'].includes(row.dataset.role):mode==='major'&&!important&&!['execution','security','user'].includes(row.dataset.source)&&!['auditor','autopilot','assistant'].includes(row.dataset.role);
 if(row.dataset.role==='daybreak'&&row.dataset.source==='security'&&row.dataset.host&&row.querySelector('p')?.textContent.includes('CVE')&&!row.querySelector('.daybreak-cve-link')){const link=document.createElement('a');link.className='daybreak-cve-link';link.href='/?securityTab=daybreak#security';link.textContent='이 노드의 CVE 검사 결과 보기';link.onclick=e=>{e.preventDefault();window.securityOpenTab('daybreak');window.dispatchEvent(new CustomEvent('daybreak:focus',{detail:row.dataset.host}))};row.append(link)}

 }
}
document.addEventListener('DOMContentLoaded',()=>{
 initWatchPanel();const view=document.getElementById('view-agent'),box=watchElement('section','watch-command-center');box.id='watch-command-center';box.append(watchElement('h3','','관제 · 에이전트 대화'));const summary=watchElement('p','meta','등록 노드 요약 확인 중');summary.id='watch-fleet-summary';box.append(summary);const work=watchElement('div','watch-current-work');work.id='watch-current-work';work.setAttribute('aria-live','polite');box.append(work);document.getElementById('watch-overview').after(box);
 const rail=document.getElementById('conversation-status');const controls=watchElement('div','watch-conversation-controls');const label=watchElement('label','','대화 대상 노드');label.htmlFor='watch-conversation-host';const select=watchElement('select','');select.id='watch-conversation-host';select.onchange=()=>selectWatchHost(select.value);const mode=watchElement('select','');mode.id='watch-conversation-mode';mode.setAttribute('aria-label','대화 표시 범위');for(const [v,t] of [['questions','질문·답변'],['major','주요 대화'],['all','모든 대화']]){const o=document.createElement('option');o.value=v;o.textContent=t;mode.append(o)}mode.value=location.hash==='#ask'?'questions':'major';mode.onchange=()=>conversationChatScopeChanged();const nodeField=watchElement('div','watch-conversation-field'),modeField=watchElement('div','watch-conversation-field'),modeLabel=watchElement('label','','대화 표시');modeLabel.htmlFor='watch-conversation-mode';nodeField.append(label,select);modeField.append(modeLabel,mode);controls.append(nodeField,modeField);rail.before(controls);
 const activity=watchElement('details','conversation-activity-details'),activityTitle=watchElement('summary','','에이전트 활동 · 접근 대상');activity.append(activityTitle);const activityBody=watchElement('div','conversation-activity-body');for(const id of ['conversation-execution-status','conversation-agent-targets'])activityBody.append(document.getElementById(id));activity.append(activityBody);rail.after(document.getElementById('conversation-speakers'),activity);refreshWatchConsole();
 const flow=view.querySelector('.flow-panel');if(flow){const details=watchElement('details','watch-flow-details'),caption=watchElement('summary','','에이전트 협업 다이어그램');details.append(caption);flow.before(details);details.append(flow)}
 const panel=document.getElementById('conversation-panel'),home=document.createComment('Shared conversation home');panel.before(home);
 const list=document.getElementById('conversation-list'),scrollTools=watchElement('div','conversation-scroll-tools'),scrollState=watchElement('span','','최신 대화를 표시합니다'),latest=watchElement('button','','최신 대화로 이동');latest.type='button';latest.id='conversation-latest';scrollState.id='conversation-scroll-state';scrollTools.append(scrollState,latest);list.before(scrollTools);
 function updateScrollState(){const overflow=list.scrollHeight>list.clientHeight+8,bottom=list.scrollTop+list.clientHeight>=list.scrollHeight-32;latest.disabled=!overflow||bottom;scrollState.textContent=!overflow?'대화가 여기에 표시됩니다':bottom?'최신 대화 · 위로 스크롤하면 이전 대화를 볼 수 있습니다':'이전 대화를 보고 있습니다 · 새 메시지가 와도 위치를 유지합니다'}
 latest.onclick=()=>{list.scrollTop=list.scrollHeight;updateScrollState()};list.addEventListener('scroll',updateScrollState,{passive:true});new MutationObserver(()=>requestAnimationFrame(updateScrollState)).observe(list,{childList:true,subtree:true,attributes:true,attributeFilter:['hidden']});
 new ResizeObserver(()=>requestAnimationFrame(updateScrollState)).observe(list);
 function placeConversation(){
  const expanded=location.hash==='#ask';if(expanded&&mode.value!=='questions'){mode.value='questions';conversationChatScopeChanged()}document.querySelector('.app-shell').classList.toggle('ask-conversation-expanded',expanded);document.getElementById('conversation-toggle').hidden=expanded;
  if(expanded)document.getElementById('ask-shared-conversation').append(panel);else home.after(panel);
  requestAnimationFrame(updateScrollState);
  if((expanded||location.hash==='#agent')&&isAuthenticated()){loadAgent();loadConversation()}
 }
 window.addEventListener('hashchange',placeConversation);placeConversation();
});
