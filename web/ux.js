// Keep the operational list concise; detailed actions stay inside each row.
function compactIncident(card,item){
 card.dataset.scope=item.operational_scope||'current';
 card.dataset.severity=incidentSeverity(item)[1];
 const title=card.querySelector('h3'),meta=card.querySelector('.meta');
 const state=document.createElement('p');state.className='incident-next-step';
 const status={new:'분석 대기',analyzed:'분석 완료',approved:'승인 기록됨',resolved:'해결 완료'}[item.status]||'분석 대기';
 const need=item.response_decision?.need;
 state.textContent=status+' · 다음 행동: '+(item.status==='resolved'?'해결 기록 확인':need==='unnecessary'?'정상 확인 근거 검토':!['analyzed','approved'].includes(item.status)||need==='pending'?'장애 분석':need==='required'?'대응안 생성 후 생성 작업에서 실행':'추가 근거 확인');
 const details=document.createElement('details');details.className='incident-detail';
 const summary=document.createElement('summary');summary.textContent='상세 · 분석 및 대응안';details.append(summary);
 if(item.operational_scope==='current'&&item.scope_reason?.includes('재확인'))state.textContent+=' · '+item.scope_reason;
 if(item.operational_scope==='review'){state.textContent='종결 검토 · 정상 확인 근거와 처리 결과를 기록하세요.';summary.textContent='상세 · 정상 확인 및 종결 검토'}else if(item.operational_scope==='history')state.textContent='과거 이력 · '+(item.scope_reason||'최근 근거·관리 대상 재확인 필요')+' · 해결 완료를 의미하지 않습니다.';
 const body=document.createElement('div');body.className='incident-detail-body';
 for(const child of [...card.children])if(child!==title&&child!==meta)body.append(child);
 details.append(body);card.append(state,details);
}

(()=>{
 const shell=document.querySelector('.app-shell'),toggle=document.getElementById('conversation-toggle'),menu=document.getElementById('mobile-menu-toggle');
 function setConversation(open){shell.classList.toggle('conversation-collapsed',!open);toggle.setAttribute('aria-expanded',String(open));toggle.textContent=open?'협업 접기':'에이전트 협업';}
 let preferred=true;try{preferred=localStorage.getItem('kiki-conversation-open')!=='false'}catch{}
 setConversation(preferred);
 toggle.onclick=()=>{preferred=toggle.getAttribute('aria-expanded')!=='true';setConversation(preferred);try{localStorage.setItem('kiki-conversation-open',String(preferred))}catch{}};
 menu.onclick=()=>{const open=menu.getAttribute('aria-expanded')!=='true';menu.setAttribute('aria-expanded',String(open));shell.classList.toggle('mobile-menu-open',open);};
 window.addEventListener('hashchange',()=>{shell.classList.remove('mobile-menu-open');menu.setAttribute('aria-expanded','false');});
 const tokenArea=document.querySelector('.sidebar-auth');
 const heading=document.createElement('h3');heading.textContent='관리자 API 접속';tokenArea.before(heading);document.querySelector('#view-tokens').append(heading,tokenArea);
 const registration=document.querySelector('.node-registration');
 const registrationPanel=document.createElement('details');registrationPanel.className='node-add-panel';
 const registrationLabel=document.createElement('summary');registrationLabel.textContent='노드 추가 · CSV 가져오기';registrationPanel.append(registrationLabel);registration.before(registrationPanel);registrationPanel.append(registration);
 function updateHeading(){for(const view of document.querySelectorAll('.view')){const heading=view.querySelector(':scope > h2, :scope > .section-heading > h2, :scope > .section-heading > div > h2');if(heading)heading.classList.toggle('redundant-page-title',heading.textContent.trim()===document.getElementById('page-title').textContent.trim());}}
 window.addEventListener('hashchange',()=>queueMicrotask(updateHeading));updateHeading();
})();
