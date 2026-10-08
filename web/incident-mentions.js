// One explicit incident reference is shared by the watch rail and the full chat page.
let conversationReference=null;
function incidentMentionToken(value,cursor){
 const before=value.slice(0,cursor),match=/(^|\s)@([^\s@]{0,120})$/.exec(before);
 return match?{start:before.length-match[2].length-1,end:cursor,query:match[2]}:null;
}
document.addEventListener('DOMContentLoaded',()=>{
 const input=document.getElementById('conversation-question'),form=document.getElementById('conversation-question-form'),send=document.getElementById('conversation-question-send');
 const chips=document.createElement('div');chips.className='conversation-reference';chips.hidden=true;input.before(chips);
 const popup=document.createElement('div');popup.className='incident-mention-popup';popup.hidden=true;popup.id='incident-mention-popup';
 const heading=document.createElement('div');heading.className='incident-mention-heading';const label=document.createElement('strong');label.textContent='장애 검색';const scope=document.createElement('button');scope.type='button';scope.textContent='전체 노드 검색';heading.append(label,scope);
 const status=document.createElement('p');status.className='meta';status.setAttribute('role','status');
 const list=document.createElement('div');list.id='incident-mention-options';list.setAttribute('role','listbox');list.setAttribute('aria-label','참조할 장애');popup.append(heading,status,list);form.append(popup);
 const hint=document.createElement('small');hint.className='incident-mention-hint';hint.textContent='@노드명 · 서비스 · 장애 ID로 검색 · ↑↓ 선택 · Enter 참조 · Esc 닫기';input.after(hint);
 input.setAttribute('aria-controls',list.id);input.setAttribute('aria-expanded','false');input.setAttribute('aria-autocomplete','list');
 let timer,version=0,items=[],active=-1,allNodes=false;
 const busy=()=>send.disabled;
 function close(){clearTimeout(timer);version++;popup.hidden=true;input.setAttribute('aria-expanded','false');input.removeAttribute('aria-activedescendant');items=[];active=-1;}
 function mark(){for(const [i,node] of [...list.children].entries()){node.setAttribute('aria-selected',String(i===active));node.classList.toggle('selected',i===active)}if(active>=0){input.setAttribute('aria-activedescendant',list.children[active].id);list.children[active].scrollIntoView({block:'nearest'})}else input.removeAttribute('aria-activedescendant');}
 function drawReference(){
  chips.replaceChildren();chips.hidden=!conversationReference;if(!conversationReference)return;
  const text=document.createElement('span');text.textContent='참조 · '+conversationReference.host+' · '+(conversationReference.unit||conversationReference.title)+' · '+conversationReference.id;text.title=conversationReference.title;
  const remove=document.createElement('button');remove.type='button';remove.textContent='참조 해제';remove.onclick=()=>{if(busy())return;conversationReference=null;drawReference();input.focus()};chips.append(text,remove);
  if(conversationReference.preview){const p=document.createElement('p');p.textContent=conversationReference.preview;chips.append(p)}
 }
 window.clearConversationReference=()=>{conversationReference=null;drawReference();close()};
 function choose(item){
  if(busy())return;const token=incidentMentionToken(input.value,input.selectionStart);if(!token)return;
  const tail=input.value.slice(token.end);input.value=input.value.slice(0,token.start)+tail;
  if(typeof selectWatchHost==='function')selectWatchHost(item.host);
  conversationReference=item;drawReference();close();input.focus();input.setSelectionRange(token.start,token.start);
  const selected=item;call('/api/incidents/'+encodeURIComponent(item.id)+'/reference').then(v=>{if(conversationReference!==selected)return;selected.preview=(v.diagnosis||'분석 기록 없음')+'\n복구 판단: '+(v.decision?.reason||'미확인')+' · '+(v.verified_at?'복구 검증 완료':'복구 검증 없음')+' · 근거 발췌 '+v.evidence_count+'건 · '+new Date(v.last_seen).toLocaleString('ko-KR');drawReference()}).catch(e=>{if(conversationReference!==selected)return;selected.preview='장애 요약 조회 실패: '+e.message;drawReference()});
 }
 async function search(){
  const token=incidentMentionToken(input.value,input.selectionStart);if(!token||busy()){close();return}
  const request=++version,host=allNodes?'':(typeof watchSelectedHost==='undefined'?'':watchSelectedHost);
  popup.hidden=false;input.setAttribute('aria-expanded','true');status.textContent='장애 검색 중…';list.replaceChildren();items=[];active=-1;
  scope.hidden=!host&&!allNodes;scope.textContent=allNodes?'선택 노드 검색':'전체 노드 검색';
  try{
   const result=await call('/api/incidents/search?q='+encodeURIComponent(token.query)+'&host='+encodeURIComponent(host));
   if(request!==version)return;items=result.items||[];
   status.textContent=(host?host:'전체 노드')+' · 미해결 우선 · 최대 12건'+(items.length?'':' · 검색 결과 없음');
   for(const [i,item] of items.entries()){
    const option=document.createElement('button');option.type='button';option.id='incident-mention-option-'+i;option.setAttribute('role','option');option.className='incident-mention-option';
    const title=document.createElement('strong');title.textContent=item.host+' · '+(item.unit||item.title);
    const detail=document.createElement('span');const severity={critical:'🔴 장애',warning:'🟡 주의',unknown:'⚪ 미분류'}[item.severity]||'⚪ 미분류';detail.textContent=severity+' · '+(item.status==='resolved'?'해결 완료':'미해결')+' · '+item.id+' · '+new Date(item.last_seen).toLocaleString('ko-KR');
    option.append(title,detail);option.onmousedown=e=>e.preventDefault();option.onclick=()=>choose(item);list.append(option);
   }
   active=items.length?0:-1;mark();
  }catch(error){if(request===version)status.textContent='검색 실패: '+error.message}
 }
 function update(){close();const token=incidentMentionToken(input.value,input.selectionStart);if(token&&!busy()){popup.hidden=false;input.setAttribute('aria-expanded','true');status.textContent='장애 검색 중…';list.replaceChildren();timer=setTimeout(search,250)}}
 input.addEventListener('input',update);input.addEventListener('click',update);
 input.addEventListener('keydown',event=>{
  if(popup.hidden||event.isComposing||event.keyCode===229)return;
  if(['ArrowDown','ArrowUp','Enter','Escape'].includes(event.key)&&!event.shiftKey){event.preventDefault();event.stopImmediatePropagation();if(event.key==='Escape'){close();return}if(event.key==='Enter'){if(active>=0)choose(items[active]);return}if(items.length){active=(active+(event.key==='ArrowDown'?1:-1)+items.length)%items.length;mark()}}
 },true);
 scope.onclick=()=>{allNodes=!allNodes;search()};
 document.getElementById('watch-conversation-host')?.addEventListener('change',()=>{conversationReference=null;drawReference();close();allNodes=false});
 form.addEventListener('submit',close);
 document.addEventListener('pointerdown',event=>{if(!form.contains(event.target))close()});
 window.addEventListener('hashchange',close);
});
