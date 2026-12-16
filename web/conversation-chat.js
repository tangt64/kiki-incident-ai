/* Share a renderer, but keep user conversations independent of monitoring polls. */
var conversationChatRequest=null,conversationChatQueued=false,conversationChatScope='',conversationChatReceipts=new Map(),conversationChatLastAnswer=null;
function conversationChatContext(){
 const host=typeof watchSelectedHost==='undefined'?'':watchSelectedHost;
 const mode=document.getElementById('watch-conversation-mode')?.value||(location.hash==='#ask'?'questions':'major');
 return {host,questions:mode==='questions',key:host+'\n'+(mode==='questions'?'questions':'all')};
}
function conversationChatVisible(message,scope){return (!scope.host||message.host===scope.host)&&(!scope.questions||['user','assistant'].includes(message.role))}
function conversationChatRender(){
 const list=document.getElementById('conversation-list');if(!list)return;
 const scope=conversationChatContext(),limit=scope.questions?100:60,items=new Map();
 for(const m of [...conversationCache,...conversationChatReceipts.values()])if(conversationChatVisible(m,scope))items.set(m.id,m);
 const messages=[...items.values()].sort((a,b)=>Date.parse(a.at)-Date.parse(b.at)).slice(-limit);
 const oldTop=list.scrollTop,atBottom=list.scrollTop+list.clientHeight>=list.scrollHeight-32,existing=new Map([...list.children].map(n=>[n.dataset.id,n]));
 const anchor=atBottom?null:[...list.children].find(el=>!el.hidden&&el.getBoundingClientRect().bottom>list.getBoundingClientRect().top);
 const offset=anchor?.offsetTop;
 const wanted=new Set(messages.map(m=>m.id));for(const node of [...list.children])if(!wanted.has(node.dataset.id))node.remove();
 let position=0;
 for(const item of messages){
  let row=existing.get(item.id);
  if(!row){
   row=document.createElement('article');row.className='conversation-message '+item.role;row.dataset.id=item.id;row.dataset.host=item.host||'';row.dataset.role=item.role;row.dataset.source=item.source||'';
   const title=document.createElement('strong'),icon=document.createElement('span'),name=document.createElement('span');icon.className='conversation-role-icon';icon.setAttribute('aria-hidden','true');icon.append(conversationAvatar(item.role));name.textContent=item.agent_name||({observer:'검사 에이전트',proposer:'조치 에이전트',auditor:'감사 에이전트',executor:'실행 에이전트',autopilot:'오토파일럿 에이전트',user:'사용자',assistant:'감사 에이전트 · 답변'})[item.role]||item.role;title.append(icon,name);
   const body=document.createElement('p');body.textContent=item.text;const meta=document.createElement('small');meta.textContent=`${item.source==='llm'?'Local LLM · ':item.source==='user'?'질문 · ':item.source==='execution'?'실행 기록 · ':item.source==='coordination'?'정책 조율 · ':'규칙 · '}${new Date(item.at).toLocaleTimeString('ko-KR')}${item.host?' · '+item.host:''}`;row.append(title,body,meta);
   if(typeof renderAnswerGrounding==='function')renderAnswerGrounding(row,item);
   if(item.incident_id){const link=document.createElement('a');link.href='#incidents';link.className='conversation-incident-link';link.textContent='참조 장애 · '+item.incident_id;link.onclick=()=>window.dispatchEvent(new CustomEvent('focus-incident',{detail:item.incident_id}));row.append(link)}
  }
  if(list.children[position]!==row)list.insertBefore(row,list.children[position]||null);
  position+=1;
 }
 if(typeof applyWatchConversationFilter==='function')applyWatchConversationFilter();
 if(atBottom)list.scrollTop=list.scrollHeight;
 else if(anchor&&list.contains(anchor))list.scrollTop=oldTop+anchor.offsetTop-offset;
 else list.scrollTop=0;
 conversationLoaded=true;
 if(typeof updateTeamMessages==='function')updateTeamMessages(messages);
 if(typeof updateExecutionFromMessages==='function')updateExecutionFromMessages(messages);
 return messages;
}
function conversationChatFocus(id){
 const list=document.getElementById('conversation-list'),row=[...list.children].find(n=>n.dataset.id===id);if(!row||row.hidden)return false;
 row.scrollIntoView({block:'nearest'});return true;
}
function conversationChatScopeChanged(){
 conversationChatScope='';conversationCache=[];conversationCursor='';conversationLoaded=false;document.getElementById('conversation-list').replaceChildren();conversationChatRender();void loadConversation(true);
}
function conversationChatLoad(force=false){
 const scope=conversationChatContext();
 if(conversationFetching){if(force===true||scope.key!==conversationChatScope)conversationChatQueued=true;return conversationChatRequest||Promise.resolve()}
 conversationFetching=true;
 conversationChatRequest=(async()=>{
  await authReady;
  const status=document.getElementById('conversation-status');
  if(!isAuthenticated()){conversationCache=[];conversationCursor='';conversationChatReceipts.clear();document.getElementById('conversation-list').replaceChildren();status.textContent='로그인 후 에이전트 점검 기록을 확인할 수 있습니다.';return}
  if(conversationChatScope!==scope.key){conversationChatScope=scope.key;conversationCache=[];conversationCursor='';document.getElementById('conversation-list').replaceChildren()}
  const cursor=conversationCursor;
  const feed=await call('/api/agent/feed?host='+encodeURIComponent(scope.host)+(scope.questions?'&view=questions':'')+(cursor?'&after='+encodeURIComponent(cursor):''));
  if(scope.key!==conversationChatContext().key){conversationChatQueued=true;return}
  if(feed.reset)conversationCache=[];
  const merged=new Map([...conversationCache,...feed.messages].map(m=>[m.id,m]));conversationCache=[...merged.values()].slice(-(scope.questions?100:60));conversationCursor=feed.cursor;
  // Responses received during an older poll remain overlaid until the feed acknowledges them.
  for(const m of feed.messages)conversationChatReceipts.delete(m.id);
  conversationServerBusy=!!feed.status.running;conversationPollAt=Date.now();
  const incremental=!!cursor&&!feed.reset;
  const messages=conversationChatRender();
  const visible=document.querySelectorAll('#conversation-list .conversation-message:not([hidden])').length;
  const count=visible===messages.length?visible+'개 메시지':messages.length+'개 중 '+visible+'개 표시';
  status.textContent=scope.questions?'질문·답변 '+visible+'개 · 자동 점검 제외':`${feed.status.running?'점검 중':'대기 중'} · ${feed.status.interval_seconds}초 주기 · ${count}`;
  if(typeof updateFlowConversation==='function'&&(feed.reset||feed.messages.length))updateFlowConversation(messages,incremental);
 })().catch(e=>{document.getElementById('conversation-status').textContent='에이전트 기록 조회 실패: '+e.message}).finally(()=>{
  conversationFetching=false;conversationChatRequest=null;
  if(conversationChatQueued){conversationChatQueued=false;setTimeout(()=>loadConversation(),0)}
 });
 return conversationChatRequest;
}
async function conversationChatSubmit(event){
 event.preventDefault();const input=document.getElementById('conversation-question'),status=document.getElementById('conversation-question-status'),button=document.getElementById('conversation-question-send'),jump=document.getElementById('conversation-answer-jump');
 const question=input.value.trim();if(!question||button.disabled)return;
 const scope=conversationChatContext(),incidentID=typeof conversationReference==='undefined'?'':conversationReference?.id||'';
 button.disabled=true;status.textContent='질문을 전송했습니다. 답변을 기다리는 중…';
 try{
  const received=await call('/api/agent/question','POST',{question,host:scope.host,incident_id:incidentID});
  if(!received.reply?.id||typeof received.reply.text!=='string')throw Error('답변 형식을 확인하지 못했습니다. 질문을 보존했습니다.');
  for(const message of [received.question,received.reply])if(message?.id)conversationChatReceipts.set(message.id,message);
  while(conversationChatReceipts.size>100)conversationChatReceipts.delete(conversationChatReceipts.keys().next().value);
  if(input.value.trim()===question)input.value='';
  conversationChatLastAnswer={id:received.reply.id,host:received.reply.host||scope.host};if(jump)jump.hidden=false;
  conversationChatRender();const shown=scope.host===conversationChatContext().host&&conversationChatFocus(received.reply.id);
  status.textContent=shown?'답변을 표시했습니다.':'답변을 받았습니다. ‘답변으로 이동’을 눌러 확인하세요.';
  void loadConversation(true);
 }catch(error){status.textContent='질문 실패: '+error.message}finally{button.disabled=false}
}
document.addEventListener('DOMContentLoaded',()=>{
 const status=document.getElementById('conversation-question-status'),input=document.getElementById('conversation-question'),send=document.getElementById('conversation-question-send');
 const jump=document.createElement('button');jump.id='conversation-answer-jump';jump.type='button';jump.className='secondary';jump.textContent='답변으로 이동';jump.hidden=true;send.before(jump);
 input.addEventListener('input',()=>{if(!send.disabled)status.textContent=''});
 jump.onclick=()=>{if(!conversationChatLastAnswer)return;const {id,host}=conversationChatLastAnswer;const mode=document.getElementById('watch-conversation-mode');if(mode)mode.value='questions';if(typeof selectWatchHost==='function')selectWatchHost(host);conversationChatScopeChanged();conversationChatFocus(id)};
});
