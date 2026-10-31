/* Interactive SSH: credentials and shell remain on the application server. */
(()=>{
 const dialog=document.createElement('dialog');dialog.className='ssh-console-dialog';dialog.setAttribute('aria-labelledby','ssh-console-title');
 dialog.innerHTML='<div class="ssh-console-header"><h2 id="ssh-console-title">노드 SSH 콘솔</h2><button type="button" class="secondary" id="ssh-console-close">닫기</button></div><div class="ssh-console-body"><p class="ssh-console-status" role="status"></p><div class="ssh-terminal"></div><div class="ssh-console-actions"><button type="button" id="ssh-console-reconnect">다시 연결</button><button type="button" class="secondary" id="ssh-console-disconnect">연결 종료</button><button type="button" class="secondary" id="ssh-console-command">상태 확인 명령 넣기</button></div><p class="ssh-console-note">등록된 SSH 계정으로 직접 작업합니다. 입력한 명령은 해당 노드에서 실행됩니다. 접속 이력만 저장하며 명령·터미널 출력은 저장하지 않습니다. 최대 연결 시간 30분.</p><details><summary>SSH 접속 이력</summary><ul class="ssh-console-history"></ul></details></div>';
 document.body.append(dialog);
 const status=dialog.querySelector('[role=status]'),terminalElement=dialog.querySelector('.ssh-terminal'),reconnect=dialog.querySelector('#ssh-console-reconnect'),disconnect=dialog.querySelector('#ssh-console-disconnect'),command=dialog.querySelector('#ssh-console-command');
 let term,fit,session,abort,host='',unit='',generation=0,batch='',timer,queue=Promise.resolve();
 function label(text,state=''){status.textContent=text;status.dataset.state=state}
 async function request(path,method='GET',body){await authReady;const h=authHeaders();if(body)h['Content-Type']='application/json';const res=await fetch(path,{method,headers:h,credentials:'same-origin',body:body?JSON.stringify(body):undefined});if(!res.ok)throw Error(await res.text());return res.json()}
 async function history(){try{const rows=await request('/api/ssh/history');const list=dialog.querySelector('.ssh-console-history');list.replaceChildren();const names={connected:'접속 중',connecting:'연결 준비',disconnected:'연결 종료',failed:'접속 실패',timeout:'시간 만료',unattached:'화면 연결 만료',server_restarted:'서버 재시작',audit_failed:'기록 저장 실패'};for(const row of rows){let li=document.createElement('li');li.textContent=`${new Date(row.at).toLocaleString('ko-KR')} · ${row.host} · ${row.actor} · ${names[row.status]||row.status}${row.ended_at?' · 종료 '+new Date(row.ended_at).toLocaleTimeString('ko-KR'):''}`;list.append(li)}if(!rows.length){let li=document.createElement('li');li.textContent='접속 이력이 없습니다.';list.append(li)}}catch(e){label(e.message,'error')}}
 function controls(connected){if(term)term.options.disableStdin=!connected;disconnect.disabled=!connected;command.disabled=!connected;reconnect.disabled=connected}
 async function closeSession(){generation++;clearTimeout(timer);batch='';abort?.abort();abort=null;const id=session;session=null;controls(false);if(id)try{await request('/api/ssh/sessions/'+id,'DELETE')}catch{};label('연결 종료 · 다시 연결할 수 있습니다.');await history()}
 function input(body){const id=session,g= generation;if(!id)return;queue=queue.then(async()=>{if(id!==session||g!==generation)return;await request('/api/ssh/sessions/'+id+'/input','POST',body)}).catch(async e=>{if(g===generation){const error=e.message;await closeSession();label('입력 실패: '+error,'error')}})}
 function flush(){clearTimeout(timer);const data=batch;batch='';if(data){const chars=Array.from(data);for(let i=0;i<chars.length;i+=1000)input({data:chars.slice(i,i+1000).join('')})}}
 function resize(){if(!term||!dialog.open)return;fit.fit();if(session)input({cols:term.cols,rows:term.rows})}
 async function connect(){
  await closeSession();const g=generation;reconnect.disabled=true;label(host+' · SSH 연결 중…');term.reset();
  try{const result=await request('/api/ssh/sessions','POST',{host});if(g!==generation){await request('/api/ssh/sessions/'+result.id,'DELETE');return};session=result.id;abort=new AbortController();controls(true);label(host+' · SSH 연결됨 · 직접 검사 가능','connected');resize();term.focus();history();
   const res=await fetch('/api/ssh/sessions/'+session+'/output',{headers:authHeaders(),credentials:'same-origin',signal:abort.signal});if(!res.ok)throw Error(await res.text());const reader=res.body.getReader(),decoder=new TextDecoder();let pending='';while(g===generation){const {value,done}=await reader.read();if(done)break;pending+=decoder.decode(value,{stream:true});let pos;while((pos=pending.indexOf('\n'))>=0){const record=JSON.parse(pending.slice(0,pos));pending=pending.slice(pos+1);if(record.data)term.write(Uint8Array.from(atob(record.data),c=>c.charCodeAt(0)))}}
   if(g===generation){session=null;controls(false);label('SSH 연결이 종료됐습니다. 필요하면 다시 연결하세요.');await history()}
  }catch(e){if(g===generation){const error=e.message;await closeSession();label('접속 실패: '+error,'error')}}finally{if(g===generation)reconnect.disabled=!!session}
 }
 window.openSSHConsole=async(node,service='')=>{
  if(dialog.open)await closeSession();host=node;unit=service;dialog.querySelector('h2').textContent=node+' · SSH 콘솔';dialog.showModal();
  if(!term){term=new Terminal({cursorBlink:true,fontSize:13,fontFamily:'Consolas, monospace',scrollback:2000,theme:{background:'#102039',foreground:'#e4edfa',cursor:'#77b7ff'}});fit=new FitAddon.FitAddon();term.loadAddon(fit);term.open(terminalElement);term.onData(data=>{if(!session)return;batch+=data;if(batch.length>4096)flush();else{clearTimeout(timer);timer=setTimeout(flush,45)}});new ResizeObserver(resize).observe(terminalElement)}
  resize();await connect();
 };
 dialog.querySelector('#ssh-console-close').onclick=()=>dialog.close();dialog.addEventListener('close',closeSession);dialog.addEventListener('cancel',()=>{});disconnect.onclick=closeSession;reconnect.onclick=connect;
 command.onclick=()=>{const safe=/^[a-zA-Z0-9_.@:-]+$/.test(unit);input({data:safe?`systemctl status --no-pager -- '${unit}'`:'hostname; uptime; free -h; df -h'});term.focus()};dialog.querySelector('details').addEventListener('toggle',e=>{if(e.target.open)history()});controls(false);
})();
