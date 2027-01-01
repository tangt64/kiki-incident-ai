(()=>{
 'use strict';
 const id=x=>document.getElementById(x), root=id('routing'),form=id('rt-form'),base='/api/settings/handoff';
 if(!root)return;
 const channels=id('rt-channels');
 let modified=false;
 const names=['1차 담당자','2차 담당자','팀장'];
 let state=null,editing='',pending=false,dirty=false,epoch=0,jump=false;
 function el(tag,text,cls){
  const n=document.createElement(tag);
  if(text!=null)n.textContent=text;
  if(cls)n.className=cls;
  return n;
 }
 function note(text='',error=false){
  const n=id(form.hidden?'rt-feedback':'rt-note');
  n.dataset.error=String(error);n.textContent=text;
 }
 function discard(){if(modified){channelNote("채널 변경을 저장하거나 취소하세요.",true);return false}return !dirty||confirm('저장하지 않은 수정 내용을 취소할까요?')}
 function close(){
  dirty=false;editing='';form.hidden=true;
  id('rt-steps').replaceChildren();id('rt-result').replaceChildren();id('rt-result').hidden=true;
  id('rt-host').replaceChildren();id('rt-unit').value='';id('rt-note').textContent='';
 }
 function busy(b){
  pending=b;
  for(const button of root.querySelectorAll('button'))button.disabled=b;
  form.inert=b;channels.inert=b;id('rt-probes').inert=b;
  probeButtons();
 }
 function button(text,cls,fn){
  const b=el('button',text,cls);b.type='button';b.onclick=fn;return b;
 }
 function channelNote(text='',error=false){
  const n=id('rt-channel-note');n.textContent=text;n.dataset.error=String(error);
  id('rt-channel-preview').hidden=true;
 }
 function probeButtons(){
  const email=id('rt-probe-kind').value==='email',c=state?.channels;
  const configured=email?!!c?.address:!!id('rt-probe-hook').value;
  const enabled=state?.mode==='on';
  id('rt-probe-send').disabled=pending||modified||!enabled||!configured;
  id('rt-probe-connect').disabled=pending||modified||!configured;
  id('rt-probe-preview').disabled=pending||modified;
  id('rt-probe-limit').textContent=modified?'채널 변경을 저장하거나 취소하세요.':
   [!configured?'저장된 채널이 없습니다.':'',!enabled?'실제 발송이 꺼져 있으면 테스트 발송도 차단됩니다.':'확인 후 1건만 발송합니다. 같은 채널은 30초 후 다시 보낼 수 있습니다.'].join(' ');
 }
 function probeChange(){
  const email=id('rt-probe-kind').value==='email';
  id('rt-probe-recipient').hidden=!email;
  id('rt-probe-destination').hidden=email;
  id('rt-probe-status').textContent='';
  id('rt-probe-help').textContent=email?'TLS 연결과 서버 응답을 확인합니다. 계정이 있으면 인증도 확인합니다.':'TLS 연결과 인증서만 확인합니다. 웹훅으로 요청을 전송하지 않습니다.';
  probeButtons();
 }
 function probeList(){
  const select=id('rt-probe-hook');select.replaceChildren();
  if(state.channels.has_webhook)select.add(new Option('공통 웹훅','common'));
  for(const r of state.rules)r.steps.forEach((a,i)=>{
   if(a.has_webhook&&!a.shared)select.add(new Option([r.host||'전체 서버',r.unit||'전체 서비스',names[i],a.name].join(' · '),r.id+':'+i));
  });
  if(!select.length)select.add(new Option('웹훅 없음',''));
  probeChange();
 }
 async function probe(action){
  if(pending||!state||modified)return;
  const channel=id('rt-probe-kind').value,to=id('rt-probe-to'),select=id('rt-probe-hook'),msg=id('rt-probe-status');
  const body={revision:state.revision,action,channel};
  if(channel==='email'){
   if(action!=='connect')body.email=to.value.trim();
   if(action==='send'&&(!body.email||!to.checkValidity())){to.focus();msg.dataset.error='true';msg.textContent='테스트 수신 이메일을 입력하세요.';return}
  }else if(select.value&&select.value!=='common'){
   const [rule,step]=select.value.split(':');body.rule=rule;body.step=Number(step);
  }
  if(action==='send'){
   const recipient=channel==='email'?body.email:select.selectedOptions[0].textContent;
   if(state.mode!=='on'||!confirm(recipient+'에 실제 테스트 메시지 1건을 발송할까요?'))return;
   body.confirm=true;
  }
  const ticket=epoch;busy(true);msg.dataset.error='false';msg.textContent='확인 중…';
  try{
   const v=await call(base+'/test','POST',body);
   if(ticket===epoch)msg.textContent=(action==='preview'?'미리보기 · 외부 연결 및 발송 0건\n':'')+v.message;
  }catch(e){if(ticket===epoch){msg.dataset.error='true';msg.textContent=e.message}}
  finally{if(ticket===epoch)busy(false)}
 }
 for(const kind of ['preview','connect','send'])id('rt-probe-'+kind).onclick=()=>probe(kind);
 for(const key of ['kind','hook','to'])id('rt-probe-'+key).oninput=probeChange;
 function showChannels(){
  const c=state.channels,on=state.enabled;
  modified=false;channels.reset();channelNote();id('rt-feedback').textContent='';
  id('rt-delivery').hidden=false;
  id('rt-delivery-result').textContent='';id('rt-delivery-result').dataset.error='false';
  id('rt-revert').hidden=true;
  const badge=id('rt-state');badge.dataset.mode=state.mode;
  badge.textContent=state.mode==='storage_error'?'발송 중지 · 이력 오류':on?'실제 발송 켜짐':'실제 발송 꺼짐';
  id('rt-explain').textContent=state.mode==='storage_error'?'전송 이력을 확인하세요. 발송을 끈 후 점검할 수 있습니다.':on?'정기 평가에서 미해결 장애를 전달합니다. 설정을 바꾸려면 발송을 먼저 끄세요.':'저장해도 발송되지 않습니다. 미리보기는 외부 서버에 연결하지 않습니다.';
  id('rt-toggle').textContent=on?'실제 발송 끄기':'실제 발송 켜기';
  id('rt-toggle').className=on?'rt-delete':'';
  id('rt-new').hidden=on;
  for(const key of ['address','from'])id('rt-'+key).value=c[key]||'';
  id('rt-account').value=c.user||'';id('rt-base').value=c.base_url||'';
  id('rt-tls').value=c.implicit_tls?'tls':'start';
  for(const [key,saved] of [['password',c.has_password],['hook',c.has_webhook]]){
   const inp=id('rt-'+key),clear=id('rt-no-'+key);
   inp.value='';inp.disabled=false;clear.checked=false;clear.parentElement.hidden=!saved||on;
   inp.placeholder=saved?'저장됨 · 비우면 유지':key==='hook'?'https://…':'인증이 필요할 때 입력';
   clear.onchange=()=>{inp.disabled=clear.checked;if(clear.checked)inp.value=''};
  }
  for(const f of channels.querySelectorAll('fieldset'))f.disabled=on;
  id('rt-ch-save').hidden=on;probeList();
 }
 function channelDraft(){
  const c=state.channels,val=k=>id('rt-'+k).value.trim();
  const password=id('rt-password').value,webhook=val('hook');
  return {address:val('address'),from:val('from'),user:val('account'),password,implicit_tls:val('tls')==='tls',webhook,base_url:val('base'),
   has_password:!!c.has_password&&!password&&!id('rt-no-password').checked,
   has_webhook:!!c.has_webhook&&!webhook&&!id('rt-no-hook').checked};
 }
 async function configure(kind){
  if(!state||pending)return;
  if(!form.hidden){channelNote('먼저 담당자 규칙 편집을 완료하거나 취소하세요.',true);return}
  const toggle=kind==='toggle',check=kind==='check',enable=!state.enabled;
  if(toggle&&modified){channelNote('채널 설정을 저장하거나 변경을 취소한 뒤 전환하세요.',true);return}
  if(!toggle&&!channels.reportValidity())return;
  if(toggle&&enable&&!confirm('실제 발송을 켤까요? 다음 정기 평가부터 기존 미해결 장애도 저장된 담당자에게 전달될 수 있습니다.'))return;
  const ticket=epoch;
  const body=toggle?{enable,confirm:enable}:{channels:channelDraft()};
  busy(true);channelNote();id('rt-delivery-result').textContent='';id('rt-delivery-result').dataset.error='false';
  try{
   const result=await call(base+(check?'/preview':''),check?'POST':'PUT',{revision:state.revision,...body});
   if(ticket!==epoch)return;
   if(check){
    const c=result.channels,box=id('rt-channel-preview');
    channelNote('실제 발송 0건 · 형식과 규칙만 검사했습니다.');
    const lines=[c.address?'이메일 · '+c.from+' → '+c.address+' ('+(c.implicit_tls?'TLS':'STARTTLS')+')':'이메일 · SMTP 미설정',
     '공통 메신저 · '+(c.has_webhook?'Slack 호환 HTTPS 웹훅':'미설정'),
     '담당자 규칙 '+result.rules+'개 · '+(result.issue||'전달 조건 충족'),
     '예시 알림 · [KIKI Incident AI] 자동 복구 미완료 · 1차 담당자 확인 요청',
     'app-01 / api.service · 복구 검증 실패'];
    if(c.base_url)lines.push('처리 접수 '+c.base_url.replace(/\/+$/,'')+'/#autopilot');
    box.textContent=lines.join('\n');box.hidden=false;return;
   }
   state=result;render();
   if(toggle)id('rt-delivery-result').textContent=state.enabled?'실제 발송을 켰습니다.':'실제 발송을 껐습니다.';
   else channelNote('채널 설정을 저장했습니다. 실제 발송은 꺼져 있습니다.');
  }catch(e){if(ticket===epoch){
   if(toggle){const n=id('rt-delivery-result');n.dataset.error='true';n.textContent=e.message}
   else channelNote(e.message,true);
  }}finally{if(ticket===epoch)busy(false)}
 }
 channels.addEventListener('input',()=>{id('rt-delivery-result').textContent='';modified=true;probeChange();channelNote();id('rt-revert').hidden=false});
 channels.onsubmit=e=>{e.preventDefault();configure('save')};
 id('rt-toggle').onclick=()=>configure('toggle');
 id('rt-check').onclick=()=>configure('check');
 id('rt-revert').onclick=showChannels;
 function render(){
  showChannels();
  const list=id('rt-list');list.replaceChildren();
  id('routing-count').textContent=state.rules.length+'개 규칙';
  if(!state.rules.length)list.append(el('p','저장된 규칙이 없습니다. 규칙을 추가해 전달 순서를 확인하세요.','meta'));
  for(const r of state.rules){
   const row=el('div',null,'rt-rule'),desc=el('div');
   const title=(r.host||'전체 서버')+' / '+(r.unit||'전체 서비스');
   desc.append(el('strong',title),el('p',r.steps.map((a,i)=>names[i]+' '+a.name+' · '+[a.email?'메일':'',a.shared?"공통 메신저":a.has_webhook?'메신저':''].filter(Boolean).join('+')+' · '+a.minutes+'분').join(' → '),'meta'));
   row.append(desc,button('수정','secondary',()=>{if(discard())edit(r)}),
    button('삭제','rt-delete',()=>{if(discard()&&confirm(title+' 알림 규칙을 삭제할까요?'))request('DELETE',{id:r.id})}));
   if(state.enabled)row.querySelectorAll("button").forEach(b=>b.hidden=true);list.append(row);
  }
 }
 function makeStep(i,a){
  const field=el('fieldset');field.append(el('legend',names[i]));
  function add(text,key,type,value){
   const label=el('label',text),n=el(type==='select'?'select':'input');
   n.id='rt-'+key+'-'+i;
   if(type!=='select'){n.type=type;n.value=value??''}
   label.append(n);field.append(label);return n;
  }
  const user=add('담당 계정','user','select');
  user.add(new Option('외부 담당자 · 직접 입력',''));
  for(const [key,value] of Object.entries(state.users))user.add(new Option(value+' ('+key+')',key));
  if(a.user&&!Object.hasOwn(state.users,a.user))user.add(new Option('계정 재지정 필요',a.user));
  user.value=a.user||'';
  const person=add('담당자 이름','name','text',a.name);
  person.required=true;person.maxLength=80;person.placeholder='담당자 또는 팀 이름';
  let externalName=a.user?'':person.value;person.readOnly=!!a.user;
  function sync(){
   if(!person.readOnly)externalName=person.value;
   person.readOnly=!!user.value;
   person.required=!user.value;
   person.value=user.value?(state.users[user.value]||'계정 재지정 필요'):externalName;
  }
  user.onchange=sync;sync();
  const mail=add('이메일','email','email',a.email);
  mail.placeholder='oncall@example.org';mail.maxLength=254;
  const hook=add('메신저 웹훅 · HTTPS','webhook','password');
  hook.autocomplete='new-password';hook.maxLength=2048;
  hook.placeholder=a.has_webhook?'저장됨 · 비우면 유지':'Slack 호환 웹훅 URL';
  if(a.has_webhook){
   const clear=add('저장된 웹훅 제거','clear','checkbox');
   clear.parentElement.className='rt-clear';clear.parentElement.prepend(clear);
   clear.onchange=()=>{hook.disabled=clear.checked;if(clear.checked)hook.value=''};
  }
  if(state.channels.has_webhook){
   const shared=add('공통 웹훅 사용','shared','checkbox'),clear=id('rt-clear-'+i);
   shared.checked=!!a.shared;shared.parentElement.className='rt-clear';shared.parentElement.prepend(shared);
   shared.onchange=()=>{
    if(clear){clear.checked=shared.checked;clear.disabled=shared.checked}
    hook.disabled=shared.checked;if(shared.checked)hook.value='';
   };
   shared.onchange();
  }
  const wait=add(i?'직전 단계 미응답 시간 (분)':'자동 처리 보류 시간 (분)','minutes','number',a.minutes??[10,15,30][i]);
  wait.required=true;wait.min='1';wait.max='1440';wait.step='1';
  field.append(el('small',i?'직전 채널이 접수한 시각부터 계산합니다.':'실행·검증 실패는 대기 없이 전달합니다.'));
  return field;
 }
 function depth(){
  [...id('rt-steps').children].forEach((field,i)=>{field.hidden=field.disabled=i>=Number(id('rt-depth').value)});
 }
 function edit(r={steps:[]}){
  if(!state||pending||state.enabled)return;
  channelNote();close();editing=r.id||'';
  id('rt-feedback').textContent='';
  id('rt-title').textContent=editing?'알림 규칙 수정':'새 알림 규칙';
  const host=id('rt-host');
  host.add(new Option('서버 선택',''));host.add(new Option('전체 서버','*'));
  for(const key of Object.keys(state.hosts).sort())host.add(new Option(key,key));
  if(r.host&&!state.hosts[r.host])host.add(new Option(r.host+' (재지정 필요)',r.host));
  host.value=editing?r.host||'*':'';
  id('rt-unit').value=r.unit||'';
  id('rt-depth').value=String(r.steps.length||3);
  names.forEach((_,i)=>id('rt-steps').append(makeStep(i,r.steps[i]||{})));
  depth();form.hidden=false;host.focus();
 }
 function draft(){
  const steps=[];
  for(let i=0;i<Number(id('rt-depth').value);i++){
   const val=key=>id('rt-'+key+'-'+i).value.trim();
   const hook=val('webhook'),clear=id('rt-clear-'+i);
   steps.push({shared:!!id('rt-shared-'+i)?.checked,user:val('user'),name:val('name'),email:val('email'),webhook:hook,has_webhook:!!clear&&!clear.checked&&!hook,minutes:Number(val('minutes'))});
  }
  const host=id('rt-host').value;
  return {id:editing,host:host==='*'?'':host,unit:id('rt-unit').value.trim(),steps};
 }
 function preview(v){
  const result=id('rt-result');result.replaceChildren();result.hidden=false;
  const steps=v.rule.steps;
  for(const [title,items] of [['계속 미응답',v.unanswered],['처리 접수 시',v.acknowledged]]){
   const panel=el('div'),list=el('ol');
   panel.append(el('strong',title),list);
   const start=Date.parse(items[0].received);
   for(const item of items){
    const minutes=Math.round((Date.parse(item.received)-start)/60000),a=steps[item.level];
    const channels=[a.email?'이메일':'',a.shared?"공통 메신저":a.has_webhook?'메신저':''].filter(Boolean).join(' + ');
    list.append(el('li',(minutes?minutes+'분 후':'최초 전달')+' · '+item.name+' · '+a.name+' ('+channels+')'+(item.acknowledged_by?' · 접수 완료, 이후 전달 중지':'')));
   }
   result.append(panel);
  }
  note('실제 발송 0건 · 실행 실패는 즉시, 보류 상태는 '+steps[0].minutes+'분 후 최초 전달합니다.');
 }
 async function request(method,rule){
  if(pending)return;
  if(modified){channelNote('채널 변경을 먼저 저장하거나 취소하세요.',true);return}
  const ticket=epoch;busy(true);note(method==='POST'?'미리보기 생성 중…':'처리 중…');
  try{
   const result=await call(base+(method==='POST'?'/preview':''),method,rule?{revision:state.revision,rule}:undefined);
   if(ticket!==epoch)return;
   if(method==='POST'){preview(result);return}
   close();state=result;render();
   note(method==='PUT'?'저장했습니다. 미리보기에만 적용되며 실제 발송은 꺼져 있습니다.':method==='DELETE'?'규칙을 삭제했습니다.':'');
  }catch(e){if(ticket===epoch)note(e.message,true)}
  finally{if(ticket===epoch)busy(false)}
 }
 function reset(){
  epoch++;state=null;id('rt-probe-to').value='';id('rt-probe-hook').replaceChildren();id('rt-probe-status').textContent='';id('rt-probes').open=false;modified=false;channels.reset();id('rt-delivery').hidden=true;id('rt-channel-preview').textContent='';id('rt-state').textContent='상태 확인 중';id('rt-state').dataset.mode='';close();busy(false);root.hidden=true;root.open=false;
  id('rt-list').replaceChildren();id('routing-count').textContent='';id('rt-feedback').textContent='';
 }
 async function enter(){
  reset();
  if(location.hash!=='#autopilot-policy')return;
  const ticket=epoch;
  await authReady;if(ticket!==epoch||!isAuthenticated())return;
  try{
   const actor=await call('/api/session');
   if(ticket!==epoch||actor.role!=='admin')return;
   root.hidden=false;root.open=jump;jump=false;
   await request('GET');
   if(ticket===epoch&&root.open)root.scrollIntoView({block:'start'});
  }catch{if(ticket===epoch)reset()}
 }
 id('rt-new').onclick=()=>{if(discard())edit()};
 id('rt-cancel').onclick=()=>{if(discard())close()};
 id('rt-reload').onclick=()=>{if(discard())request('GET')};
 id('rt-depth').onchange=depth;
 const changed=()=>{dirty=true;id('rt-result').hidden=true;note()};
 form.addEventListener('input',changed);form.addEventListener('change',changed);
 form.onsubmit=e=>{
  e.preventDefault();const rule=draft();
  if(!rule.host&&!rule.unit&&!confirm('전체 서버의 기본 규칙으로 저장할까요?'))return;
  request('PUT',rule);
 };
 id('rt-preview').onclick=()=>{if(form.reportValidity())request('POST',draft())};
 id('handoff-edit-link').onclick=()=>{jump=true};
 window.addEventListener('hashchange',enter);
 id('token').addEventListener('input',enter);
 authReady.then(enter);
})();
