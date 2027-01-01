/* Cookie sessions take priority; user management keeps existing server RBAC. */
var accountSession=null;
async function refreshAccountSession(){const r=await fetch('/api/auth/status',{credentials:'same-origin',cache:'no-store'});if(!r.ok)throw Error('로그인 상태를 확인하지 못했습니다.');const value=await r.json();accountSession=value?.authenticated?value:null;return accountSession}
var authReady=refreshAccountSession().catch(()=>{});
function isAuthenticated(){return !!accountSession||!!document.getElementById('token')?.value}
function authHeaders(){return accountSession?{'X-CSRF-Token':accountSession.csrf_token}:{'X-Incident-Token':document.getElementById('token')?.value||''}}
function accountElement(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e}
function clearAccountTokens(){for(const storage of ['localStorage','sessionStorage'])try{window[storage].removeItem('kiki-incident-api-token');window[storage].removeItem('kiki-incident-api-token-remember')}catch{}}
function renderAccount(){
 const label=document.getElementById('account-label');if(!label)return;
 label.textContent=accountSession?accountSession.label:isAuthenticated()?'API 토큰 입력됨':'로그인 필요';
 const role=document.getElementById('account-role'),link=document.getElementById('account-link'),card=document.querySelector('.sidebar-account');
 role.textContent=accountSession?(accountSession.role==='admin'?'관리자':accountSession.role==='operator'?'운영자':'조회자'):isAuthenticated()?'요청 시 인증 확인':'계정 연결 필요';
 link.textContent=accountSession?'내 계정':isAuthenticated()?'계정 로그인':'로그인';card.dataset.auth=accountSession?'account':isAuthenticated()?'token':'guest';
 const status=document.getElementById('account-status');status.classList.remove('is-error');status.dataset.state=accountSession?'account':'guest';
 status.textContent=accountSession?accountSession.label+' · '+role.textContent+' · 세션 만료 '+new Date(accountSession.expires_at).toLocaleString('ko-KR'):isAuthenticated()?'API 토큰으로 접속 중입니다. 계정 로그인으로 전환할 수 있습니다.':'아이디와 비밀번호로 운영 콘솔에 접속하세요.';
 document.getElementById('user-login-form').hidden=!!accountSession;document.getElementById('user-account').hidden=!accountSession;
 document.getElementById('account-session-description').textContent=accountSession?accountSession.label+' ('+accountSession.id+') · '+role.textContent:'';
 const token=document.getElementById('token');token.disabled=!!accountSession;token.title=accountSession?'로그아웃 후 API 토큰으로 접속할 수 있습니다.':'';
}
async function logoutAccount(){try{if(accountSession)await call('/api/auth/logout','POST',{});document.getElementById('token').value='';clearAccountTokens();accountSession=null;renderAccount();location.hash='#login';location.reload()}catch(e){message('로그아웃 실패: '+e.message,true)}}
var editingUser=null,managedUsers=[],usersFormInitialized=false;
function userNotice(text,error=false){const box=document.getElementById('users-action-status');box.hidden=!text;box.dataset.error=String(error);box.textContent=text}
function activeAdminCount(){return managedUsers.filter(u=>u.admin&&!u.disabled).length}
function validateAccountFields(){
 const bytes=v=>new TextEncoder().encode(v).length;
 const password=document.getElementById('user-password'),confirm=document.getElementById('user-password-confirm'),name=document.getElementById('user-name');
 password.setCustomValidity(password.value&&(bytes(password.value)<12||bytes(password.value)>72)?'비밀번호는 UTF-8 기준 12~72바이트로 입력하세요.':'');
 confirm.required=password.required||!!password.value;confirm.setCustomValidity(password.value!==confirm.value?'비밀번호가 일치하지 않습니다.':'');
 name.setCustomValidity(bytes(name.value.trim())>100?'표시 이름은 UTF-8 기준 100바이트 이내로 입력하세요.':'');
 document.getElementById('user-name-help').textContent=bytes(name.value.trim())+' / 100바이트';
 const newPassword=document.getElementById('password-new'),newConfirm=document.getElementById('password-new-confirm');
 newPassword.setCustomValidity(newPassword.value&&(bytes(newPassword.value)<12||bytes(newPassword.value)>72)?'새 비밀번호는 UTF-8 기준 12~72바이트로 입력하세요.':'');
 newConfirm.setCustomValidity(newPassword.value!==newConfirm.value?'새 비밀번호가 일치하지 않습니다.':'');
}
function resetUserForm(focus=false){
 editingUser=null;userNotice('');const form=document.getElementById('user-edit-form');form.reset();document.getElementById('user-id').disabled=false;document.getElementById('user-password').required=true;
 document.getElementById('user-form-title').textContent='사용자 추가';document.getElementById('user-form-context').textContent='새 계정의 정보와 권한을 입력하세요.';
 const first=activeAdminCount()===0;document.getElementById('user-admin').checked=first;document.getElementById('user-admin').disabled=first;document.getElementById('user-disabled').disabled=first;
 document.getElementById('user-admin-protection').textContent=first?'첫 계정은 활성 관리자로 생성해야 합니다.':'';validateAccountFields();renderManagedUsers();if(focus===true){form.scrollIntoView({block:'start',behavior:'smooth'});document.getElementById('user-id').focus({preventScroll:true})}
}
function editManagedUser(user){
 editingUser=user.id;document.getElementById('user-form-title').textContent='사용자 수정';document.getElementById('user-form-context').textContent=user.name+' ('+user.id+') · 수정하면 기존 로그인이 해제됩니다.';
 for(const [id,value]of [['user-id',user.id],['user-name',user.name],['user-password',''],['user-password-confirm','']])document.getElementById(id).value=value;
 document.getElementById('user-id').disabled=true;document.getElementById('user-password').required=false;
 const last=user.admin&&!user.disabled&&activeAdminCount()===1;document.getElementById('user-admin').checked=user.admin;document.getElementById('user-disabled').checked=user.disabled;
 document.getElementById('user-admin').disabled=last;document.getElementById('user-disabled').disabled=last;document.getElementById('user-admin-protection').textContent=last?'마지막 활성 관리자는 삭제·비활성화하거나 권한을 낮출 수 없습니다.':'';
 validateAccountFields();renderManagedUsers();document.getElementById('user-edit-form').scrollIntoView({block:'start',behavior:'smooth'});document.getElementById('user-name').focus({preventScroll:true});
}
function renderManagedUsers(){
 const list=document.getElementById('users-list');if(!list)return;const query=document.getElementById('users-search').value.trim().toLocaleLowerCase(),role=document.getElementById('users-role-filter').value,state=document.getElementById('users-state-filter').value;
 const users=managedUsers.filter(u=>(!query||(u.id+' '+u.name).toLocaleLowerCase().includes(query))&&(role==='all'||(role==='admin')===u.admin)&&(state==='all'||(state==='disabled')===u.disabled));
 document.getElementById('users-result-count').textContent='전체 '+managedUsers.length+'명 · 표시 '+users.length+'명';list.replaceChildren();
 for(const user of users){
  const row=accountElement('article',undefined,'managed-user'+(user.disabled?' identity-disabled':'')+(editingUser===user.id?' is-selected':''));row.dataset.userId=user.id;
  const identity=accountElement('div',undefined,'user-identity');identity.append(accountElement('strong',user.name),accountElement('span',user.id,'meta'));const badges=accountElement('div',undefined,'user-badges');
  badges.append(accountElement('span',user.admin?'관리자':'운영자','user-badge '+(user.admin?'admin':'')),accountElement('span',user.disabled?'비활성':'활성','user-badge '+(user.disabled?'disabled':'active')));
  if(accountSession?.id===user.id)badges.append(accountElement('span','내 계정','user-badge self'));identity.append(badges);
  if(user.created_at)identity.append(accountElement('span','등록 '+new Date(user.created_at).toLocaleDateString('ko-KR'),'meta'));
  const actions=accountElement('div',undefined,'account-actions'),edit=accountElement('button','수정','secondary'),remove=accountElement('button','삭제','danger');edit.type=remove.type='button';edit.setAttribute('aria-label',user.id+' 수정');remove.setAttribute('aria-label',user.id+' 삭제');edit.onclick=()=>editManagedUser(user);
  const last=user.admin&&!user.disabled&&activeAdminCount()===1;remove.disabled=last;remove.title=last?'마지막 활성 관리자는 삭제할 수 없습니다.':'계정을 삭제해도 기존 작업 이력은 유지됩니다.';
  remove.onclick=async()=>{if(!confirm(user.name+' ('+user.id+') 계정을 삭제할까요? 기존 작업 기록은 유지됩니다.'))return;remove.disabled=true;try{await call('/api/users/'+encodeURIComponent(user.id),'DELETE');if(accountSession?.id===user.id){location.hash='#login';location.reload();return}await loadUsers();resetUserForm();userNotice('사용자 계정을 삭제했습니다.')}catch(e){userNotice(e.message,true);remove.disabled=false}};
  actions.append(edit,remove);row.append(identity,actions);list.append(row);
 }
 if(!users.length)list.append(accountElement('p',managedUsers.length?'검색 조건에 맞는 사용자가 없습니다.':'등록된 사용자가 없습니다. 첫 관리자 계정을 생성하세요.','users-empty'));
}
async function loadUsers(){
 window.loadDemoSettings?.();
 const status=document.getElementById('users-status'),form=document.getElementById('user-edit-form'),list=document.getElementById('users-list');if(!status)return;status.textContent='사용자 목록을 불러오는 중입니다.';
 try{managedUsers=await call('/api/users');form.hidden=false;document.getElementById('users-summary').hidden=false;document.getElementById('users-filters').hidden=false;document.getElementById('users-new').disabled=false;
  status.textContent=managedUsers.length?'계정 변경은 관리자만 수행할 수 있습니다. 계정 수정 시 해당 사용자의 모든 기기 로그인이 해제됩니다.':'첫 관리자 계정을 추가하세요.';
  const summary=document.getElementById('users-summary');summary.replaceChildren();for(const [label,count]of [['전체 사용자',managedUsers.length],['활성 계정',managedUsers.filter(u=>!u.disabled).length],['활성 관리자',activeAdminCount()],['비활성 계정',managedUsers.filter(u=>u.disabled).length]]){const box=accountElement('div');box.append(accountElement('span',label),accountElement('strong',String(count)));summary.append(box)}
  const removed=editingUser&&!managedUsers.some(u=>u.id===editingUser);if(removed)editingUser=null;if(!usersFormInitialized||removed){usersFormInitialized=true;resetUserForm()}else renderManagedUsers();
 }catch(e){managedUsers=[];editingUser=null;usersFormInitialized=false;form.hidden=true;list.replaceChildren();document.getElementById('users-summary').hidden=true;document.getElementById('users-filters').hidden=true;document.getElementById('users-new').disabled=true;document.getElementById('users-result-count').textContent='';status.textContent=isAuthenticated()?'관리자 인증을 확인하세요. '+e.message:'사용자 관리에는 관리자 계정 또는 관리자 API 토큰이 필요합니다.'}
}
document.addEventListener('DOMContentLoaded',async()=>{
 await authReady;renderAccount();
 if(!isAuthenticated() && !['#login','#tokens'].includes(location.hash)){
  location.replace('#login');
 }
 document.getElementById('token').addEventListener('input',()=>{renderAccount();if(location.hash==='#users')loadUsers()});
 const toggle=document.getElementById('login-password-toggle'),loginPassword=document.getElementById('login-password');
 function hidePassword(){loginPassword.type='password';toggle.textContent='표시';toggle.setAttribute('aria-pressed','false');toggle.setAttribute('aria-label','비밀번호 표시')}
 toggle.onclick=()=>{const visible=loginPassword.type==='password';loginPassword.type=visible?'text':'password';toggle.textContent=visible?'숨김':'표시';toggle.setAttribute('aria-pressed',String(visible));toggle.setAttribute('aria-label',visible?'비밀번호 숨김':'비밀번호 표시')};
 for(const type of ['keyup','keydown'])loginPassword.addEventListener(type,e=>document.getElementById('login-caps-lock').hidden=!e.getModifierState('CapsLock'));
 document.getElementById('user-login-form').addEventListener('submit',async e=>{
  e.preventDefault();const button=e.submitter;button.disabled=true;const original=button.textContent;button.textContent='로그인 중…';hidePassword();
  try{if(new TextEncoder().encode(loginPassword.value).length>72)throw Error('비밀번호는 UTF-8 기준 72바이트 이내로 입력하세요.');const response=await fetch('/api/auth/login',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.getElementById('login-username').value.trim(),password:loginPassword.value,remember:document.getElementById('login-remember').checked})});if(!response.ok){const detail=(await response.text()).trim();throw Error(response.status===401?'아이디 또는 비밀번호를 확인하세요.':response.status===429?'로그인 시도가 많습니다. 잠시 후 다시 시도하세요.':response.status===403?'접속 주소와 서버 설정을 확인하세요.':detail&&!detail.includes('<')&&detail.length<180?detail:'로그인 요청을 처리하지 못했습니다. 잠시 후 다시 시도하세요.')};if(!await refreshAccountSession())throw Error('로그인 세션이 저장되지 않았습니다. 브라우저의 쿠키 설정을 확인하세요.');loginPassword.value='';document.getElementById('token').value='';clearAccountTokens();renderAccount();location.hash='#nodes';location.reload()}
  catch(error){const status=document.getElementById('account-status');status.textContent=error instanceof TypeError?'서버에 연결하지 못했습니다. 연결 상태를 확인한 뒤 다시 시도하세요.':error.message;status.classList.add('is-error');loginPassword.value='';loginPassword.setAttribute('aria-invalid','true');loginPassword.focus();message(status.textContent,true)}finally{button.disabled=false;button.textContent=original}
 });
 loginPassword.addEventListener('input',()=>loginPassword.removeAttribute('aria-invalid'));
 for(const id of ['user-password','user-password-confirm','user-name','password-new','password-new-confirm'])document.getElementById(id).addEventListener('input',validateAccountFields);
 document.getElementById('user-logout').onclick=logoutAccount;
 document.getElementById('password-change-form').addEventListener('submit',async e=>{e.preventDefault();validateAccountFields();if(!e.currentTarget.reportValidity())return;e.submitter.disabled=true;try{await call('/api/auth/password','POST',{current_password:document.getElementById('password-current').value,new_password:document.getElementById('password-new').value});clearAccountTokens();accountSession=null;renderAccount();location.hash='#login';location.reload()}catch(error){message(error.message,true);e.submitter.disabled=false}});
 document.getElementById('user-edit-cancel').onclick=()=>resetUserForm(true);document.getElementById('users-new').onclick=()=>resetUserForm(true);document.getElementById('users-refresh').onclick=loadUsers;
 for(const id of ['users-search','users-role-filter','users-state-filter'])document.getElementById(id).addEventListener(id==='users-search'?'input':'change',renderManagedUsers);
 document.getElementById('user-edit-form').addEventListener('submit',async e=>{
  e.preventDefault();validateAccountFields();if(!e.currentTarget.reportValidity())return;const button=e.submitter;button.disabled=true;
  try{const id=editingUser;await call(id?'/api/users/'+encodeURIComponent(id):'/api/users',id?'PUT':'POST',{username:document.getElementById('user-id').value,name:document.getElementById('user-name').value,password:document.getElementById('user-password').value,admin:document.getElementById('user-admin').checked,disabled:document.getElementById('user-disabled').checked});document.getElementById('user-password').value='';document.getElementById('user-password-confirm').value='';if(accountSession?.id===id){location.reload();return}editingUser=null;await loadUsers();resetUserForm();userNotice(id?'사용자 정보를 저장하고 기존 로그인을 해제했습니다.':'사용자 계정이 생성되었습니다.')}catch(error){userNotice(error.message,true)}finally{button.disabled=false}
 });
 window.addEventListener('hashchange',()=>{renderAccount();if(location.hash==='#users')loadUsers()});
 if(accountSession){await loadIncidentActor();refresh();loadGateway()}if(location.hash==='#users')loadUsers();
});
