/* Cookie sessions take priority in the browser; API clients can still use tokens. */
var accountSession=null;
var authReady=fetch('/api/auth/status',{credentials:'same-origin'}).then(r=>r.ok?r.json():null).then(s=>{if(s?.authenticated)accountSession=s}).catch(()=>{});
function isAuthenticated(){return !!accountSession||!!document.getElementById('token')?.value}
function authHeaders(){return accountSession?{'X-CSRF-Token':accountSession.csrf_token}:{'X-Incident-Token':document.getElementById('token')?.value||''}}
function renderAccount(){
 const label=document.getElementById('account-label');if(!label)return;
 label.textContent=accountSession?accountSession.label:isAuthenticated()?'API 토큰 입력됨':'로그인 필요';
 const role=document.getElementById('account-role'),link=document.getElementById('account-link'),card=document.querySelector('.sidebar-account');
 role.textContent=accountSession?(accountSession.role==='admin'?'관리자':accountSession.role==='operator'?'운영자':'조회자'):isAuthenticated()?'요청 시 인증 확인':'계정 연결 필요';
 link.textContent=accountSession?'내 계정':isAuthenticated()?'계정 로그인':'로그인';
 card.dataset.auth=accountSession?'account':isAuthenticated()?'token':'guest';
 const status=document.getElementById('account-status');status.classList.remove('is-error');
 status.textContent=accountSession?accountSession.label+' ('+accountSession.id+') · 세션 만료: '+new Date(accountSession.expires_at).toLocaleString('ko-KR'):isAuthenticated()?'API 토큰이 입력되어 있습니다. API 요청 시 유효성을 확인합니다.':'아이디와 비밀번호를 입력하세요.';
 document.getElementById('user-login-form').hidden=!!accountSession;
 document.getElementById('user-account').hidden=!accountSession;
 const token=document.getElementById('token');token.disabled=!!accountSession;
 token.title=accountSession?'로그아웃 후 API 토큰으로 접속할 수 있습니다.':'';
}
async function logoutAccount(){
 try{if(accountSession)await call('/api/auth/logout','POST',{});document.getElementById('token').value='';localStorage.removeItem('kiki-incident-api-token');localStorage.removeItem('kiki-incident-api-token-remember');sessionStorage.removeItem('kiki-incident-api-token');location.hash='#login';location.reload()}catch(e){message('로그아웃 실패: '+e.message,true)}
}
var editingUser=null,managedUsers=[];
function resetUserForm(){editingUser=null;const form=document.getElementById('user-edit-form');form.reset();document.getElementById('user-id').disabled=false;document.getElementById('user-password').required=true;document.getElementById('user-form-title').textContent='사용자 추가';document.getElementById('user-admin').checked=managedUsers.length===0}
async function loadUsers(){
 const status=document.getElementById('users-status'),form=document.getElementById('user-edit-form'),list=document.getElementById('users-list');if(!status)return;
 try{
  managedUsers=await call('/api/users');form.hidden=false;status.textContent=managedUsers.length?managedUsers.length+'명 · 계정 수정 시 모든 기기의 로그인이 해제됩니다.':'첫 관리자 계정을 추가하세요. 관리자 API 토큰은 서버에서 확인할 수 있습니다.';list.replaceChildren();
  if(!editingUser)resetUserForm();
  for(const user of managedUsers){
   const row=document.createElement('article');row.className='managed-user';const heading=document.createElement('strong');heading.textContent=user.name+' ('+user.id+')';const info=document.createElement('span');info.className='meta';info.textContent=(user.admin?'관리자':'일반 사용자')+' · '+(user.disabled?'비활성':'활성');const actions=document.createElement('div');actions.className='account-actions';
   const edit=document.createElement('button');edit.type='button';edit.className='secondary';edit.textContent='수정';edit.onclick=()=>{editingUser=user.id;document.getElementById('user-form-title').textContent='사용자 수정';document.getElementById('user-id').value=user.id;document.getElementById('user-id').disabled=true;document.getElementById('user-name').value=user.name;document.getElementById('user-password').value='';document.getElementById('user-password').required=false;document.getElementById('user-admin').checked=user.admin;document.getElementById('user-disabled').checked=user.disabled;form.scrollIntoView({block:'start'})};
   const remove=document.createElement('button');remove.type='button';remove.className='secondary';remove.textContent='삭제';remove.onclick=async()=>{if(!confirm(user.name+' 계정을 삭제할까요? 기존 작업 기록은 유지됩니다.'))return;remove.disabled=true;try{await call('/api/users/'+encodeURIComponent(user.id),'DELETE');if(accountSession?.id===user.id){location.reload();return}resetUserForm();await loadUsers();message('사용자 계정을 삭제했습니다.')}catch(e){message(e.message,true);remove.disabled=false}};
   actions.append(edit,remove);row.append(heading,info,actions);list.append(row);
  }
 }catch(e){form.hidden=true;list.replaceChildren();status.textContent=isAuthenticated()?'관리자 계정 또는 관리자 API 토큰으로 접속하세요. '+e.message:'사용자 관리에는 관리자 인증이 필요합니다. 처음 접속하면 관리자 API 토큰을 입력하세요.'}
}
document.addEventListener('DOMContentLoaded',async()=>{
 await authReady;renderAccount();
 document.getElementById('token').addEventListener('input',()=>{renderAccount();if(location.hash==='#users')loadUsers()});
 document.getElementById('user-login-form').addEventListener('submit',async e=>{
  e.preventDefault();const button=e.submitter;button.disabled=true;
  try{const response=await fetch('/api/auth/login',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.getElementById('login-username').value,password:document.getElementById('login-password').value,remember:document.getElementById('login-remember').checked})});if(!response.ok){const detail=(await response.text()).trim();throw Error(response.status===401?'아이디 또는 비밀번호를 확인하세요.':response.status===429?'로그인 시도가 많습니다. 잠시 후 다시 시도하세요.':response.status===403?'접속 주소와 서버 설정을 확인하세요.':detail&&!detail.includes('<')&&detail.length<180?detail:'로그인 요청을 처리하지 못했습니다. 잠시 후 다시 시도하세요.')}document.getElementById('login-password').value='';document.getElementById('token').value='';try{localStorage.removeItem('kiki-incident-api-token');localStorage.removeItem('kiki-incident-api-token-remember');sessionStorage.removeItem('kiki-incident-api-token')}catch{}location.hash='#nodes';location.reload()}catch(error){const status=document.getElementById('account-status');status.textContent=error.message;status.classList.add('is-error');document.getElementById('login-password').value='';document.getElementById('login-password').focus();message(error.message,true)}finally{button.disabled=false}
 });
 document.getElementById('user-logout').onclick=logoutAccount;
 document.getElementById('password-change-form').addEventListener('submit',async e=>{e.preventDefault();e.submitter.disabled=true;try{await call('/api/auth/password','POST',{current_password:document.getElementById('password-current').value,new_password:document.getElementById('password-new').value});localStorage.removeItem('kiki-incident-api-token');localStorage.removeItem('kiki-incident-api-token-remember');sessionStorage.removeItem('kiki-incident-api-token');location.hash='#login';location.reload()}catch(error){message(error.message,true);e.submitter.disabled=false}});
 document.getElementById('user-edit-cancel').onclick=resetUserForm;
 document.getElementById('user-edit-form').addEventListener('submit',async e=>{
  e.preventDefault();e.submitter.disabled=true;
  try{const id=editingUser;await call(id?'/api/users/'+encodeURIComponent(id):'/api/users',id?'PUT':'POST',{username:document.getElementById('user-id').value,name:document.getElementById('user-name').value,password:document.getElementById('user-password').value,admin:document.getElementById('user-admin').checked,disabled:document.getElementById('user-disabled').checked});document.getElementById('user-password').value='';if(accountSession?.id===id){location.reload();return}resetUserForm();await loadUsers();message(id?'사용자 정보를 변경하고 기존 로그인을 해제했습니다.':'사용자 계정을 추가했습니다.') }catch(error){message(error.message,true)}finally{e.submitter.disabled=false}
 });
 window.addEventListener('hashchange',()=>{renderAccount();if(location.hash==='#users')loadUsers()});
 if(accountSession){await loadIncidentActor();refresh();loadGateway();}
 if(location.hash==='#users')loadUsers();
});
