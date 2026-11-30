// Only navigation opens a dialog. Polling never changes the page layout.
const pageLoading=(()=>{
 const dialog=document.getElementById('page-load-dialog'),box=document.getElementById('page-load-status'),label=document.getElementById('page-load-label');
 const pending=new Map();let epoch=0,nextID=0,navigating=true,errors=0,authNeeded=false,dismissed=false,showTimer,slowTimer,settleTimer;
 const route=()=>location.hash.slice(1)||'nodes';
 const required={inventories:['/api/museum','/api/session'],museum:['/api/museum','/api/session'],'job-templates':['/api/museum','/api/session'],'automation-jobs':['/api/museum','/api/session'],codegen:['/api/automation-code','/api/session'],services:['/api/service-profiles','/api/service-recovery','/api/service-observer'],nodes:['/api/nodes'],incidents:['/api/incidents','/api/incident-capabilities'],tasks:['/api/tasks','/api/session'],registrations:['/api/nodes/registrations'],agent:['/api/agent/status','/api/inspections'],ask:[],autopilot:['/api/autopilot'], 'autopilot-history':['/api/autopilot'], 'autopilot-policy':['/api/autopilot'],observability:['/api/monitoring','/api/observability'],settings:['/api/settings'],tokens:['/api/tokens'],users:['/api/users'],knowledge:['/api/knowledge'],history:['/api/incidents','/api/observability/runs'],gateway:['/api/collectors/gatewayd'],login:[],collect:[],demo:[]};
 function essential({path='',method='GET'}={}){return method==='GET'&&(required[route()]||required.nodes).some(prefix=>path===prefix||path.startsWith(prefix+'/')||path.startsWith(prefix+'?'));}
 const count=()=>[...pending.values()].filter(item=>item.epoch===epoch).length;
 function close(){if(dialog.open)dialog.close()}
 function display(state,text){if(!navigating||dismissed)return;box.dataset.state=state;label.textContent=text;box.setAttribute('aria-live','polite');if(!dialog.open)dialog.showModal()}
 function settle(){clearTimeout(slowTimer);slowTimer=null;clearTimeout(showTimer);if(count())return;
  document.getElementById('view-'+route())?.removeAttribute('aria-busy');
  if(navigating&&authNeeded)display('auth','로그인 후 정보를 확인할 수 있습니다.');
  else if(navigating&&errors)display('error','일부 정보를 불러오지 못했습니다. 연결 상태를 확인하고 다시 조회하세요.');
  else close();navigating=false;
 }
 function arm(){clearTimeout(settleTimer);clearTimeout(showTimer);
  if(navigating)document.getElementById('view-'+route())?.setAttribute('aria-busy','true');
  showTimer=setTimeout(()=>{if(count())display('loading','화면 정보를 불러오는 중…')},180);
  if(!slowTimer)slowTimer=setTimeout(()=>{if(count())display('slow','서버 응답을 기다리고 있습니다. 화면을 보면서 기다려도 됩니다.')},10000);
 }
 function navigate(){epoch++;errors=0;authNeeded=false;dismissed=false;navigating=true;clearTimeout(showTimer);clearTimeout(slowTimer);slowTimer=null;clearTimeout(settleTimer);
  for(const view of document.querySelectorAll('.view[aria-busy]'))view.removeAttribute('aria-busy');close();settleTimer=setTimeout(settle,250);
 }
 function begin(){const id=++nextID;pending.set(id,{epoch});arm();return id}
 function end(id,error){const item=pending.get(id);pending.delete(id);if(!item||item.epoch!==epoch)return;
  if(error){if(/로그인|토큰|401|403/.test(error.message||''))authNeeded=true;else errors++}
  if(!count()){clearTimeout(slowTimer);slowTimer=null;settleTimer=setTimeout(settle,120)}
 }
 async function track(operation,request){if(!navigating||!essential(request))return operation();const id=begin();try{const value=await operation();end(id);return value}catch(error){end(id,error);throw error}}
 function dismiss(){dismissed=true;close()}
 document.getElementById('page-load-dismiss').addEventListener('click',dismiss);
 dialog.addEventListener('cancel',()=>{dismissed=true});
 window.addEventListener('hashchange',navigate);settleTimer=setTimeout(settle,250);
 return {track,navigate};
})();
