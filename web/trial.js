// Only this parent owns the short-lived credential. The console runs in an opaque origin.
(()=>{
 const prompt=document.querySelector('main')
 const frame=document.createElement('iframe')
 frame.title='KIKI Incident AI · 임시 데모 콘솔'
 frame.sandbox='allow-scripts'
 let token,account,deadline,ended=false,poll,clock
 function api(path,method='GET'){
   return fetch('/api/experience/'+path,{method,headers:token?{'X-Kiki-Demo':token}:{'X-Kiki-Start':'1'},
     cache:'no-store',credentials:'omit',keepalive:method==='DELETE',signal:AbortSignal.timeout(9000)})
 }
 function stop(reason){
   ended=true;clearTimeout(poll);clearInterval(clock);frame.remove()
   if(token)api('session','DELETE').catch(()=>{})
   token=null;prompt.hidden=false;prompt.querySelector('p').textContent=reason
 }
 async function verify(){
   const r=await api('view')
   if(!r.ok)throw r.status
   const v=await r.json()
   if(v.mode!=='simulation'||v.account!==account||v.role!=='demo')throw 403
   deadline=Math.min(deadline,Date.now()+v.ttl*1000)
   if(!ended)poll=setTimeout(()=>verify().catch(()=>stop('계정이 만료되었거나 연결이 끊겼습니다.')),5000)
 }
 async function start(){
   const r=await api('start?mode=simulation&account=temporary','POST')
   if(!r.ok)throw r.status
   const v=await r.json()
   token=v.token;account=v.account;deadline=Date.now()+v.ttl*1000
   if(ended||!/^demo-[a-f0-9]{12}$/.test(account))return stop('계정을 발급하지 못했습니다.')
   await verify()
   const res=await fetch('/',{credentials:'omit',cache:'no-store',signal:AbortSignal.timeout(10000)})
   if(!res.ok)throw res.status
   const html=await res.text()
   if(ended)return
   // Reuse the installed console, including its native node, incident and history renderers.
   const gate=`<meta http-equiv="Content-Security-Policy" content="connect-src 'none'; form-action 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'">
   <link rel="stylesheet" href="/trial-console.css?v=unified3"><script src="/demo-scenarios.js"></script><script src="/trial-console.js?v=unified3" data-account="${account}" data-expiry="${deadline}"></script>`
   if(!html.includes('<meta charset="utf-8">'))throw 500
   frame.srcdoc=html.replace('<meta charset="utf-8">','<meta charset="utf-8">'+gate)
   document.body.append(frame)
   clock=setInterval(()=>{if(Date.now()>=deadline)stop('30분 체험이 종료되었습니다.')},1000)
 }
 window.addEventListener('message',e=>{
   if(ended||e.source!==frame.contentWindow||e.origin!=='null')return
   if(e.data==='trial-ready')prompt.hidden=true
   if(e.data==='trial-exit'){stop('체험을 종료했습니다.');location.replace('/#login')}
 })
 window.onpagehide=()=>stop('')
 window.onpageshow=e=>{if(e.persisted)location.replace('/#login')}
 start().catch(n=>stop(n===429?'요청이 많습니다. 잠시 후 다시 시도하세요.':'지금은 임시 계정을 발급할 수 없습니다.'))
})()
