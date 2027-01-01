(()=>{
 const el=id=>document.getElementById(id), box=el('demoSettings'), links=el('demoLinks'), save=el('demoSave'), msg=el('demoFeedback')
 function display(p){
   links.hidden=!p.live&&!p.simulation
   links.querySelector('a[href$="#live"]').hidden=!p.live
   links.querySelector('a[href$="#simulation"]').hidden=!p.simulation
   el('trialStart').hidden=!p.simulation
 }
 async function refresh(){
   try{
     const r=await fetch('/api/experience/options',{credentials:'omit',cache:'no-store'})
     display(r.ok?await r.json():{})
   }catch{display({})}
 }
 window.loadDemoSettings=async()=>{
   box.hidden=true
   try{
     const p=await call('/api/settings/experience')
     el('demoLive').checked=p.live
     el('demoSim').checked=p.simulation
     msg.textContent=''
     box.hidden=false
   }catch{}
 }
 save.onclick=async()=>{
   save.disabled=true
   msg.textContent='저장 중…'
   try{
     display(await call('/api/settings/experience','PUT',{live:el('demoLive').checked,simulation:el('demoSim').checked}))
     msg.textContent='체험 설정이 적용되었습니다.'
   }catch{msg.textContent='저장하지 못했습니다. 관리자 권한을 확인하세요.'}
   finally{save.disabled=false}
 }
 window.addEventListener('pageshow',refresh)
 window.addEventListener('hashchange',()=>{if(location.hash==='#login')refresh()})
 if(location.hash==='#users'&&typeof call==='function')window.loadDemoSettings()
})()
