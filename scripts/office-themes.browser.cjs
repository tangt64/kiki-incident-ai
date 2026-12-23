// 저장소 루트에서 go build -o output/office-themes/server.exe ./cmd/server 후 실행한다.
// Playwright와 Chrome 필요. 전용 임시 데이터와 루프백 서버만 사용한다.
const fs=require('node:fs'),path=require('node:path'),{spawn}=require('node:child_process'),crypto=require('node:crypto'),{chromium}=require('playwright')
const assert=require('node:assert/strict')
const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms))
const out=path.resolve('output/office-themes')
const server=path.resolve(process.env.OFFICE_TEST_SERVER||path.join(out,process.platform==='win32'?'server.exe':'server'))
fs.mkdirSync(out,{recursive:true})
const dir=fs.mkdtempSync(path.join(out,'data-'))
const token=crypto.randomBytes(24).toString('hex')
const addr='127.0.0.1:'+(42000+crypto.randomInt(6000)),url='http://'+addr
const feed='/api/agent/feed?view=crew'
const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('INCIDENT_')))
const child=spawn(server,[],{env:{...env,INCIDENT_API_TOKEN:token,INCIDENT_DATA:path.join(dir,'incidents.json'),INCIDENT_LOCAL_NODE_HOST:'office-local',INCIDENT_ADDR:addr},windowsHide:true,stdio:['ignore','ignore','pipe']})
child.stderr.on('data',d=>console.log(d.toString().slice(0,225)))
const api=async(route,body,method)=>{
 const r=await fetch(url+route,{method:method||(body?'POST':'GET'),headers:{'X-Incident-Token':token,'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined})
 if(!r.ok)throw new Error(route+' '+r.status+' '+(await r.text()).slice(0,100))
 return r.json()
}
async function run(){
 let browser
 try{
  for(let i=0;i<50;i++){
   if(child.exitCode!=null)throw new Error('server unavailable')
   try{await api(feed);break}catch{await wait(150)}
  }
  browser=await chromium.launch({channel:process.env.CHROME_CHANNEL||'chrome',headless:true})
  const page=await browser.newPage({viewport:{width:1400,height:1050},locale:'ko-KR',reducedMotion:'no-preference'})
  page.setDefaultTimeout(5800)
  const errors=[]
  page.on('pageerror',e=>{errors.push(e.message);console.log('error',e.stack.slice(0,500))})
  await page.route('**/*',route=>new URL(route.request().url()).origin===url?route.continue():route.abort())
  await page.addInitScript(t=>sessionStorage.setItem('kiki-incident-api-token',t),token)
  await page.goto(url+'/#agent')
  const room=page.locator('#crew-room .bot-room'),scene=room.locator('.ko-scene')
  const screenshot=async(file,el=room)=>{await el.screenshot({path:path.join(out,file+'.png')})}
  // 먼저 격리한 실제 서버의 수집, 재평가와 브라우저의 정기 갱신을 검증한다.
  await scene.waitFor()
  await room.scrollIntoViewIfNeeded()
  const check=async(selector)=>scene.locator(selector).first().waitFor()
  const actors=async()=>assert.equal(await scene.locator('.ko-person').count(),3)
  const animated=()=>scene.evaluate(el=>el.getAnimations({subtree:true}).map(a=>a.animationName).filter(Boolean))
  const change=async(view)=>room.locator('button[data-view='+view+']').click()
  assert.equal(await room.getAttribute('data-view'),'office')
  assert.equal(await scene.getAttribute('data-palette'),'night')
  const record={_HOSTNAME:'office-local',UNIT:'office-demo.service',PRIORITY:'3',__REALTIME_TIMESTAMP:String(Date.now()*1000),MESSAGE:'office-demo.service: Failed with result exit-code'}
  assert.equal((await api('/api/collect?host=office-local',record)).incidents_created,1)
  await api('/api/autopilot/policy',{enabled:true,mode:'observe',hosts:['office-local']},'PUT')
  await api('/api/autopilot/reassess?mode=all',{})
  await check('.ko-peer[data-actor=observer]')
  const actual=await api(feed)
  assert(actual.events.some(e=>e.Role==='autopilot'&&e.Next==='observer'&&e.State==='start'))
  assert.equal(await scene.getAttribute('data-speaker'),'autopilot')
  assert((await animated()).includes('ko-send'))
  await screenshot('night')
  await check('.ko-info b:text-is("보류")')
  console.log('PASS local collection, real crew handoff, hold')
  // 아래 경계 상태는 서버 호출 대신 같은 형식의 응답을 사용한다.
  const empty={events:[],activity:[],discussion:[],queued_roles:{},deferred:{},tokens:{},calls:{},active:0,waiting:0,limit:1}
  let response=empty
  await page.route('**/api/agent/feed?view=crew',r=>response?r.fulfill({json:response}):r.fulfill({status:503,body:'offline'}))
  const inject=async(part)=>{
   response=part&&{...empty,...part}
   const got=page.waitForResponse(r=>r.url()===url+feed)
   await page.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')))
   await got
   await wait(100)
   await actors()
  }
  const activity=(role,state='running')=>({role,state,action:role==='executor'?'대상 상태 점검 중':'노드 근거 대조',started_at:new Date().toISOString()})
  let seq=0
  const event=(Role,Next,State,Text)=>({Incident:'inc-office',Role,Next,State,Text,At:new Date().toISOString(),Seq:++seq})
  const settings=async()=>{
   await page.goto(url+'/#settings')
   const panel=page.locator('#bot-settings')
   if(!await panel.evaluate(n=>n.open))await panel.locator('summary').click()
   return panel
  }
  const selectTheme=async(theme)=>{
   const panel=await settings()
   await panel.locator('[data-theme-choice='+theme+']').click()
   assert.equal(await panel.locator('[aria-pressed=true][data-theme-choice]').getAttribute('data-theme-choice'),theme)
   if(theme==='hercules')await screenshot('settings',panel)
   await page.goto(url+'/#agent')
   await scene.waitFor()
   await actors()
   assert.equal(await scene.getAttribute('data-palette'),theme)
  }
  const size=async(width)=>{
   await page.setViewportSize({width,height:940})
   await room.scrollIntoViewIfNeeded()
   await wait(180)
   const fit=await room.evaluate(el=>{
    const stage=el.querySelector('.ko-stage').getBoundingClientRect()
    const bounds=[...el.querySelectorAll('.ko-say,.ko-person b')].map(e=>e.getBoundingClientRect())
    return document.documentElement.scrollWidth<=innerWidth&&el.scrollWidth<=el.clientWidth+1&&bounds.every(r=>r.left>=stage.left-1&&r.right<=stage.right+1&&r.top>=stage.top-1&&r.bottom<=stage.bottom+1)
   })
   assert(fit,'layout overflow '+width)
  }
  for(const theme of ['night','hercules']){
   await selectTheme(theme)
   await page.reload()
   await scene.waitFor()
   await room.scrollIntoViewIfNeeded()
   assert.equal(await scene.getAttribute('data-palette'),theme)
   await inject({activity:[activity('investigator')]})
   await check('.ko-working[data-actor=investigator]')
   assert((await animated()).includes('ko-send'))
   await inject({activity:[activity('executor')]})
   assert((await animated()).includes('ko-check'))
   await inject({activity:[activity('executor','queued')]})
   await check('.ko-info b:text-is("노드 잠금 대기")')
   assert.equal(await scene.locator('.ko-working').count(),0)
   await inject({discussion:[{speaker:'proposer',participants:['observer','proposer','auditor'],incident_id:'inc-dialog'}]})
   await check('.ko-info b:text-is("토론 중")')
   assert.equal(await scene.locator('.ko-listen').count(),2)
   assert.equal(await scene.locator('.ko-peer').count(),0)
   await inject({gpu_pressure:true,queued_roles:{proposer:1},waiting:1})
   await check('.ko-info b:text-is("GPU 대기")')
   assert.deepEqual(await animated(),[])
   const started=event('auditor','executor','start','승인 및 사전 검사 통과 · 실행 요청')
   await inject({events:[started]})
   await check('.ko-peer[data-actor=executor]')
   await wait(780)
   await screenshot(theme+'-demo')
   const done=event('executor','verifier','ready','실행 성공 · SSH 재검증 요청')
   await inject({events:[started,done]})
   await check('.ko-peer[data-actor=verifier]')
   assert(!((await scene.innerText()).includes('종결')))
   const ok=event('verifier','curator','resolved','정상 복귀 확인 · 종결 기록 확인')
   await inject({events:[done,ok]})
   await check('.ko-info b:text-is("검증 후 종결")')
   await inject({events:[{...ok,At:new Date(Date.now()-60000).toISOString()}]})
   assert.equal(await scene.getAttribute('data-speaker'),'')
   assert.equal(await scene.locator('.ko-pass').isVisible(),false)
   await inject({events:[event('daybreak','','security','보안 검사 알림 · 패키지 확인 필요')]})
   await check('.ko-info b:text-is("보안 알림")')
   const danger='작업 오류 <img src=x onerror=alert()> 원인 확인이 필요합니다. '.repeat(6)
   await inject({events:[event('executor','investigator','failed',danger)]})
   await check('.ko-info b:text-is("실패 · 재검토")')
   assert.equal(await scene.locator('img').count(),0)
   assert.equal(await scene.locator('.ko-info b').evaluate(n=>getComputedStyle(n).backgroundColor),'rgb(172, 27, 52)')
   await scene.locator('.ko-expand').click()
   assert.equal(await scene.locator('#office-transcript').textContent(),danger)
   await scene.locator('.ko-expand').click()
   await size(390)
   await screenshot(theme+'-mobile')
   await size(320)
   await size(768)
   await size(1400)
   await inject(null)
   await check('.ko-info b:text-is("연결 확인 중")')
   assert.equal(await scene.getAttribute('data-speaker'),'')
   await inject({activity:[activity('executor')]})
   await room.locator('.office-tools input').check()
   assert.deepEqual(await animated(),[])
   await room.locator('.office-tools input').uncheck()
   await page.emulateMedia({reducedMotion:'reduce'})
   await wait(100)
   assert.deepEqual(await animated(),[])
   await page.emulateMedia({reducedMotion:'no-preference'})
   await inject({})
   console.log('PASS '+theme+' persistence, workers, discussion, queue, resolution, failure, 320/390/768/1400, reduced motion')
  }
  for(const view of ['table','mini','flow']){
   await change(view)
   assert.equal(await scene.isVisible(),false)
   assert.equal(await room.locator(view==='flow'?'.crew-flow':'.room-scene').isVisible(),true)
  }
  await page.reload()
  await room.waitFor()
  assert.equal(await room.getAttribute('data-view'),'flow')
  await change('office')
  await page.locator('#crew-room details>summary').first().click()
  await page.locator('#crew-room .crew-tools button').last().click()
  await check('.ko-info b:text-is("모의 훈련")')
  await page.locator('#crew-room .crew-tools button').last().click()
  await check('.ko-info b:text-is("대기 중")')
  const panel=await settings()
  await panel.getByRole('button',{name:'기본값 복원'}).click()
  await page.goto(url+'/#agent')
  await scene.waitFor()
  assert.equal(await scene.getAttribute('data-palette'),'night')
  console.log('PASS view switching, training isolation, reset')
  assert.deepEqual(errors,[])
 }finally{
  child.kill()
  if(browser)await browser.close()
 }
}
run().catch(e=>{console.error(e);process.exitCode=1})
