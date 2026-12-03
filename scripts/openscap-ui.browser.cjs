/* Browser plugin not available. Reusable Playwright QA of the disposable local
 * real OpenSCAP worker + Go server. Screenshots remain outside the repository. */
const {chromium}=require('playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {execFileSync}=require('node:child_process');
(async()=>{
 const base=process.env.KIKI_SCAP_BASE,token=process.env.KIKI_SCAP_TOKEN,container=process.env.KIKI_SCAP_CONTAINER;
 const output=path.resolve(process.env.KIKI_SCAP_OUTPUT||'');
 assert.match(base,/^http:\/\/127\.0\.0\.1:\d+$/);assert.match(container,/^kiki-openscap-it-[a-f0-9]+$/);
 assert(!output.startsWith(path.resolve(__dirname,'..')+path.sep),'Keep browser artifacts outside repository');fs.mkdirSync(output,{recursive:true});
 const api=async p=>{const r=await fetch(base+p,{headers:{'X-Incident-Token':token}});const text=await r.text();assert(r.ok,text);return JSON.parse(text)};
 // Restore only this disposable fixture to a failing state before the browser loop.
 execFileSync('podman',['exec',container,'python3','-c',"from pathlib import Path;Path('/var/tmp/kiki-openscap-proof').unlink(missing_ok=True)"],{windowsHide:true});
 const browser=await chromium.launch({headless:true,executablePath:process.env.KIKI_UI_BROWSER||'C:/Program Files/Google/Chrome/Application/chrome.exe'});
 const errors=[],warnings=[];let page;
 try{
  const context=await browser.newContext({viewport:{width:1440,height:1000}});
  await context.addInitScript(t=>localStorage.setItem('kiki-incident-api-token',t),token);
  page=await context.newPage();page.setDefaultTimeout(20000);page.on('pageerror',e=>errors.push(e.message));page.on('console',m=>{if(m.type()==='error'||m.type()==='warning')warnings.push(m.text())});
  await page.goto(base+'/?securityTab=openscap#security');await page.locator('#openscap-start').waitFor();await page.locator('#page-load-dialog').waitFor({state:'hidden'});
  assert.match(await page.title(),/Incident AI/);assert(page.url().endsWith('?securityTab=openscap#security'));
  await page.waitForFunction(()=>!document.querySelector('#openscap-start').disabled);
  await page.locator('#openscap-start').click();await page.locator('#openscap-status').filter({hasText:'검사·결과 수집 완료'}).waitFor({timeout:60000});
  const panel=page.locator('#openscap-inspection');await panel.scrollIntoViewIfNeeded();
  assert.equal(await panel.getByRole('button',{name:'재검사 근거로 검증 지식 저장',exact:true}).first().isDisabled(),true);
  await panel.locator('.openscap-rule summary').first().click();assert.match(await panel.innerText(),/실패 규칙/);assert.match(await panel.innerText(),/Required local marker/);assert.match(await panel.innerText(),/조치 안내/);
  await panel.getByLabel('규칙 결과 필터').selectOption('pass');assert.equal(await panel.locator('.openscap-rule').count(),0);
  await panel.getByLabel('규칙 결과 필터').selectOption('fail');assert.equal(await panel.locator('.openscap-rule').count(),1);
  await panel.getByLabel('OpenSCAP 규칙 검색').fill('xccdf_org.kiki_rule_marker');assert.equal(await panel.locator('.openscap-rule').count(),1);
  await panel.locator('.openscap-rule summary').first().click();await panel.scrollIntoViewIfNeeded();await panel.screenshot({path:path.join(output,'openscap-failed-desktop.png')});
  await page.setViewportSize({width:390,height:844});await panel.scrollIntoViewIfNeeded();
  const overflow=await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+1);assert.equal(overflow,false,'mobile horizontal overflow');
  await panel.screenshot({path:path.join(output,'openscap-failed-mobile.png')});
  execFileSync('podman',['exec',container,'python3','-c',"from pathlib import Path;Path('/var/tmp/kiki-openscap-proof').write_text('reviewed local fixture')"],{windowsHide:true});
  await page.setViewportSize({width:1440,height:1000});await page.locator('#openscap-start').click();await page.locator('#openscap-status').filter({hasText:'검사·결과 수집 완료'}).waitFor({timeout:60000});
  assert.match(await panel.innerText(),/검사한 규칙 통과/);await panel.locator('.openscap-rule summary').first().click();
  assert.equal(await panel.getByRole('button',{name:'재검사 근거로 검증 지식 저장',exact:true}).first().isEnabled(),true);
  await panel.locator('textarea').first().fill('격리 컨테이너의 기준 파일을 수정하고 동일 콘텐츠·프로파일로 실제 OpenSCAP 재검사 pass를 확인했습니다.');
  await panel.getByRole('button',{name:'재검사 근거로 검증 지식 저장',exact:true}).first().click();await panel.getByText('검증 지식 저장 완료 · 기존 RAG 색인 대상에 포함됩니다.',{exact:true}).waitFor();
  const knowledge=await api('/api/knowledge');assert(knowledge.some(x=>x.host==='scap-local-01'&&x.verified&&x.rag_state==='eligible'),JSON.stringify(knowledge));
  await panel.scrollIntoViewIfNeeded();await panel.screenshot({path:path.join(output,'openscap-rechecked-knowledge.png')});
  assert.equal(errors.length,0,JSON.stringify(errors));assert.equal(warnings.length,0,JSON.stringify(warnings));
  const report={passed:true,url:base+'/?securityTab=openscap#security',viewports:['1440x1000','390x844'],browser:'Playwright / Chrome; Browser plugin not available',pageErrors:errors,consoleMessages:warnings,checks:['real oscap FAIL rule details','result filter and rule search','same node rescan PASS','Incident collection','reviewed knowledge eligible in shared RAG source','mobile no horizontal overflow'],screenshots:['openscap-failed-desktop.png','openscap-failed-mobile.png','openscap-rechecked-knowledge.png']};
  fs.writeFileSync(path.join(output,'browser-results.json'),JSON.stringify(report,null,2));console.log(JSON.stringify(report));
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exit(1)});
