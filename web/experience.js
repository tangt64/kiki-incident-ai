'use strict'
const el=id=>document.getElementById(id), sim=location.hash==='#simulation', mode=sim?'simulation':'live'
const names={observer:'관제',investigator:'조사',analyst:'분석',reviewer:'검토',executor:'실행',verifier:'검증',autopilot:'조율',daybreak:'보안',proposer:'제안',auditor:'감사'}
const stages=['장애 감지','원인 조사','대응 토론','작업 인계','복구 실행','재검증','자동 종결']
const roles=['observer','investigator','reviewer','autopilot','executor','verifier','autopilot']
const scripts=[
 ['웹 요청이 연속으로 실패했어요.','웹 서비스가 멈췄지만 DB는 정상입니다.','전체 재부팅은 과해요. 웹 서비스만 복구할까요?','정책을 확인했습니다. 실행 담당에게 넘길게요.','웹 서비스만 다시 시작합니다.','연속 세 번 정상 응답을 확인했습니다.'],
 ['메모리 사용률이 96%에 도달했어요.','대기 작업이 한 워커에 몰리고 있습니다.','재시작보다 작업 분산을 먼저 시도합시다.','승인된 분산 절차를 실행 담당에게 넘깁니다.','대기 작업을 다른 워커로 분산합니다.','메모리 42%, 대기열도 정상입니다.'],
 ['디스크 사용률이 94%입니다.','보관 기간이 지난 임시 로그가 쌓였어요.','원본 보존이 우선이에요. 백업이 검증됐나요?','보관본과 정리 승인을 확인했습니다. 실행을 인계합니다.','기간이 지난 임시 복제본만 정리합니다.','사용률 55%, 쓰기 검사도 통과했습니다.']
]
let token='',deadline=0,ended=false,poll,clock,play,step=0,paused=false
function item(parent,tag,text,cls=''){
 const n=document.createElement(tag);n.textContent=text;n.className=cls;parent.append(n);return n
}
function office(list){
 const room=el('room'), current=list[0], team=[...new Set([...list,'observer','investigator','reviewer','executor','verifier'])].slice(0,5)
 const order=Object.keys(names)
 team.sort((a,b)=>order.indexOf(a)-order.indexOf(b))
 for(const n of room.querySelectorAll('i'))if(!team.includes(n.dataset.role))n.remove()
 team.forEach((role,i)=>{
   const bot=room.querySelector('[data-role="'+role+'"]')||item(room,'i',names[role])
   bot.dataset.role=role
   bot.className=role===current?'active':''
   const meeting=['reviewer','autopilot','analyst','proposer','auditor'].includes(current)
   const line=meeting?team:[...team.filter(x=>!['executor','verifier'].includes(x)),...team.filter(x=>['executor','verifier'].includes(x))]
   bot.style.left=(meeting?18+i*16:9+line.indexOf(role)*20.5)+'%'
   bot.style.bottom=(meeting&&i%2?44:10)+'px'
 })
 el('speech').textContent=sim?names[current]+'  ·  '+(scripts[el('scenario').selectedIndex][step]||'복구 검증을 마치고 장애를 종결했습니다.'):
 (current?'최근 활동  ·  '+names[current]+' 담당 기록 확인':'표시할 에이전트 활동이 없습니다.')
 const chain=el('handoff');chain.replaceChildren()
 list.slice(0,5).reverse().forEach((r,i)=>{if(i)chain.append(' → ');item(chain,'span',names[r])})
}
const pct=n=>Number.isFinite(n)?Math.round(n)+'%':'—'
function render(data){
 const a=data.activity,m=el('metrics'),nodes=el('nodes'),s=el('security'),h=el('history')
 for(const n of [m,nodes,s,h])n.replaceChildren()
 for(const [k,v] of [['미해결 장애',a.Open],['종결 장애',a.Closed],['검증 후 종결',a.Verified],['GPU 사용률',pct(data.gpu)]])item(item(m,'div',k),'strong',v)
 function row(label,...values){const r=item(nodes,'div',label,'row');values.forEach(x=>item(r,'span',x))}
 row('상태','CPU','메모리','디스크')
 data.nodes.forEach((n,i)=>row('N'+String(i+1).padStart(2,'0')+' · '+({ok:'정상',critical:'장애',warning:'주의'}[n.State]||'미확인'),pct(n.CPU),pct(n.Memory),pct(n.Disk)))
 if(!data.nodes.length)item(nodes,'p','수집된 노드가 없습니다.')
 item(s,'p','미해결 보안 규칙 장애  ·  '+a.Security+'건')
 item(s,'p',data.security?'Daybreak 검사 성공 '+data.security.checked+'건 · 발견 '+data.security.findings+'건':'Daybreak 집계 대기 중')
 if(sim)stages.forEach((t,i)=>item(h,'li',(i<step?'✓ ':i===step?'▶ ':'· ')+t,i===step?'current':i>step?'future':''))
 else{
   const labels={run:'실행 기록 있음',analyzed:'분석 기록 있음',open:'미해결',verified:'검증 후 종결',closed:'종결'}
   ;(a.History||[]).forEach((x,i)=>item(h,'li','사례 '+(i+1)+'  ·  '+labels[x]))
   if(!h.children.length)item(h,'li','등록된 장애가 없습니다.')
 }
 office(a.Roles||[])
}
function simulate(){
 const scenario=el('scenario').selectedIndex, bad=step<5, closed=step===6
 el('pause').textContent=closed?'다시 재생':paused?'계속 재생':'일시 정지'
 el('next').disabled=closed
 render({nodes:[{State:bad?'critical':'ok',CPU:bad?79:21,Memory:bad&&scenario===1?96:42,Disk:bad&&scenario===2?94:55},{State:'ok',CPU:28,Memory:36,Disk:62}],gpu:[8,31,53,22,16,10,4][step],
 activity:{Open:+!closed,Closed:+closed,Verified:+closed,Security:0,Roles:roles.slice(0,step+1).reverse()},security:{checked:2,findings:0}})
 clearTimeout(play)
 if(!paused&&!closed&&!ended)play=setTimeout(()=>{step++;simulate()},4500)
}
el('scenario').onchange=el('reset').onclick=()=>{step=0;paused=false;simulate()}
el('next').onclick=()=>{paused=true;step=Math.min(step+1,6);simulate()}
el('pause').onclick=()=>{if(step===6){step=0;paused=false}else paused=!paused;simulate()}
function api(path,method='GET'){
 return fetch('/api/experience/'+path,{method,cache:'no-store',credentials:'omit',headers:token?{'X-Kiki-Demo':token}:{'X-Kiki-Start':'1'},keepalive:method==='DELETE',signal:AbortSignal.timeout(8000)})
}
function stop(reason){
 ended=true;clearInterval(clock);clearTimeout(play);clearTimeout(poll)
 if(token)api('session','DELETE').catch(()=>{})
 token='';el('content').remove();el('notice').textContent=reason;el('ttl').textContent=''
}
function tick(){
 const left=Math.ceil((deadline-Date.now())/1000)
 if(left<=0)return stop('체험 시간이 끝났습니다. 로그인 화면에서 다시 시작하세요.')
 el('ttl').textContent=Math.floor(left/60)+':'+String(left%60).padStart(2,'0')
}
async function update(){
 try{
   const r=await api('view')
   if(!r.ok)throw r.status
   const d=await r.json()
   if(ended)return
   deadline=Math.min(deadline,Date.now()+d.ttl*1000)
   if(!sim)render(d)
   else if(el('content').hidden)simulate()
   el('content').hidden=false;el('notice').textContent=''
   poll=setTimeout(update,5000)
 }catch{stop('체험이 종료되었거나 연결할 수 없습니다. 로그인 화면으로 돌아가세요.')}
}
async function start(){
 el('title').textContent=sim?'Simulation Demo':'Live Demo'
 el('desc').textContent=sim?'가상 장애를 재생합니다. 실제 서버와 연결되지 않습니다.':'운영 요약 · 5초마다 조회 · 역할별 최근 기록 순서를 재구성한 화면입니다. — 표시는 수치가 없는 항목입니다.'
 el('controls').hidden=!sim
 if(sim)el('historyTitle').textContent='복구 진행 단계'
 try{
   const r=await api('start?mode='+mode,'POST')
   if(!r.ok)throw r.status
   const d=await r.json();token=d.token
   if(ended)return stop('')
   deadline=Date.now()+d.ttl*1000;tick();clock=setInterval(tick,1000)
   await update()
 }catch(code){stop(code===429?'체험 요청이 많습니다. 잠시 후 다시 시도하세요.':'현재 체험을 시작할 수 없습니다.')}
}
window.onpagehide=()=>stop('')
window.onpageshow=e=>{if(e.persisted)location.reload()}
start()
