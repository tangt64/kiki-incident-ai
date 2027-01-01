/* Terminal Lab navigation: group, search and accessible mobile disclosure. */
(()=>{
 function start(){
  const shell=document.querySelector('.app-shell'),sidebar=shell?.querySelector(':scope > .sidebar'),nav=document.getElementById('app-navigation'),workspace=document.querySelector('.workspace'),menu=document.getElementById('mobile-menu-toggle');
  if(!sidebar||!nav||!workspace||!menu||nav.dataset.terminalLab==='ready')return;nav.dataset.terminalLab='ready';
  const svg=(paths)=>{const n=document.createElementNS('http://www.w3.org/2000/svg','svg');n.setAttribute('viewBox','0 0 24 24');n.setAttribute('aria-hidden','true');for(const d of paths){const p=document.createElementNS(n.namespaceURI,'path');p.setAttribute('d',d);n.append(p)}return n};
  const links=new Map([...nav.querySelectorAll('a[data-view]')].map(a=>[a.dataset.view,a]));
  if(links.has('agent'))links.get('agent').dataset.alias='상시 AI 감시 AI에게 묻기 협업 대화';
  const icons={tokens:['M8 14a5 5 0 1 1 4-8l9 9-3 3-2-2-2 2-3-3','M7 7h.01'],users:['M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2','M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8','M17 4a4 4 0 0 1 0 8m5 9v-2a4 4 0 0 0-3-3.9'],'autopilot-history':['M3 12a9 9 0 1 0 3-6.7','M3 3v5h5m4-1v5l3 2'],'autopilot-policy':['M12 3 3 7v5c0 5 9 9 9 9s9-4 9-9V7l-9-4Z','m8 12 3 3 5-6']};
  if(!links.has('tokens')){const a=document.createElement('a');a.href='#tokens';a.className='nav-link';a.dataset.view='tokens';const label=document.createElement('span');label.textContent='API 토큰 관리';a.append(label);links.set('tokens',a)}
  for(const [key,a]of links){if(!a.querySelector('svg')&&icons[key])a.prepend(svg(icons[key]));a.title=a.textContent.trim()}
  const searchBox=document.createElement('label');searchBox.className='tl-nav-search';searchBox.htmlFor='tl-nav-query';const search=document.createElement('input');search.id='tl-nav-query';search.type='search';search.placeholder='메뉴 검색';search.setAttribute('aria-label','메뉴 검색');search.autocomplete='off';searchBox.append(svg(['m21 21-5-5','M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14']),search);nav.before(searchBox);
  const definitions=[
   ['관제·장애',['agent','incidents','history']],
   ['노드·수집',['nodes','registrations','clusters','observability','collect','gateway']],
   ['감시·복구',['services','universal','autopilot','autopilot-policy','autopilot-history']],
   ['자동화 작업',['inventories','museum','job-templates','automation-jobs','codegen','tasks']],
   ['보안·지식',['security','knowledge','rag']],
   ['관리',['settings','tokens','users']]
  ],groups=[];
  const labels={tasks:'저장된 런북·스크립트',history:'운영 기록 조회',registrations:'노드 등록 정보',collect:'로그 가져오기',gateway:'원격 저널 수집','autopilot-history':'자동 복구 이력','autopilot-policy':'자동 복구 정책','automation-jobs':'Museum 실행 이력'};
  for(const [key,label] of Object.entries(labels)){
   const link=links.get(key),span=link?.querySelector('span');
   if(span){link.dataset.alias=span.textContent;span.textContent=label;link.title=label}
  }
  const groupedNav=document.createDocumentFragment();
  for(const [label,keys]of definitions){const group=document.createElement('details');group.className='tl-nav-group';const summary=document.createElement('summary'),name=document.createElement('span'),count=document.createElement('span'),chevron=svg(['m9 5 7 7-7 7']);name.textContent=label;count.className='tl-nav-count';count.textContent=String(keys.filter(k=>links.has(k)).length);count.setAttribute('aria-hidden','true');chevron.classList.add('tl-nav-chevron');summary.append(name,count,chevron);const body=document.createElement('div');body.className='tl-nav-links';for(const k of keys)if(links.has(k))body.append(links.get(k));group.append(summary,body);groupedNav.append(group);groups.push({group,keys,count})}
  // Preserve plugin-provided routes that are absent from this version's groups.
  const grouped=new Set(definitions.flatMap(([,keys])=>keys));for(const [key,a]of links)if(!grouped.has(key))groupedNav.append(a);
  nav.replaceChildren(groupedNav);
  const empty=document.createElement('p');empty.className='tl-nav-empty';empty.textContent='일치하는 메뉴가 없습니다. 검색어를 지워 전체 메뉴를 확인하세요.';empty.hidden=true;empty.setAttribute('role','status');nav.append(empty);
  const close=document.createElement('button');close.type='button';close.className='tl-nav-close';close.setAttribute('aria-label','메뉴 닫기');close.append(svg(['m6 6 12 12','M18 6 6 18']));sidebar.prepend(close);
  const backdrop=document.createElement('button');backdrop.type='button';backdrop.className='tl-nav-backdrop';backdrop.hidden=true;backdrop.tabIndex=-1;backdrop.setAttribute('aria-label','메뉴 닫기');shell.append(backdrop);
  const media=window.matchMedia('(max-width:900px)');let open=false,returnFocus=null;
  function setMenu(value,restore=false){open=media.matches&&value;shell.classList.toggle('mobile-menu-open',open);document.body.classList.toggle('tl-menu-open',open);menu.setAttribute('aria-expanded',String(open));menu.setAttribute('aria-controls','app-navigation');backdrop.hidden=!open;sidebar.inert=media.matches&&!open;workspace.inert=open;if(media.matches)sidebar.setAttribute('aria-hidden',String(!open));else sidebar.removeAttribute('aria-hidden');if(open){returnFocus=document.activeElement;close.focus()}else if(restore&&media.matches)(returnFocus?.isConnected?returnFocus:menu).focus()}
  function filter(){const q=search.value.trim().toLocaleLowerCase();let visible=0;for(const [key,a]of links){a.hidden=(a.dataset.adminOnly==='true'&&a.dataset.authorized!=='true')||(!!q&&!(a.textContent+' '+(a.dataset.alias||'')).toLocaleLowerCase().includes(q));if(!a.hidden)visible++}for(const {group,keys,count}of groups){const n=keys.filter(k=>links.has(k)&&!links.get(k).hidden).length;group.hidden=!n;count.textContent=String(n);if(q&&n)group.open=true}empty.hidden=visible>0}
  function active(){const route=location.hash.slice(1)||'nodes';for(const [key,a]of links){const selected=key===route;a.classList.toggle('active',selected);if(selected)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current')}for(const {group,keys}of groups){const selected=keys.includes(route);group.dataset.active=String(selected);if(!search.value.trim())group.open=selected}if(route==='login'&&!search.value.trim())groups.find(g=>g.keys.includes('users')).group.open=true;filter()}
  window.addEventListener('rag:permission',filter);search.addEventListener('input',filter);search.addEventListener('keydown',e=>{if(e.key==='Escape'&&search.value){e.preventDefault();e.stopPropagation();search.value='';filter()}});
  menu.onclick=()=>setMenu(!open,true);close.onclick=()=>setMenu(false,true);backdrop.onclick=()=>setMenu(false,true);
  sidebar.querySelector('.brand')?.addEventListener('click',()=>{if(media.matches)setMenu(false,true)});
  document.addEventListener('keydown',e=>{if(!open)return;if(e.key==='Escape'){e.preventDefault();setMenu(false,true)}else if(e.key==='Tab'){const focusable=[...sidebar.querySelectorAll('a[href],button,input,summary')].filter(n=>!n.hidden&&!n.disabled&&n.getClientRects().length);const first=focusable[0],last=focusable[focusable.length-1];if(e.shiftKey&&document.activeElement===first){e.preventDefault();last?.focus()}else if(!e.shiftKey&&document.activeElement===last){e.preventDefault();first?.focus()}}});
  nav.addEventListener('click',e=>{if(!e.target.closest('a[data-view]'))return;if(search.value){search.value='';filter()}if(media.matches)setMenu(false,true)});
  const title=document.getElementById('page-title');
  function syncHeading(){for(const view of document.querySelectorAll('.view')){const h=view.querySelector(':scope > h2, :scope > .section-heading > h2, :scope > .section-heading > div > h2');if(h)h.classList.toggle('tl-redundant-heading',h.textContent.trim()===title?.textContent.trim())}}
  if(title)new MutationObserver(syncHeading).observe(title,{childList:true,characterData:true,subtree:true});syncHeading();
  window.addEventListener('hashchange',()=>{active();setMenu(false)});media.addEventListener('change',()=>{const wasOpen=open;setMenu(false);if(wasOpen&&!media.matches)nav.querySelector('a[aria-current=page]')?.focus()});setMenu(false);active();
 }
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start,{once:true});else start();
})();
