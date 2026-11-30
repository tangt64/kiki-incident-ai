function incidentMuseumPanel(item) {
 const el=(tag,label)=>{const node=document.createElement(tag);if(label)node.textContent=label;return node};
 const button=(label,action)=>{const node=el('button',label);node.type='button';node.className='secondary';node.onclick=action;return node};
 const panel=el('details');panel.className='museum-panel incident-museum';
 panel.append(el('summary','등록된 Runbook Museum 템플릿'));
 const content=el('div'),notice=el('p');notice.className='meta';notice.setAttribute('role','status');
 panel.append(content,notice);
 const base='/api/incidents/'+encodeURIComponent(item.id)+'/museum';
 let loaded=false;
 panel.ontoggle=async()=>{
  if(!panel.open||loaded)return;
  loaded=true;
  notice.textContent='템플릿과 작업을 확인하는 중…';
  try {
   const data=await call(base);
   notice.textContent='';
   for(const job of data.jobs){
    const item=el('p'),link=el('a','Museum 작업 · '+job.id);
    link.href='#automation-jobs';
    link.onclick=()=>window.dispatchEvent(new CustomEvent('museum:show-job',{detail:job.id}));
    item.append(link);content.append(item);
   }
   if(!data.templates.length){
    if(!data.jobs.length)notice.textContent='이 Incident의 단일 노드와 복구 검증 서비스가 일치하는 게시 템플릿이 없습니다.';
    return;
   }
   const field=el('label','게시된 템플릿'),select=el('select');
   const initial=el('option','선택하세요');initial.value='';select.append(initial);
   for(const t of data.templates){
    const option=el('option',`${t.name} · ${t.asset} v${t.version} · ${t.engine}`);
    option.value=t.id;select.append(option);
   }
   field.append(select);
   const controls=el('div'),recommendation=el('p'),review=el('pre');
   controls.className='museum-actions';recommendation.className='meta';review.hidden=true;
   const preview=button('대상·버전 미리보기',async()=>{
    preview.disabled=true;create.disabled=true;
    const selected=select.value;
    try {
     const snapshot=await call('/api/museum/templates/'+encodeURIComponent(selected)+'/preview');
     if (select.value!==selected)return;
     fingerprint=snapshot.fingerprint;
     review.textContent=`${snapshot.asset.name} v${snapshot.version.number} · ${snapshot.asset.engine}\n`+
      snapshot.targets.map(target=>`${target.host} · ${target.address}:${target.port}`).join('\n')+
      '\n복구 검증 서비스 '+snapshot.template.recovery_unit+'\n진입 파일 '+snapshot.version.entry+' · '+snapshot.version.sha256;
     review.hidden=false;create.disabled=false;
    } catch(error){notice.textContent=error.message}
    finally{preview.disabled=!select.value}
   });
   const create=button('승인 대기 작업 만들기',async()=>{
    create.disabled=true;select.disabled=true;preview.disabled=true;recommend.disabled=true;
    try {
     const job=await call('/api/museum/templates/'+encodeURIComponent(select.value)+'/jobs','POST',{fingerprint,incident_id:item.id});
     window.dispatchEvent(new CustomEvent('museum:show-job',{detail:job.id}));
    } catch(error){notice.textContent=error.message;create.disabled=false}
    finally{select.disabled=false;preview.disabled=!select.value;recommend.disabled=false}
   });
   const recommend=button('Local LLM에 추천 요청',async()=>{
    recommend.disabled=true;recommendation.textContent='현재 근거로 추천 중…';
    try {
     const result=await call(base+'/recommend','POST',{});
     if(!result.template_id){recommendation.textContent='추천할 템플릿이 없습니다.';return}
     select.value=result.template_id;select.onchange();
     recommendation.textContent='근거 '+result.evidence_id+' · '+result.reason;
    } catch(error){recommendation.textContent=error.message}
    finally{recommend.disabled=false}
   });
   let fingerprint='';
   select.onchange=()=>{fingerprint='';review.hidden=true;preview.disabled=!select.value;create.disabled=true};
   preview.disabled=create.disabled=true;
   controls.append(recommend,preview,create);content.append(field,controls,recommendation,review);
  }catch(error){notice.textContent=error.message;loaded=false}
 };
 return panel;
}
