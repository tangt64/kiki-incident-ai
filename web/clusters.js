(()=>{
  const $=id=>document.getElementById(id);
  const state=$('clusters-status'),list=$('clusters-list'),form=$('cluster-form');
  const provider=$('cluster-provider');
  function providerFields(){const os=provider.value==='openstack',password=os&&$('cluster-auth-method').value==='password';for(const el of document.querySelectorAll('[data-cloud-openstack]'))el.hidden=!os;for(const el of document.querySelectorAll('[data-cloud-password]'))el.hidden=!password;for(const el of document.querySelectorAll('[data-cloud-app-credential]'))el.hidden=!os||password;for(const el of document.querySelectorAll('[data-cloud-kubernetes]'))el.hidden=os;$('cluster-project').required=password;$('cluster-username').required=password;$('cluster-password').required=password;$('cluster-app-id').required=os&&!password;$('cluster-app-secret').required=os&&!password;$('cluster-token').required=!os}
  provider.addEventListener('change',providerFields);$('cluster-auth-method').addEventListener('change',providerFields);providerFields();
  const label=(tag,value,cls='')=>{const el=document.createElement(tag);el.textContent=value;if(cls)el.className=cls;return el};
  const healthy=status=>['active','ready','up'].includes((status||'').toLowerCase());
  function showDiagnostics(cluster){
    const panel=$('cluster-diagnostics');
    panel.hidden=false;panel.replaceChildren();panel.className='museum-panel';
    const form=document.createElement('form'),fields=document.createElement('div');
    fields.className='form-grid';
    const input=(caption,name,required,placeholder)=>{
      const wrapper=label('label',caption),field=document.createElement('input');
      field.name=name;field.required=required;field.placeholder=placeholder;
      wrapper.append(field);fields.append(wrapper);return field;
    };
    const kube=cluster.provider==='kubernetes';
    let namespace,deployment,vm;
    if(kube){
      namespace=input('Namespace','namespace',true,'default');
      deployment=input('Deployment 이름 (선택)','deployment',false,'web');
    }else{
      vm=input('OpenStack VM ID','vm',true,'서버 ID');
      const ids=document.createElement('datalist');ids.id='cluster-diagnostic-vms';
      for(const entry of (cluster.nodes||[]).filter(n=>n.kind==='vm')){
        const option=document.createElement('option');option.value=entry.id;option.label=entry.name;ids.append(option);
      }
      vm.setAttribute('list',ids.id);fields.append(ids);
    }
    const incident=input('연결할 Incident ID (선택)','incident_id',false,'비우면 범위별 Incident에 기록');
    const status=label('p','','meta'),results=document.createElement('div'),actions=document.createElement('div');
    status.setAttribute('role','status');actions.className='museum-actions';
    const read=label('button','읽기 전용 조회');read.type='submit';
    const attach=label('button','Incident에 근거 저장');attach.type='button';
    const close=label('button','닫기','secondary');close.type='button';close.onclick=()=>{panel.hidden=true};
    actions.append(read,attach,close);
    form.append(fields,actions,status,results);panel.append(label('h3',cluster.name+' · 클러스터 진단'),form);
    const endpoint='/api/clusters/'+encodeURIComponent(cluster.id)+'/diagnostics';
    async function request(save){
      if(!form.reportValidity())return;
      const payload=kube?{namespace:namespace.value.trim(),deployment:deployment.value.trim()}:{vm:vm.value.trim()};
      read.disabled=attach.disabled=true;status.textContent='클러스터 API 관측값을 확인하는 중…';
      try {
        const response=save?await call(endpoint,'POST',{...payload,incident_id:incident.value.trim()}):await call(endpoint+'?'+new URLSearchParams(payload));
        const report=response.diagnostics||response;
        results.replaceChildren();
        status.textContent=`${report.scope} · 관측 ${report.rows.length}건 · ${new Date(report.at).toLocaleString('ko-KR')}`;
        const list=document.createElement('ul');
        for(const warning of report.warnings||[])list.append(label('li',warning));
        for(const row of report.rows){
          const time=Date.parse(row.time);
          list.append(label('li',`${row.layer} · ${row.resource} · ${row.detail}${Number.isFinite(time)&&time>0?' · '+new Date(time).toLocaleString('ko-KR'):''}`));
        }
        results.append(list);
        if(response.incident_id){
          incident.value=response.incident_id;
          const link=label('a','저장한 Incident에서 Local LLM 진단하기');link.href='#incidents';
          link.onclick=()=>window.dispatchEvent(new CustomEvent('focus-incident',{detail:response.incident_id}));
          results.append(link);
        }
      }catch(error){status.textContent='진단 실패: '+error.message}
      finally{read.disabled=attach.disabled=false}
    }
    form.onsubmit=event=>{event.preventDefault();void request(false)};
    attach.onclick=()=>request(true);
    (namespace||vm).focus();panel.scrollIntoView({block:'nearest'});
  }
  async function load(){if(location.hash!=='#clusters')return;state.textContent='클러스터 목록을 확인하는 중…';try{const clusters=await call('/api/clusters');list.replaceChildren();state.textContent=clusters.length?`${clusters.length}개 연결 · 자산은 마지막 동기화 결과입니다.`:'등록된 클러스터가 없습니다. 아래에서 연결을 추가하세요.';for(const c of clusters){const section=document.createElement('article');section.className='cluster-item';const head=document.createElement('div');head.className='cluster-heading';const title=document.createElement('div');title.append(label('strong',c.name),label('small',`${c.provider==='openstack'?'OpenStack · 프로젝트 '+(c.project||'자격 증명 범위'):'Kubernetes'} · ${c.endpoint}`));const actions=document.createElement('div');const sync=label('button','상태 동기화');sync.type='button';sync.onclick=async()=>{sync.disabled=true;state.textContent=`${c.name} 동기화 중…`;try{await call('/api/clusters/'+encodeURIComponent(c.id)+'/sync','POST',{});await load()}catch(e){state.textContent=`${c.name} 동기화 실패: ${e.message}`}finally{sync.disabled=false}};const remove=label('button','연결 삭제','danger');remove.type='button';remove.onclick=async()=>{if(!confirm(`${c.name} 연결과 저장된 자산 목록을 삭제할까요? 기존 SSH 감시 노드는 유지됩니다.`))return;remove.disabled=true;try{await call('/api/clusters/'+encodeURIComponent(c.id),'DELETE');await load()}catch(e){state.textContent=`삭제 실패: ${e.message}`;remove.disabled=false}};const diagnostic=label('button','진단 근거 조회','secondary');diagnostic.type='button';diagnostic.onclick=()=>showDiagnostics(c);actions.className='museum-actions';actions.append(diagnostic,sync,remove);head.append(title,actions);section.append(head);const summary=label('p',`${c.nodes?.length||0}개 자산 · ${new Date(c.last_sync).getFullYear()>2000?new Date(c.last_sync).toLocaleString('ko-KR'):'동기화 전'}${c.last_error?' · 마지막 오류: '+c.last_error:''}`,'meta');section.append(summary);if(c.nodes?.length){const table=document.createElement('table');table.className='cluster-table';const header=document.createElement('thead');const row=document.createElement('tr');for(const name of ['상태','종류','노드 / VM','주소','ID'])row.append(label('th',name));header.append(row);const body=document.createElement('tbody');for(const n of c.nodes){const line=document.createElement('tr');const status=label('span',n.status,'cluster-state '+(healthy(n.status)?'is-ready':'is-alert'));const cell=document.createElement('td');cell.append(status);line.append(cell,label('td',n.kind==='hypervisor'?'컴퓨트 호스트':c.provider==='openstack'?'VM':'클러스터 노드'),label('td',n.name),label('td',n.address||'—'),label('td',n.id));body.append(line)}table.append(header,body);section.append(table)}else section.append(label('p','아직 자산 데이터가 없습니다. 상태 동기화를 실행하세요.','meta'));list.append(section)}}catch(e){state.textContent='클러스터 조회 실패: '+e.message}}
  form.addEventListener('submit',async e=>{e.preventDefault();const button=form.querySelector('button[type=submit]');button.disabled=true;state.textContent='클러스터 연결을 저장하는 중…';const auth=$('cluster-auth-method').value;const input={provider:provider.value,name:$('cluster-name').value.trim(),endpoint:$('cluster-endpoint').value.trim(),project:$('cluster-project').value.trim(),region:$('cluster-region').value.trim(),interface:$('cluster-interface').value,auth_method:auth,username:auth==='password'?$('cluster-username').value.trim():'',password:auth==='password'?$('cluster-password').value:'',app_credential_id:auth==='application_credential'?$('cluster-app-id').value.trim():'',app_credential_secret:auth==='application_credential'?$('cluster-app-secret').value:'',user_domain:$('cluster-user-domain').value.trim(),project_domain:$('cluster-project-domain').value.trim(),token:$('cluster-token').value,ca_cert:$('cluster-ca').value.trim()};try{const c=await call('/api/clusters','POST',input);form.reset();providerFields();await load();state.textContent=`${c.name} 연결을 저장했습니다. 상태 동기화를 눌러 실제 자산을 확인하세요.`}catch(error){state.textContent='연결 저장 실패: '+error.message}finally{button.disabled=false}});
  $('clusters-refresh').addEventListener('click',load);window.addEventListener('clusters:show',load);if(location.hash==='#clusters')load();
  setInterval(()=>{if(!document.hidden&&location.hash==='#clusters')load()},30000);
})();
