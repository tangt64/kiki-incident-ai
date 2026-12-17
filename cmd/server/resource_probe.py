import json,subprocess as sp,datetime as dt,re,sys,os,stat
def stamp(s):
    return dt.datetime.fromisoformat(s.replace("Z","+00:00")).timestamp()
def journal(*args):
    res=sp.run(['journalctl','--user','-q','--no-pager','-o','json','--output-fields=MESSAGE,CONTAINER_NAME,_PID,CONTAINER_ID_FULL',*args],timeout=45,text=True,capture_output=True)
    if res.returncode==1 and not res.stdout and not res.stderr:return []
    res.check_returncode()
    return [json.loads(l) for l in res.stdout.splitlines()]
def cases(v):
    uid=v['Resource']['UID']
    start=max(stamp(v['Resource']['Generation']),stamp(v['Requested'])-86400)
    for hit in hits:
        if uid not in str(hit.get("MESSAGE","")):continue
        t=int(hit['__REALTIME_TIMESTAMP'])/1e6
        if t<start or hit.get('CONTAINER_NAME') not in ('terminal-lab-app','terminal-lab-app-2') or not hit.get('_PID'):continue
        rows=journal('--since=@%d'%(t-1),'--until=@%d'%(t+2),'_PID='+hit['_PID'],'-n','500')
        for j,row in enumerate(rows):
            if row['__CURSOR']!=hit['__CURSOR'] or j<4 or j+2>=len(rows):continue
            part=rows[j-4:j+3]
            if any(x.get('CONTAINER_NAME')!=hit['CONTAINER_NAME'] for x in part):continue
            if int(part[-1]['__REALTIME_TIMESTAMP'])-int(part[0]['__REALTIME_TIMESTAMP'])>100000:continue
            m=[str(x.get('MESSAGE','')).strip().rstrip(',') for x in part]
            req=re.fullmatch("requestId: '([0-9a-f-]{36})'",m[0])
            if req and m[3]=="method: 'POST'" and m[4]=="path: '/api/cloud-console/instances/"+uid+"/terminal/session'" and m[5]=='status: 503':
                yield dict(v,Failure='SSH-HTTP-503',Request=req[1],FailedAt=dt.datetime.fromtimestamp(t,dt.timezone.utc).isoformat(),Observed=dt.datetime.now(dt.timezone.utc).isoformat())
results=[]
if sys.argv[1]=='terminal':
    data=sp.check_output(['podman','exec','-i','terminal-lab-app','node','--input-type=module'],input="import {registerHooks} from 'node:module'\nimport pg from 'pg'\nregisterHooks({load(url,ctx,next){const r=next(url,ctx);if(url.endsWith('/server/heat.js'))return {...r,source:r.source.toString()+'\\nexport {loadCloudConfig,authenticate,resolveComputeEndpoint,openstackFetch,findKeystoneProjectByName,ensureV3AuthUrl};'};return r}})\nconst h=await import('./server/heat.js')\nconst db=await import('./server/db-runtime.js')\nconst sql=new pg.Client({connectionString:process.env.DATABASE_URL,statement_timeout:4000})\nawait sql.connect()\nawait sql.query('BEGIN READ ONLY')\nawait sql.query('set local jit=off')\nconst {rows}=await sql.query(`select d.id,d.user_id,d.project_name,d.created_at,d.executed_at,d.request_json::jsonb#>>'{params,id}' as uid,c.created_at as birth,c.request_json::jsonb#>>'{body,name}' as name\nfrom cloud_console_actions d join cloud_console_actions c on c.project_name=d.project_name and c.user_id=d.user_id and c.result_json::jsonb->>'id'=d.request_json::jsonb#>>'{params,id}'\nwhere c.operation='POST /api/cloud-console/instances' and c.status='completed' and d.operation='DELETE /api/cloud-console/instances/:id' and d.status='completed'\nand d.created_at::timestamptz>now()-interval '24 hours' and d.result_json::jsonb->>'serverId'=d.request_json::jsonb#>>'{params,id}'\nand d.result_json::jsonb->>'ok'='true' and d.result_json::jsonb->>'alreadyDeleted'='false' order by d.id desc limit 20`)\nawait sql.query('rollback');await sql.end()\nif(!rows.length){console.log('[]');process.exit()}\nconst s=await db.runtimeGetPlatformStatus();h.configureOpenstackCloudTargets(s)\nconst projectName=s.serviceProjectName||'service',signal=AbortSignal.timeout(24000)\nconst cloud=await h.loadCloudConfig({projectName,preferCloudAuthUrl:true})\nconst auth=await h.authenticate(cloud,{projectName,scopeMode:'project',signal})\nconst endpoint=h.resolveComputeEndpoint(cloud,auth)\nconst get=path=>h.openstackFetch(endpoint+'/'+path,{method:'GET',token:auth.token,signal,headers:{'X-OpenStack-Nova-API-Version':'2.21'}})\nconst out=[]\nfor(const r of rows){\n if(!/^[0-9a-f-]{36}$/.test(r.uid)||!r.user_id||!r.project_name)continue\n const project=await h.findKeystoneProjectByName({keystoneEndpoint:h.ensureV3AuthUrl(cloud.auth.auth_url),token:auth.token,projectName:r.project_name,signal})\n if(!project?.id)continue\n const result=await get('servers/detail?all_tenants=1&tenant_id='+encodeURIComponent(project.id)+'&deleted=true&limit=100')\n const v=result.servers.find(x=>x.id===r.uid&&x.tenant_id===project.id&&x.status==='DELETED')\n if(!v||!v['OS-SRV-USG:terminated_at']||Math.abs(Date.parse(v.created)-Date.parse(r.birth))>600000)continue\n const events=(await get('servers/'+r.uid+'/os-instance-actions')).instanceActions\n const deletion=events.find(a=>a.instance_uuid===v.id&&a.project_id===project.id&&a.action==='delete'&&!a.message&&a.request_id&&Math.abs(Date.parse(a.start_time+'Z')-Date.parse(r.created_at))<60000)\n if(!deletion)continue\n const Resource={Provider:'openstack',Scope:project.id,UID:v.id,Generation:v.created}\n out.push({Resource,Audit:{Provider:'openstack',Scope:project.id,UID:r.uid,Generation:v.created},State:'deleted',Name:v.name,Actor:'user-'+r.user_id,AuditID:'terminal-'+r.id,Requested:new Date(r.created_at),Completed:new Date(r.executed_at),Deleted:new Date(v['OS-SRV-USG:terminated_at']),DeleteEvent:deletion.request_id,Confirmed:true})\n}\nconsole.log(JSON.stringify(out))\nprocess.exit()",timeout=35,text=True,stderr=sp.DEVNULL)
    hits=journal('-t','terminal-lab-app','-t','terminal-lab-app-2','--since=-24h','--grep=/terminal/session','-n','100','-p','err') if json.loads(data) else []
    for v in json.loads(data):
        try:results.extend(cases(v))
        except sp.SubprocessError:continue
else:
    for name in ['events','audit','inventory']:
        path='/etc/incident-ai/'+name+'.json'
        with open(path,'rb') as f:
            st=os.fstat(f.fileno())
            if st.st_uid!=0 or st.st_mode&0o022 or not stat.S_ISREG(st.st_mode) or st.st_size>1048576:raise ValueError()
            globals()[name]=json.load(f)
    for e in events[:100]:
        item={k:e[k] for k in ('Resource','Name','Failure','Request','FailedAt')}
        inv=[v for v in inventory if v['Resource']==e['Resource']]
        if len(inv)!=1:continue
        v=inv[0]
        item.update(State=v['State'],Observed=v['Observed'])
        actions=[a for a in audit if a['Resource']==e['Resource'] and a['Action']=='delete' and a['Result']=='success']
        if len(actions)==1 and v['State']=='deleted':
            a=actions[0]
            item.update(Audit=a['Resource'],Actor=a['Actor'],AuditID=a['AuditID'],Requested=a['Requested'],Completed=a['Completed'],Confirmed=True,Deleted=v['Deleted'],DeleteEvent=v['DeleteEvent'])
        results.append(item)
print(json.dumps(results))
