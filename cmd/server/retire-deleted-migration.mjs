// Run in the portal app with node --input-type=module - <uuid> [--apply].
// Do not start the portal or call its startup/schema initialization.
const uuidPattern = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/
function requireProof(ok, code) {
  if (!ok) throw Error(code)
}
function epoch(raw) {
  if (typeof raw !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z?$/.test(raw)) return NaN
  return Date.parse(raw.endsWith('Z') ? raw : raw+'Z')
}

export function deletionProof(row, status, actions, deleted, migrations, now=Date.now()) {
  const {instance_id:id,project_id:project,job,intent_at:at} = row
  requireProof(uuidPattern.test(id) && project && row.project_name && job.mode==='cold' &&
    job.phase==='confirming' && !job.traceId && /^req-[a-f0-9-]{36}$/.test(job.requestId) &&
    uuidPattern.test(job.requestId.slice(4)), 'UNSUPPORTED_JOB')
  requireProof(status===404 && Array.isArray(actions) && Array.isArray(deleted) && Array.isArray(migrations), 'INCOMPLETE')
  const match=deleted.filter(s=>s.id===id)
  const removals=actions.filter(a=>a.instance_uuid===id && a.action==='delete')
  requireProof(match.length===1 && match[0].tenant_id===project && match[0].status==='DELETED','NOT_DELETED')
  requireProof(removals.length===1 && removals[0].project_id===project && removals[0].message===null &&
    /^req-[a-f0-9-]{36}$/.test(removals[0].request_id) && uuidPattern.test(removals[0].request_id.slice(4)), 'NO_DELETE_AUDIT')
  const ended=epoch(match[0]['OS-SRV-USG:terminated_at'])
  const start=epoch(removals[0].start_time)
  requireProof(epoch(at)<start && start<=ended && ended<=now-3600000, 'ORDER')
  requireProof(migrations.every(m=>m.instance_uuid===id && ['confirmed','reverted','completed','error','failed'].includes(m.status)
    && epoch(m.updated_at)<start), 'PENDING_MOVE')
  return {deletedAt:new Date(ended).toISOString(), deleteRequest:removals[0].request_id}
}

const current = `SELECT j.project_id,j.instance_id,j.job,p.project_name,a.id AS intent_id,a.created_at AS intent_at
 FROM cloud_vm_migration_jobs j
 JOIN LATERAL (SELECT * FROM admin_audit_logs WHERE target_type='cloud_console_vm' AND target_id=j.instance_id::text
   AND action='cloud_console.migration.intent' ORDER BY created_at DESC,id DESC LIMIT 1) a ON TRUE
 JOIN self_service_project_requests p ON p.keystone_project_id=j.project_id AND p.status='approved'
  AND p.project_name=a.metadata_json::jsonb->>'projectName'
 WHERE j.instance_id=$1::uuid AND a.admin_user_id::text=j.job->>'userId' AND a.metadata_json::jsonb->>'operation'='confirm'
 AND NOT EXISTS(SELECT 1 FROM cloud_cold_move_results r WHERE r.instance_id=j.instance_id AND r.project_id=j.project_id)
 AND NOT EXISTS(SELECT 1 FROM cloud_vm_migration_audit_outcomes r WHERE r.instance_id=j.instance_id AND r.project_id=j.project_id)
 AND NOT EXISTS(SELECT 1 FROM cloud_move_observations r WHERE r.instance_id=j.instance_id AND r.project_id=j.project_id)`

export async function retire(db,row,proof,apply=false) {
  await db.query('BEGIN')
  try {
    await db.query("SET LOCAL lock_timeout='300ms'")
    await db.query("SET LOCAL statement_timeout='3s'")
    const result=await db.query(current+' AND j.project_id=$2 AND j.job=$3::jsonb FOR UPDATE OF j NOWAIT',
      [row.instance_id,row.project_id,JSON.stringify(row.job)])
    requireProof(result.rowCount===1 && result.rows[0].intent_id===row.intent_id &&
      result.rows[0].project_name===row.project_name && result.rows[0].intent_at===row.intent_at,'STALE')
    const args=[row.project_id,row.instance_id,row.job.requestId,JSON.stringify(row.job)]
    const saved=await db.query(`INSERT INTO cloud_vm_operation_history(project_id,instance_id,operation_key,kind,job)
      VALUES ($1,$2,$3,'move',$4::jsonb) ON CONFLICT DO NOTHING RETURNING operation_key`,args)
    requireProof(saved.rowCount===1,'HISTORY_CONFLICT')
    const moved=await db.query(`DELETE FROM cloud_vm_migration_jobs j
      WHERE project_id=$1 AND instance_id=$2::uuid AND job=$4::jsonb
      AND EXISTS (SELECT 1 FROM cloud_vm_operation_history h WHERE h.project_id=j.project_id AND h.instance_id=j.instance_id::text
       AND h.operation_key=$3 AND h.kind='move' AND h.job=j.job) RETURNING instance_id`,args)
    requireProof(moved.rowCount===1,'NOT_ARCHIVED')
    // Match the application's ID allocation, never wait behind another writer.
    await db.query('LOCK TABLE admin_audit_logs IN EXCLUSIVE MODE NOWAIT')
    const meta={...proof,projectId:row.project_id,operationId:row.job.requestId,intentId:row.intent_id,phase:'retired_deleted'}
    const audit=await db.query(`INSERT INTO admin_audit_logs(id,admin_username,action,target_type,target_id,summary,metadata_json,created_at)
      SELECT coalesce(max(id),0)+1,'system:kiki-incident-ai','cloud_console.migration.retired_deleted','cloud_console_vm',
      $1,'삭제 확인된 VM의 이전 관측 종료 · 이전 성공 여부 미확정',$2,$3 FROM admin_audit_logs RETURNING id`,
      [row.instance_id, JSON.stringify(meta), new Date().toISOString()])
    requireProof(audit.rowCount===1,'AUDIT')
    await db.query(apply?'COMMIT':'ROLLBACK')
    return apply?'retired_deleted':'rollback_verified'
  } catch (e) {
    await db.query('ROLLBACK')
    throw e
  }
}

async function run(id,apply) {
  requireProof(uuidPattern.test(id),'INVALID_ID')
  const pg=(await import('pg')).default
  const db=new pg.Client({connectionString:process.env.DATABASE_URL,connectionTimeoutMillis:4000,
    options:'-c lock_timeout=500ms -c statement_timeout=5s -c idle_in_transaction_session_timeout=10s'})
  await db.connect()
  try {
    const rows=(await db.query(current,[id])).rows
    requireProof(rows.length===1,'NO_UNIQUE_PENDING_JOB')
    const row=rows[0]
    const keys=['serviceProjectName','serviceCloudsYaml','serviceCloudName','serviceAuthUrl','serviceHeatApiUrl','serviceComputeApiUrl','serviceNetworkApiUrl','serviceMetricApiUrl']
    const s=Object.fromEntries((await db.query('SELECT key,value FROM platform_settings WHERE key=ANY($1)',[keys])).rows.map(r=>[r.key,r.value]))
    // Expose the installed SDK helpers only in this short-lived process.
    const {registerHooks}=await import('node:module')
    registerHooks({load(url,ctx,next){
      const out=next(url,ctx)
      if(url.endsWith('/server/heat.js')) out.source=String(out.source)+'\nexport {loadCloudConfig,authenticate,resolveComputeEndpoint,openstackFetch};'
      return out
    }})
    const sdk=await import('./server/heat.js')
    sdk.configureOpenstackCloudTargets(s)
    const service=s.serviceProjectName||'service'
    const api=await sdk.createOpenstackResizeContext({projectName:row.project_name,instanceId:id,serviceProjectName:service,signal:AbortSignal.timeout(15000)})
    requireProof(api.projectId===row.project_id,'PROJECT_CHANGED')
    const cloud=await sdk.loadCloudConfig({projectName:service,preferCloudAuthUrl:true})
    const auth=await sdk.authenticate(cloud,{projectName:service,scopeMode:'project',signal:AbortSignal.timeout(10000)})
    const ep=sdk.resolveComputeEndpoint(cloud,auth)
    const get=path=>sdk.openstackFetch(ep+'/'+path,{method:'GET',token:auth.token,signal:AbortSignal.timeout(9000),headers:{'OpenStack-API-Version':'compute 2.66'}})
    const status=()=>get('servers/'+id).then(()=>200,e=>e.statusCode)
    requireProof(await status()===404,'PRESENT_OR_UNAVAILABLE')
    const actions=await get('servers/'+id+'/os-instance-actions')
    const deleted=await get('servers/detail?deleted=true&all_tenants=1&project_id='+encodeURIComponent(row.project_id)+'&uuid='+id+'&limit=100')
    const moves=await get('os-migrations?instance_uuid='+id+'&limit=50')
    requireProof(!moves.migrations_links?.length && !actions.instanceActions_links?.length,'TRUNCATED')
    const proof=deletionProof(row,await status(),actions.instanceActions,deleted.servers,moves.migrations)
    console.log(await retire(db,row,proof,apply))
  } finally { await db.end() }
}
if(process.argv[1]==='-') {
  run(process.argv[2],process.argv[3]==='--apply' && process.argv.length===4).catch(e=>{
    console.error(/^[A-Z_]+$/.test(e.message)?e.message:'HELD',String(e.code||'').slice(0,16))
    process.exitCode=1
  })
}
