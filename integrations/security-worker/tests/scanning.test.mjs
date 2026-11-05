import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createScanService, policyDigestFor, commandFor } from '../server/incident-security/scanning.js';
import { samplePlan } from '../deploy/security-patching/simulation.mjs';
import { validatePlan } from '../server/incident-security/patching.js';
import { normalizeReport } from '../server/incident-security/contract.js';
const target = n => ({ nodeId: 'linux-'+n+'.example',expectedHostname:'linux-'+n,transport:'local',profile:'xccdf_org.kiki_profile_test',contentPath:'/trusted/content.xml',contentDigest:'a'.repeat(64),oscapDigest:'b'.repeat(64),timeoutSeconds:2 });
test('SSH uses only registered key transport, strict host keys and a fixed remote scanner',()=>{
 const t={...target(1),transport:'ssh',host:'linux-1.example',port:22,user:'scanner',identityFile:'/private/id_ed25519',knownHostsFile:'/private/known_hosts',useSudo:true};
 const [exe,args]=commandFor(t);assert.equal(exe,'/usr/bin/ssh');assert(args.includes('StrictHostKeyChecking=yes'));assert(args.includes('BatchMode=yes'));assert.equal(args.at(-1),'/usr/bin/sudo -n /usr/bin/python3 /opt/kiki/openscap_scan.py');
 for(const host of ['-oProxyCommand=evil','host;evil','user@host'])assert.throws(()=>commandFor({...t,host}));
 assert.throws(()=>commandFor({...t,identityFile:'relative'}));
});
test('patch plan also supports twelve distinct targets without weakening validation',()=>{
 const p=samplePlan();p.targets=Array.from({length:12},(_,i)=>({...p.targets[0],id:'linux-'+(i+1)}));assert.equal(validatePlan(p).targets.length,12);p.targets[11].id=p.targets[0].id;assert.throws(()=>validatePlan(p));
});
function result(t, outcome='fail'){const now=new Date().toISOString();return {nodeId:t.nodeId,hostname:t.expectedHostname,tool:'openscap',version:'OpenSCAP 1.3',status:'completed',contentDigest:t.contentDigest,policyDigest:policyDigestFor(t),binaryDigest:t.oscapDigest,profile:t.profile,resultDigest:'c'.repeat(64),startedAt:now,completedAt:now,exitCode:outcome==='fail'?2:0,counts:{[outcome]:1},findings:[{id:'xccdf_org.kiki_rule_test',title:'안전한 규칙',result:outcome,severity:'medium',description:'설명',rationale:'이유',recommendation:'직접 확인',evidence:'로컬 검사'}]};}
async function setup(t,runner){const root=await mkdtemp(path.join(os.tmpdir(),'kiki-scan-test-'));t.after(()=>rm(root,{recursive:true,force:true}));const reportFile=path.join(root,'latest.json');return {root,reportFile,service:await createScanService({root:path.join(root,'scans'),reportFile,catalog:{targets:Array.from({length:12},(_,i)=>target(i+1))},enabled:true,runner})};}
async function wait(service,id){for(let i=0;i<100;i++){const j=service.get(id);if(j.status!=='running')return j;await new Promise(r=>setTimeout(r,10))}throw Error('test deadline')}
test('twelve arbitrary node identities normalize and keep failed compliance distinct from scanner failure',async t=>{const f=await setup(t,x=>Promise.resolve(result(x)));for(let i=1;i<=12;i++){const j=await f.service.start({nodeId:target(i).nodeId});assert.equal((await wait(f.service,j.id)).status,'completed');}const report=normalizeReport(JSON.parse(await readFile(f.reportFile,'utf8')));assert.equal(report.nodes.length,12);assert.equal(report.scans.length,12);assert.equal(report.scans[11].findings[0].result,'fail');assert.equal(report.baseline.stable,false);});
test('unregistered target, command injection, concurrent same node and stale/malformed results fail closed',async t=>{let finish;const f=await setup(t,x=>new Promise(r=>{finish=()=>r(result(x))}));await assert.rejects(f.service.start({nodeId:'missing'}));await assert.rejects(f.service.start({nodeId:target(1).nodeId,command:'unsafe'}));const j=await f.service.start({nodeId:target(1).nodeId});await assert.rejects(f.service.start({nodeId:target(1).nodeId}));finish();assert.equal((await wait(f.service,j.id)).status,'completed');});
test('invalid result counts never publish a healthy report',async t=>{const f=await setup(t,x=>Promise.resolve({...result(x),counts:{fail:0}}));const j=await f.service.start({nodeId:target(1).nodeId});assert.equal((await wait(f.service,j.id)).status,'failed');await assert.rejects(readFile(f.reportFile));});
test('read-only scanning is independently disabled without changing patch execution policy',async t=>{const f=await setup(t,x=>Promise.resolve(result(x)));const s=await createScanService({root:path.join(f.root,'disabled'),reportFile:path.join(f.root,'off.json'),catalog:{targets:[target(1)]}});assert.equal(s.targets().enabled,false);await assert.rejects(s.start({nodeId:target(1).nodeId}));});
test('inspection history is paginated, omits execution credentials and survives restart',async t=>{
 const f=await setup(t,x=>Promise.resolve(result(x)));for(let i=1;i<=12;i++){const j=await f.service.start({nodeId:target(i).nodeId});await wait(f.service,j.id)}
 const first=f.service.list(0,5),second=f.service.list(5,5);assert.equal(first.total,12);assert.equal(new Set([...first.jobs,...second.jobs].map(x=>x.id)).size,10);assert(!JSON.stringify(first).includes('contentPath'));assert(!JSON.stringify(first).includes('findings'));assert.throws(()=>f.service.list(0,51));assert.throws(()=>f.service.list(-1,5));
 const restarted=await createScanService({root:path.join(f.root,'scans'),reportFile:f.reportFile,catalog:{targets:[target(1)]}});assert.equal(restarted.list(0,50).total,12);
});
