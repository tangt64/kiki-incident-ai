"""실제 OpenSCAP·Go API·재검사·RAG 자격을 일회용 로컬 컨테이너에서 검증한다."""
import argparse
import json
from pathlib import Path
import subprocess
import time
import urllib.request
import urllib.error
import uuid

ROOT=Path(__file__).resolve().parents[1]
IMAGE='localhost/kiki-openscap-local:20261104'
def run(args,**kwargs):
    result=subprocess.run(args,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=kwargs.pop('timeout',120),**kwargs)
    if result.returncode:raise RuntimeError('local command failed: '+' '.join(args[:3])+'\n'+result.stderr[-1800:]+result.stdout[-1800:])
    return result.stdout.strip()

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True);parser.add_argument('--browser-script');args=parser.parse_args()
    out=Path(args.output).resolve();out.mkdir(parents=True,exist_ok=True)
    name='kiki-openscap-it-'+uuid.uuid4().hex[:10]
    record={'passed':False,'real_oscap':True,'remote_operations':False,'production_modified':False,'checks':[]}
    try:
        run(['podman','run','-d','--name',name,'--hostname','scap-local-01','--label','io.kiki.openscap-local=true','-p','127.0.0.1::8089',IMAGE])
        for source,dest in [('bin/openscap-local/incident-server','/app/incident-server'),('web','/app/web'),('integrations','/app/integrations'),('tests/openscap/setup_lab.py','/app/setup.py'),('integrations/security-worker/openscap_scan.py','/opt/kiki/openscap_scan.py')]:
            run(['podman','cp',str(ROOT/source),name+':'+dest])
        bootstrap=json.loads(run(['podman','exec',name,'python3','/app/setup.py']))
        port=run(['podman','port',name,'8089/tcp']).split(':')[-1];base='http://127.0.0.1:'+port;token=bootstrap['api_token']
        def api(path,body=None,expected=200):
            req=urllib.request.Request(base+path,data=json.dumps(body).encode() if body is not None else None,headers={'X-Incident-Token':token,'Content-Type':'application/json'})
            try:
                with urllib.request.urlopen(req,timeout=20)as r:data=r.read();status=r.status
            except urllib.error.HTTPError as e:status=e.code;data=e.read()
            if status!=expected:raise AssertionError(f'{path}: {status}: '+data.decode()[:1500])
            return json.loads(data) if expected<400 else data.decode()
        for _ in range(100):
            try:api('/api/security-inspection/targets');break
            except Exception:time.sleep(.2)
        def scan():
            job=api('/api/security-inspection/scans',{'nodeId':bootstrap['node_id']},202)
            for _ in range(120):
                result=api('/api/security-inspection/scans/'+job['id'])
                if result['status']=='failed':raise AssertionError(result)
                if result['status']=='completed':return result
                time.sleep(.25)
            raise AssertionError('local scan deadline')
        failed=scan();assert failed['exitCode']==2 and failed['counts']['fail']==1
        ids=api('/api/security-inspection/scans/'+failed['id']+'/collect',{})['incident_ids'];assert len(ids)==1
        api('/api/security-inspection/knowledge',{'incident_id':ids[0],'scan_id':failed['id'],'resolution':'cannot verify failed scan'},409)
        api('/api/security-inspection/scans/'+failed['id']+'/collect',{})
        record['checks'].append('actual oscap exit 2 → failed rule → one idempotent Incident; failed knowledge rejected')
        run(['podman','exec',name,'python3','-c',"from pathlib import Path;Path('/var/tmp/kiki-openscap-proof').write_text('local proof')"])
        passed=scan();assert passed['exitCode']==0 and passed['counts']['pass']==1
        assert api('/api/security-inspection/scans/'+passed['id']+'/collect',{})['incident_ids']==ids
        incident=api('/api/incidents/'+ids[0]);assert incident['status']=='resolved'
        api('/api/security-inspection/knowledge',{'incident_id':ids[0],'scan_id':passed['id'],'resolution':'격리된 실험 기준 파일을 수정하고 같은 OpenSCAP 프로파일로 재검사 pass를 확인했다.'})
        incident=api('/api/incidents/'+ids[0]);assert incident['feedback'][-1]['verified'] and incident['security_rule']['knowledge_scan_id']==passed['id']
        record['checks'].append('actual same-policy rescan pass → same Incident resolved → reviewed knowledge verified')
        report=api('/api/security-inspection');assert report['report']['scans'][0]['counts']['pass']==1
        record.update(oscap_version=passed['version'],content_digest=passed['contentDigest'],policy_digest=passed['policyDigest'],failed_scan=failed['id'],passed_scan=passed['id'])
        if args.browser_script:
            import os
            env=dict(os.environ,KIKI_SCAP_BASE=base,KIKI_SCAP_TOKEN=token,KIKI_SCAP_OUTPUT=str(out),KIKI_SCAP_CONTAINER=name)
            run(['node',str(ROOT/args.browser_script)],env=env,timeout=180)
            record['checks'].append('real browser scan → rule details/filter → Incident collect; desktop/mobile')
        record['passed']=True
    except Exception:
        for log in ['worker.log','server.log']:
            try:(out/log).write_text(run(['podman','exec',name,'cat','/app/private/'+log]),encoding='utf-8')
            except Exception:pass
        raise
    finally:
        run(['podman','rm','-f',name]);record['cleanup']='disposable container removed; no host mounts or production data'
        (out/'results.json').write_text(json.dumps(record,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(record,ensure_ascii=False))
if __name__=='__main__':main()
