"""운영 접속 없이 실제 SSH·sudo·OpenSCAP·임베딩·Qdrant 검색을 검증한다."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

ROOT=Path(__file__).resolve().parents[1]
IMAGE='localhost/kiki-openscap-ssh-local:20261104'
MODEL='sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2'

def run(args,timeout=120):
    p=subprocess.run(args,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=timeout)
    if p.returncode:
        raise RuntimeError('로컬 명령 실패: '+' '.join(args[:3])+'\n'+p.stderr[-1800:]+p.stdout[-1800:])
    return p.stdout.strip()

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',required=True);parser.add_argument('--firewall-distro',help='공유 WSL firewalld를 관리하는 배포판: 이번 시험 CIDR만 임시 trusted 등록 후 제거');parser.add_argument('--subnet',help='전용 시험 서브넷');parser.add_argument('--direct-container-api',action='store_true',help='Linux Podman 호스트에서 컨테이너 내부 IP로 API 호출');args=parser.parse_args()
    out=Path(args.output).resolve();out.mkdir(parents=True,exist_ok=True)
    prefix='kiki-scap-rag-'+uuid.uuid4().hex[:10]
    app,target,qdrant,embedding=(prefix+'-'+s for s in ['app','node','qdrant','embedding'])
    network=prefix+'-net';volume=prefix+'-models';fetch=prefix+'-fetch'
    names=[app,target,qdrant,embedding,fetch]
    record={'passed':False,'production_contacted':False,'real_ssh':True,'real_qdrant':True,'real_embedding':True,'checks':[]}
    cleanup=[];bridge=None
    try:
        run(['podman','network','create','--internal',*(['--subnet',args.subnet] if args.subnet else []),network])
        if args.firewall_distro:
            config=json.loads(run(['podman','network','inspect',network]))[0]
            bridge=config['subnets'][0]['subnet']
            assert re.fullmatch(r'10\.[0-9]+\.[0-9]+\.0/24',bridge)
            run(['wsl','-d',args.firewall_distro,'-u','root','--','timeout','10','firewall-cmd','--zone=trusted','--add-source='+bridge])
        run(['podman','volume','create',volume])
        # 다운로드 프로세스만 네트워크를 사용한다. 이후 추론·DB·SSH는 내부망에서만 실행한다.
        run(['podman','run','--rm','--name',fetch,'--network=host','-v',volume+':/models','localhost/kiki-knowledge-embedding:0.1','python','-c',"from fastembed import TextEmbedding;TextEmbedding(model_name='"+MODEL+"',cache_dir='/models',threads=2)"],timeout=900)
        with tempfile.TemporaryDirectory(prefix='kiki-scap-rag-') as tmp:
            tmp=Path(tmp);api_key,qkey,ekey,read,control=(secrets.token_hex(32) for _ in range(5))
            collection='scap_local_'+uuid.uuid4().hex[:16]
            def envfile(name,values):
                p=tmp/name;p.write_text('\n'.join(k+'='+v for k,v in values.items())+'\n',encoding='utf-8');return str(p)
            common=['--network',network,'--label','io.kiki.openscap-ssh-vector-local=true']
            run(['podman','run','-d','--name',qdrant,*common,'--env-file',envfile('q.env',{'QDRANT__SERVICE__API_KEY':qkey,'QDRANT__TELEMETRY_DISABLED':'true'}),'-p','127.0.0.1::6333','docker.io/qdrant/qdrant:v1.15.5'])
            run(['podman','run','-d','--name',embedding,*common,'--env-file',envfile('e.env',{'EMBEDDING_API_KEY':ekey,'EMBEDDING_OFFLINE':'true'}),'-v',volume+':/models:ro','localhost/kiki-knowledge-embedding:0.1'])
            run(['podman','run','-d','--name',target,'--hostname',target,*common,IMAGE])
            hosts=[]
            for name in [target,qdrant,embedding]:
                nets=json.loads(run(['podman','inspect','--format','{{json .NetworkSettings.Networks}}',name]))
                hosts.extend(['--add-host',name+':'+nets[network]['IPAddress']])
            values={'INCIDENT_API_TOKEN':api_key,'INCIDENT_QDRANT_API_KEY':qkey,'INCIDENT_EMBEDDING_API_KEY':ekey,'INCIDENT_QDRANT_URL':'http://'+qdrant+':6333','INCIDENT_QDRANT_COLLECTION':collection,'INCIDENT_EMBEDDING_URL':'http://'+embedding+':8080/v1/embeddings','KIKI_SSH_TARGET':target,'KIKI_WORKER_READ':read,'KIKI_WORKER_CONTROL':control}
            run(['podman','run','-d','--name',app,'--hostname',app,*common,*hosts,'--env-file',envfile('a.env',values),'-p','127.0.0.1::8089',IMAGE])
            for name in [app,target]:
                for source,dest in [('tests/openscap/setup_lab.py','/app/setup_lab.py'),('tests/openscap/setup_remote_lab.py','/app/setup_remote_lab.py'),('integrations/security-worker/openscap_scan.py','/opt/kiki/openscap_scan.py')]:
                    run(['podman','cp',str(ROOT/source),name+':'+dest])
            run(['podman','exec',app,'mkdir','-m','700','-p','/app/private'])
            run(['podman','exec',app,'ssh-keygen','-q','-t','ed25519','-N','','-f','/app/private/scanner'])
            run(['podman','cp',app+':/app/private/scanner.pub',str(tmp/'scanner.pub')])
            run(['podman','cp',str(tmp/'scanner.pub'),target+':/app/scanner.pub'])
            metadata=json.loads(run(['podman','exec',target,'python3','/app/setup_remote_lab.py','target']))
            hostkey=run(['podman','exec',target,'cat','/etc/ssh/ssh_host_ed25519_key.pub'])
            (tmp/'known_hosts').write_text(target+' '+' '.join(hostkey.split()[:2])+'\n')
            (tmp/'target.json').write_text(json.dumps(metadata))
            for f in ['known_hosts','target.json']:
                run(['podman','cp',str(tmp/f),app+':/app/private/'+f])
            for source,dest in [('bin/openscap-local/incident-server','/app/incident-server'),('web','/app/web'),('integrations','/app/integrations')]:
                run(['podman','cp',str(ROOT/source),app+':'+dest])
            run(['podman','exec',app,'python3','/app/setup_remote_lab.py','server'])
            if args.direct_container_api:
                address=lambda name:json.loads(run(['podman','inspect','--format','{{json .NetworkSettings.Networks}}',name]))[network]['IPAddress']
                base='http://'+address(app)+':8089';qb='http://'+address(qdrant)+':6333'
            else:
                base='http://127.0.0.1:'+run(['podman','port',app,'8089/tcp']).split(':')[-1]
                qb='http://127.0.0.1:'+run(['podman','port',qdrant,'6333/tcp']).split(':')[-1]
            def request(url,key,body=None,expected=200,header='X-Incident-Token'):
                req=urllib.request.Request(url,data=json.dumps(body).encode() if body is not None else None,headers={header:key,'Content-Type':'application/json'})
                try:
                    with urllib.request.urlopen(req,timeout=90) as r:data=r.read();status=r.status
                except urllib.error.HTTPError as e:status=e.code;data=e.read()
                assert status==expected,(url,status,data[:600])
                return json.loads(data) if expected<400 else None
            api=lambda p,b=None,expected=200:request(base+p,api_key,b,expected)
            def wait_ready():
                for _ in range(120):
                    try:
                        status=api('/api/v1/knowledge/status')
                        if status['ready'] and status['sync'].get('last_success'):return status
                        if not status['sync'].get('running'):api('/api/v1/knowledge/sync',{})
                    except (OSError,AssertionError):pass
                    time.sleep(.5)
                raise AssertionError('로컬 API·임베딩·Qdrant 준비 시간 초과')
            wait_ready()
            def search(host=target):return api('/api/v1/knowledge/search',{'query':'보안 기준 파일이 누락되었을 때 복구하고 다시 검사하는 방법','host':host,'limit':5})['hits']
            def scan(expect='completed'):
                job=api('/api/security-inspection/scans',{'nodeId':target},202)
                for _ in range(160):
                    result=api('/api/security-inspection/scans/'+job['id'])
                    if result['status']!='running':
                        assert result['status']==expect,result
                        return result
                    time.sleep(.25)
                raise AssertionError('SSH 검사 시간 초과')
            def collect(job):return api('/api/security-inspection/scans/'+job['id']+'/collect',{})['incident_ids']
            fail=scan();assert fail['nodeId']==target and fail['hostname']==target and fail['exitCode']==2 and fail['counts']['fail']==1
            ids=collect(fail);assert len(ids)==1;incident=ids[0]
            assert collect(fail)==ids
            assert api('/api/v1/knowledge/sync',{})['documents']==0 and search()==[]
            record['checks'].append('별도 Linux 노드에 실제 SSH 공개 키 인증·sudo -n·OpenSCAP 실패 검사 → 중복 없는 Incident; RAG 제외')
            # 정상 키를 보존하고 잘못된 호스트 키로 신규 검사가 중단되는지 확인한다.
            run(['podman','exec',app,'cp','/app/private/known_hosts','/app/private/known_hosts.good'])
            run(['podman','exec',app,'ssh-keygen','-q','-t','ed25519','-N','','-f','/app/private/wrong_host'])
            bad=run(['podman','exec',app,'cat','/app/private/wrong_host.pub'])
            (tmp/'bad_hosts').write_text(target+' '+' '.join(bad.split()[:2])+'\n')
            run(['podman','cp',str(tmp/'bad_hosts'),app+':/app/private/known_hosts'])
            stopped=scan('failed');api('/api/security-inspection/scans/'+stopped['id']+'/collect',{},409)
            assert api('/api/incidents/'+incident)['status']=='open' and search()==[]
            run(['podman','exec',app,'cp','/app/private/known_hosts.good','/app/private/known_hosts'])
            record['checks'].append('SSH 호스트 키 불일치 시 검사·수집 중단; 기존 장애 미해결 유지')
            run(['podman','exec',target,'python3','-c',"from pathlib import Path;Path('/var/tmp/kiki-openscap-proof').write_text('reviewed local proof')"])
            passed=scan();assert passed['exitCode']==0 and passed['counts']['pass']==1;assert collect(passed)==ids
            assert api('/api/v1/knowledge/sync',{})['documents']==0 and search()==[]
            api('/api/security-inspection/knowledge',{'incident_id':incident,'scan_id':passed['id'],'resolution':'보안 기준 파일 누락을 확인해 격리 노드에 복원했습니다. 같은 OpenSCAP 프로파일로 재검사하여 기준 파일 존재와 pass를 확인했습니다.'})
            sync=api('/api/v1/knowledge/sync',{});assert sync['documents']==1 and sync['embedded']>0
            hits=search();assert hits and hits[0]['incident_id']==incident and search('unregistered-missing-node')==[]
            points=request(qb+'/collections/'+collection+'/points/count',qkey,{'exact':True},header='api-key')['result']['count'];assert points>0
            info=request(qb,qkey,header='api-key')
            record.update(qdrant_version=info['version'],embedding_model=MODEL,embedding_dimensions=384,vector_points=points,incident_id=incident,search_result=hits[0])
            record['checks'].append('같은 정책 SSH 재검사 pass → 확인 전 RAG 제외 → 엔지니어 검증 → 실제 384차원 임베딩·Qdrant 색인·한국어 검색·노드 필터')
            search_token=api('/api/tokens',{'label':'SSH OpenSCAP 로컬 검색','role':'knowledge-reader'},201)['token']
            (tmp/'search.token').write_text(search_token)
            run(['podman','cp',str(tmp/'search.token'),app+':/app/private/search.token'])
            code="import importlib.util,json;from pathlib import Path;s=importlib.util.spec_from_file_location('client','/app/integrations/terminal-lab/knowledge_client.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m);r=m.KnowledgeClient('http://127.0.0.1:8088',Path('/app/private/search.token').read_text()).search('보안 기준 파일 복원',host="+repr(target)+");assert r['hits'][0]['incident_id']=="+repr(incident)+";print('Python client passed')"
            run(['podman','exec',app,'python3','-c',code])
            node="import fs from 'node:fs';import assert from 'node:assert/strict';import {createKikiKnowledgeSearch} from '/app/integrations/terminal-lab/server/kiki-knowledge-search.js';const search=createKikiKnowledgeSearch({baseUrl:'http://127.0.0.1:8088',token:fs.readFileSync('/app/private/search.token','utf8')});const r=await search({query:'보안 기준 파일 복원',host:"+json.dumps(target)+"});assert.equal(r.hits[0].incident_id,"+json.dumps(incident)+");console.log('Node client passed')"
            run(['podman','exec',app,'node','--input-type=module','-e',node])
            request(base+'/api/nodes',search_token,expected=403)
            request(base+'/api/v1/knowledge/search','',{'query':'보안'},401)
            record['checks'].append('터미널랩 Python·Node.js 검색 클라이언트·검색 전용 토큰·비인증 거부')
            run(['podman','exec',target,'python3','-c',"from pathlib import Path;Path('/var/tmp/kiki-openscap-proof').unlink()"])
            regressed=scan();assert regressed['counts']['fail']==1;assert collect(regressed)==ids
            assert search()==[], '재실패한 지식이 동기화 전에 검색됨'
            stale_points=request(qb+'/collections/'+collection+'/points/count',qkey,{'exact':True},header='api-key')['result']['count'];assert stale_points==points
            deleted=api('/api/v1/knowledge/sync',{});assert deleted['deleted']>0
            assert request(qb+'/collections/'+collection+'/points/count',qkey,{'exact':True},header='api-key')['result']['count']==0
            record['checks'].append('SSH 재실패 수집 → 동기화 전 검색 즉시 차단 → 동기화 후 실제 Qdrant 벡터 삭제')
            sshlog=run(['podman','exec',target,'cat','/app/sshd.log'])
            assert 'Accepted publickey for scanner' in sshlog
            (out/'ssh-auth.log').write_text(sshlog,encoding='utf-8')
            record['passed']=True
    except Exception:
        for name,log in [(app,'/app/private/worker.log'),(app,'/app/private/server.log'),(target,'/app/sshd.log')]:
            try:(out/Path(log).name).write_text(run(['podman','exec',name,'cat',log]),encoding='utf-8')
            except Exception:pass
        try:(out/'embedding.log').write_text(run(['podman','logs',embedding]),encoding='utf-8')
        except Exception:pass
        raise
    finally:
        removed=True
        for name in names:
            try:run(['podman','rm','-f','--time','0',name])
            except Exception:removed=False
        cleanup.append('test containers removed' if removed else 'test container cleanup failed')
        if bridge:
            try:run(['wsl','-d',args.firewall_distro,'-u','root','--','timeout','10','firewall-cmd','--zone=trusted','--remove-source='+bridge]);cleanup.append('test subnet firewall allowance removed')
            except Exception:cleanup.append('test bridge firewall cleanup failed')
        for kind,name in [('volume',volume),('network',network)]:
            try:run(['podman',kind,'rm',name]);cleanup.append(kind+' removed')
            except Exception:cleanup.append(kind+' cleanup failed')
        record['cleanup']=cleanup
        if any('failed' in item for item in cleanup):record['passed']=False
        (out/'results.json').write_text(json.dumps(record,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(record,ensure_ascii=False))

if __name__=='__main__':main()
