"""일회용 컨테이너 내부의 SSH 검사 대상 또는 통합 서버만 구성한다."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from setup_lab import XCCDF, OVAL, PROFILE

ROOT = Path('/app/private')

def target():
    os.umask(0o077)
    content = Path('/opt/kiki/scap')
    content.mkdir(parents=True, exist_ok=True)
    (content/'content.xml').write_text(XCCDF)
    (content/'checks.xml').write_text(OVAL)
    Path('/opt/kiki/openscap_scan.py').chmod(0o644)
    subprocess.run(['useradd','-m','-s','/bin/sh','scanner'],check=True)
    subprocess.run(['usermod','-p','*','scanner'],check=True)
    Path('/etc/sudoers.d/kiki-local-scan').write_text('scanner ALL=(root) NOPASSWD: /usr/bin/python3 /opt/kiki/openscap_scan.py\n')
    Path('/etc/sudoers.d/kiki-local-scan').chmod(0o440)
    home = Path('/home/scanner/.ssh');home.mkdir(mode=0o700)
    (home/'authorized_keys').write_text('restrict,command="/usr/bin/sudo -n /usr/bin/python3 /opt/kiki/openscap_scan.py" '+Path('/app/scanner.pub').read_text())
    (home/'authorized_keys').chmod(0o600)
    subprocess.run(['chown','-R','scanner:scanner',str(home)],check=True)
    subprocess.run(['ssh-keygen','-A'],check=True,stdout=subprocess.DEVNULL)
    Path('/run/sshd').mkdir(exist_ok=True)
    Path('/app/sshd_config').write_text('Port 22\nListenAddress 0.0.0.0\nHostKey /etc/ssh/ssh_host_ed25519_key\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nUsePAM no\nAllowUsers scanner\nAllowTcpForwarding no\nX11Forwarding no\nPermitTTY no\nLogLevel VERBOSE\n')
    subprocess.run(['/usr/sbin/sshd','-t','-f','/app/sshd_config'],check=True)
    subprocess.Popen(['/usr/sbin/sshd','-D','-e','-f','/app/sshd_config'],stdout=subprocess.DEVNULL,stderr=open('/app/sshd.log','w'))
    digest=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest()
    print(json.dumps({'contentDigest':digest(content/'content.xml'),'resourceDigests':{'checks.xml':digest(content/'checks.xml')},'oscapDigest':digest('/usr/bin/oscap')}))

def server():
    os.umask(0o077)
    ROOT.mkdir(mode=0o700,exist_ok=True);(ROOT/'data').mkdir(mode=0o700)
    config=json.loads((ROOT/'target.json').read_text())
    host=os.environ['KIKI_SSH_TARGET']
    config.update(nodeId=host,expectedHostname=host,transport='ssh',host=host,user='scanner',port=22,identityFile=str(ROOT/'scanner'),knownHostsFile=str(ROOT/'known_hosts'),useSudo=True,profile=PROFILE,contentPath='/opt/kiki/scap/content.xml',timeoutSeconds=60)
    (ROOT/'catalog.json').write_text(json.dumps({'targets':[config]}))
    (ROOT/'read').write_text(os.environ['KIKI_WORKER_READ']);(ROOT/'control').write_text(os.environ['KIKI_WORKER_CONTROL'])
    (ROOT/'data/state.json').write_text(json.dumps({'registered_nodes':[{'id':'node-ssh-local','host':host,'address':'','registered_at':'2026-11-04T00:00:00Z'}]}))
    env={k:v for k,v in os.environ.items() if not k.startswith('INCIDENT_')}
    env.update(SECURITY_WORKER_ROOT=str(ROOT/'worker'),SECURITY_WORKER_READ_TOKEN_FILE=str(ROOT/'read'),SECURITY_WORKER_CONTROL_TOKEN_FILE=str(ROOT/'control'),SECURITY_OPENSCAP_CATALOG_FILE=str(ROOT/'catalog.json'),SECURITY_WORKER_SCANNING_ENABLED='true',SECURITY_WORKER_EXECUTION_ENABLED='false',SECURITY_WORKER_PORT='8098')
    subprocess.Popen(['node','/app/integrations/security-worker/worker.mjs'],env=env,stdout=open(ROOT/'worker.log','w'),stderr=subprocess.STDOUT)
    env={k:v for k,v in os.environ.items() if not k.startswith('INCIDENT_')}
    for name in ['INCIDENT_API_TOKEN','INCIDENT_QDRANT_URL','INCIDENT_QDRANT_API_KEY','INCIDENT_QDRANT_COLLECTION','INCIDENT_EMBEDDING_URL','INCIDENT_EMBEDDING_API_KEY']:
        env[name]=os.environ[name]
    env.update(INCIDENT_DATA=str(ROOT/'data/state.json'),INCIDENT_ADDR='127.0.0.1:8088',INCIDENT_REGISTER_LOCAL_NODE='false',INCIDENT_SECURITY_WORKER_URL='http://127.0.0.1:8098',INCIDENT_SECURITY_WORKER_READ_TOKEN_FILE=str(ROOT/'read'),INCIDENT_SECURITY_WORKER_CONTROL_TOKEN_FILE=str(ROOT/'control'),INCIDENT_SECURITY_PATCH_EXECUTION_ENABLED='false',INCIDENT_AGENT_INTERVAL='24h',INCIDENT_AGENT_AI_INTERVAL='24h',INCIDENT_SERVICE_INTERVAL='24h',INCIDENT_SERVICE_RECOVERY_ENABLED='false',INCIDENT_SERVICE_RECOVERY_INTERVAL='24h',INCIDENT_KNOWLEDGE_NAMESPACE='openscap-ssh-local',INCIDENT_KNOWLEDGE_SYNC_INTERVAL='24h',INCIDENT_EMBEDDING_MODEL='sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2',INCIDENT_EMBEDDING_DIMENSIONS='384')
    Path('/app/incident-server').chmod(0o755)
    subprocess.Popen(['/app/incident-server'],cwd='/app',env=env,stdout=open(ROOT/'server.log','w'),stderr=subprocess.STDOUT)
    proxy="const h=require('node:http');h.createServer((q,s)=>{const p=h.request({host:'127.0.0.1',port:8088,path:q.url,method:q.method,headers:q.headers},r=>{s.writeHead(r.statusCode,r.headers);r.pipe(s)});p.on('error',()=>{s.writeHead(502);s.end()});q.pipe(p)}).listen(8089,'0.0.0.0')"
    subprocess.Popen(['node','-e',proxy],stdout=open(ROOT/'proxy.log','w'),stderr=subprocess.STDOUT)

if __name__=='__main__':
    {'target':target,'server':server}[sys.argv[1]]()
