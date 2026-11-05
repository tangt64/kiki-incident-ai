"""일회용 로컬 컨테이너 전용: 실제 oscap → 작업기 → Go API 환경을 구성한다."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

ROOT = Path('/app/private')
PROFILE = 'xccdf_org.kiki_profile_local'
RULE = 'xccdf_org.kiki_rule_marker'
MARKER = '/var/tmp/kiki-openscap-proof'
XCCDF = '''<?xml version="1.0"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf_org.kiki_benchmark_local" resolved="false">
 <status date="2026-11-04">draft</status><title>Local OpenSCAP proof</title>
 <description>Disposable file-existence compliance test, not a production baseline.</description><version>1</version>
 <Profile id="xccdf_org.kiki_profile_local"><title>Local profile</title><select idref="xccdf_org.kiki_rule_marker" selected="true"/></Profile>
 <Rule id="xccdf_org.kiki_rule_marker" selected="true" severity="medium"><title>Required local marker</title>
 <description>Check a disposable local marker.</description><rationale>Provides a deterministic real OpenSCAP failure and recheck.</rationale>
 <fixtext>Review the lab marker and create it only inside this disposable container.</fixtext>
 <check system="http://oval.mitre.org/XMLSchema/oval-definitions-5"><check-content-ref href="checks.xml" name="oval:org.kiki:def:1"/></check></Rule>
</Benchmark>'''
OVAL = '''<?xml version="1.0"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:unix="http://oval.mitre.org/XMLSchema/oval-definitions-5#unix">
<generator><oval:product_name>KIKI local test</oval:product_name><oval:product_version>1</oval:product_version><oval:schema_version>5.11.1</oval:schema_version><oval:timestamp>2026-11-04T00:00:00</oval:timestamp></generator>
<definitions><definition id="oval:org.kiki:def:1" version="1" class="compliance"><metadata><title>Local marker exists</title><description>Disposable marker existence.</description></metadata><criteria><criterion test_ref="oval:org.kiki:tst:1" comment="marker exists"/></criteria></definition></definitions>
<tests><unix:file_test id="oval:org.kiki:tst:1" version="1" check="all" check_existence="all_exist" comment="marker exists"><unix:object object_ref="oval:org.kiki:obj:1"/></unix:file_test></tests>
<objects><unix:file_object id="oval:org.kiki:obj:1" version="1"><unix:filepath>/var/tmp/kiki-openscap-proof</unix:filepath></unix:file_object></objects>
</oval_definitions>'''

def setup():
    os.umask(0o077)
    Path('/app/incident-server').chmod(0o755)
    ROOT.mkdir(mode=0o700);(ROOT/'data').mkdir(mode=0o700)
    (ROOT/'content.xml').write_text(XCCDF);(ROOT/'checks.xml').write_text(OVAL)
    read, control, api = (secrets.token_hex(32) for _ in range(3))
    (ROOT/'read').write_text(read);(ROOT/'control').write_text(control)
    digest = lambda data: hashlib.sha256(data).hexdigest()
    catalog = {'targets':[{'nodeId':'scap-local-01','expectedHostname':'scap-local-01','transport':'local','profile':PROFILE,'contentPath':str(ROOT/'content.xml'),'contentDigest':digest(XCCDF.encode()),'resourceDigests':{'checks.xml':digest(OVAL.encode())},'oscapDigest':digest(Path('/usr/bin/oscap').read_bytes()),'timeoutSeconds':60}]}
    (ROOT/'catalog.json').write_text(json.dumps(catalog))
    (ROOT/'data/state.json').write_text(json.dumps({'registered_nodes':[{'id':'node-scap-local','host':'scap-local-01','address':'','registered_at':'2026-11-04T00:00:00Z'}]}))
    env = dict(os.environ)
    env.update(SECURITY_WORKER_ROOT=str(ROOT/'worker'),SECURITY_WORKER_READ_TOKEN_FILE=str(ROOT/'read'),SECURITY_WORKER_CONTROL_TOKEN_FILE=str(ROOT/'control'),SECURITY_OPENSCAP_CATALOG_FILE=str(ROOT/'catalog.json'),SECURITY_WORKER_SCANNING_ENABLED='true',SECURITY_WORKER_EXECUTION_ENABLED='false',SECURITY_WORKER_PORT='8098')
    subprocess.Popen(['node','/app/integrations/security-worker/worker.mjs'],env=env,stdout=open(ROOT/'worker.log','w'),stderr=subprocess.STDOUT)
    env={k:v for k,v in os.environ.items() if not k.startswith('INCIDENT_')}
    env.update(INCIDENT_API_TOKEN=api,INCIDENT_DATA=str(ROOT/'data/state.json'),INCIDENT_ADDR='127.0.0.1:8088',INCIDENT_REGISTER_LOCAL_NODE='false',INCIDENT_SECURITY_WORKER_URL='http://127.0.0.1:8098',INCIDENT_SECURITY_WORKER_READ_TOKEN_FILE=str(ROOT/'read'),INCIDENT_SECURITY_WORKER_CONTROL_TOKEN_FILE=str(ROOT/'control'),INCIDENT_SECURITY_PATCH_EXECUTION_ENABLED='false',INCIDENT_AGENT_INTERVAL='24h',INCIDENT_AGENT_AI_INTERVAL='24h',INCIDENT_SERVICE_INTERVAL='24h',INCIDENT_SERVICE_RECOVERY_ENABLED='false',INCIDENT_SERVICE_RECOVERY_INTERVAL='24h')
    subprocess.Popen(['/app/incident-server'],cwd='/app',env=env,stdout=open(ROOT/'server.log','w'),stderr=subprocess.STDOUT)
    proxy="""const http=require('node:http');http.createServer((req,res)=>{const p=http.request({host:'127.0.0.1',port:8088,path:req.url,method:req.method,headers:req.headers},r=>{res.writeHead(r.statusCode,r.headers);r.pipe(res)});p.on('error',()=>{res.writeHead(502);res.end('local test server not ready')});req.pipe(p)}).listen(8089,'0.0.0.0');"""
    subprocess.Popen(['node','-e',proxy],stdout=open(ROOT/'proxy.log','w'),stderr=subprocess.STDOUT)
    print(json.dumps({'api_token':api,'node_id':'scap-local-01','marker':MARKER}))

if __name__=='__main__':setup()
