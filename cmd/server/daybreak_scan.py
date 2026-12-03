import json,subprocess,os,stat
findings=[];checks=[]
def finding(code,severity,title,evidence,action):
 findings.append(dict(code=code,severity=severity,title=title,evidence=evidence[:1200],action=action))
def command(name,args,timeout=5):
 try:
  p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
  checks.append(dict(name=name,state='checked' if p.returncode in (0,100) else 'unknown'))
  return p.returncode,p.stdout[:16000]
 except Exception:
  checks.append(dict(name=name,state='unknown'));return -1,''
rc,out=command('SSH 유효 설정',['sudo','-n','sshd','-T'])
if rc==0:
 settings=dict(line.split(' ',1) for line in out.splitlines() if ' ' in line)
 if settings.get('permitrootlogin')=='yes':finding('ssh-root','high','SSH root 직접 로그인 허용','PermitRootLogin yes','일반 계정과 sudo를 검증한 후 root 직접 로그인 제한')
 if settings.get('passwordauthentication')=='yes':finding('ssh-password','medium','SSH 비밀번호 인증 사용','PasswordAuthentication yes','키 인증 전환 가능성과 계정 보호 정책 검토')
rc,out=command('관리자 계정',['getent','passwd'])
if rc==0:
 roots=[line.split(':')[0] for line in out.splitlines() if len(line.split(':'))>2 and line.split(':')[2]=='0']
 if roots!=['root']:finding('extra-root','high','UID 0 계정 확인 필요',', '.join(roots),'추가 관리자 계정의 필요성과 접근 권한 검토')
rc,out=command('sudo 권한',['sudo','-n','-l'])
if rc==0 and 'NOPASSWD: ALL' in out:finding('sudo-all','medium','접속 계정의 무제한 sudo 권한','NOPASSWD: ALL','자동화에 필요한 명령으로 권한 축소 가능성 검토')
rc,out=command('리스닝 포트',['ss','-lnt'])
if rc==0:
 risky=[]
 for line in out.splitlines()[1:]:
  parts=line.split()
  if len(parts)>3:
   address=parts[3]
   if address.startswith(('0.0.0.0:','[::]:','*:')) and address.rsplit(':',1)[-1] in ('2375','2376','3306','5432','6379','9200','27017'):
    risky.append(address)
 if risky:finding('sensitive-listener','high','민감 서비스의 전체 인터페이스 리스닝',', '.join(risky),'방화벽·보안그룹의 허용 대상을 확인하고 사설 접근 제한')
rc,out=command('방화벽',['sudo','-n','firewall-cmd','--state'])
if rc==0 and out.strip()!='running':finding('firewall','medium','호스트 방화벽 상태 확인 필요',out.strip(),'클라우드 보안그룹과 호스트 방화벽 정책 함께 확인')
elif rc!=0:
 rc,out=command('nftables 규칙',['sudo','-n','nft','list','ruleset'])
 if rc==0 and not out.strip():finding('firewall-empty','medium','호스트 방화벽 규칙 없음','nftables 규칙 없음; 외부 보안그룹은 검사하지 않음','클라우드 보안그룹 정책과 호스트 방화벽 필요성 검토')
checks.append(dict(name='설정 파일 권한',state='checked'))
for path in ['/etc/ssh/sshd_config','/etc/sudoers']:
 try:
  mode=stat.S_IMODE(os.stat(path).st_mode)
  if mode&0o002:finding('permissions-'+os.path.basename(path),'high','설정 파일에 전체 사용자 쓰기 권한',path+' '+oct(mode),'소유자와 권한을 정상 설정으로 복원')
 except OSError:checks.append(dict(name=path,state='unknown'))
rc,out=command('보안 업데이트 캐시',['sudo','-n','dnf','-q','--cacheonly','--security','check-update'],12)
if rc==100:finding('security-updates','medium','적용 가능한 보안 업데이트',out.strip()[:1200],'업데이트 영향 검토 후 유지보수 시간에 적용')
rc,out=command('컨테이너 목록',['sudo','-n','podman','ps','-q'],5)
if rc==0:
 ids=out.split()[:50]
 for cid in ids:
  rc,data=command('컨테이너 권한',['sudo','-n','podman','inspect','--format','{{json .HostConfig}}',cid])
  if rc!=0:continue
  try:
   c=json.loads(data)
   if c.get('Privileged'):finding('privileged-'+cid[:12],'high','특권 컨테이너',cid[:12]+' privileged=true','필요한 capability와 장치 권한만 허용하도록 검토')
   binds=c.get('Binds') or []
   risky=[v for v in binds if v.split(':')[0] in ('/','/etc','/var/run/docker.sock','/run/podman/podman.sock') and ':ro' not in v]
   if risky:finding('host-write-'+cid[:12],'high','컨테이너의 민감 호스트 경로 쓰기 접근',cid[:12]+' '+', '.join(risky),'읽기 전용 마운트 또는 제한된 경로로 변경 검토')
  except Exception:checks.append(dict(name='컨테이너 권한 해석',state='unknown'))
cve = collect_cves() if globals().get('DAYBREAK_CVE_ENABLED', False) else cve_unavailable('disabled', '설치 패키지 CVE 검사가 꺼져 있습니다.')
if globals().get('DAYBREAK_CVE_ENABLED', False):
 cve['db_update'] = db_update_status()
checks.append(dict(name='설치 패키지 CVE',state='checked' if cve['state']=='complete' else 'skipped' if cve['state']=='disabled' else 'unknown'))
print(json.dumps(dict(findings=findings[:100],checks=checks,cve_scan=cve)))
