"""Gitea의 전체 브랜치·태그를 GitHub로 단방향 보관한다."""
import base64,json,os,socket,subprocess,tempfile,urllib.request

def git(directory,*args,env=None):
    print('Git 단계: '+args[0],flush=True)
    p=subprocess.run(['git',*args],cwd=directory,env=env,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=120)
    if p.returncode:raise RuntimeError('Git 작업 실패: '+args[0]+'\n'+p.stderr[-1500:])
    return p.stdout.strip()

def refs(directory,url,env=None):
    raw=git(directory,'ls-remote','--heads','--tags',url,env=env)
    return {line.split()[1]:line.split()[0] for line in raw.splitlines() if not line.split()[1].endswith('^{}')}

def sync(source,destination,source_env=None,destination_env=None):
    with tempfile.TemporaryDirectory(prefix='kiki-mirror-') as directory:
        git(directory,'init','--bare')
        git(directory,'fetch','--no-tags',source,'+refs/heads/*:refs/heads/*','+refs/tags/*:refs/tags/*',env=source_env)
        local={line.split()[1]:line.split()[0] for line in git(directory,'show-ref').splitlines()}
        if not {'refs/heads/main','refs/heads/v1'}.issubset(local):
            raise RuntimeError('필수 브랜치가 없습니다')
        git(directory,'fsck','--full')
        # fetch에서만 로컬 ref 갱신을 허용한다. 원격에는 force·prune를 사용하지 않는다.
        git(directory,'push','--atomic',destination,'refs/heads/*:refs/heads/*','refs/tags/*:refs/tags/*',env=destination_env)
        remote=refs(directory,destination,destination_env)
        if not all(remote.get(k)==v for k,v in local.items()):
            raise RuntimeError('복제 후 ref 불일치')
        return {'passed':True,'branches':sum(k.startswith('refs/heads/') for k in local),
                'tags':sum(k.startswith('refs/tags/') for k in local),'refs':local,
                'retained_destination_refs':sorted(set(remote)-set(local))}

def main():
    if os.environ.get('GITHUB_REPOSITORY')!='tangt64/kiki-incident-ai':
        raise RuntimeError('대상 저장소가 다릅니다')
    print('원본 DNS: '+str(sorted({item[4][0] for item in socket.getaddrinfo('git.vlab.dustbox.kr',443)})),flush=True)
    with urllib.request.urlopen('https://git.vlab.dustbox.kr/dustbox/kiki-incident-ai.git/info/refs?service=git-upload-pack',timeout=15) as probe:
        if 'application/x-git-upload-pack-advertisement' not in probe.headers.get('Content-Type',''):
            raise RuntimeError('원본 Git 프로토콜 응답이 아닙니다')
    token=os.environ['GH_TOKEN']
    request=urllib.request.Request('https://api.github.com/repos/tangt64/kiki-incident-ai',headers={
        'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','User-Agent':'KIKI-Git-Backup'})
    with urllib.request.urlopen(request,timeout=20) as response:
        if not json.load(response)['private']:
            raise RuntimeError('대상 저장소는 비공개여야 합니다')
    clean=dict(os.environ,GIT_TERMINAL_PROMPT='0',GCM_INTERACTIVE='never',GIT_CONFIG_COUNT='1',GIT_CONFIG_KEY_0='credential.helper',GIT_CONFIG_VALUE_0='')
    for name in ['GH_TOKEN','GITHUB_TOKEN']:clean.pop(name,None)
    auth=dict(clean,GIT_CONFIG_COUNT='2',GIT_CONFIG_KEY_1='http.https://github.com/.extraheader',
              GIT_CONFIG_VALUE_1='AUTHORIZATION: basic '+base64.b64encode(('x-access-token:'+token).encode()).decode())
    result=sync('https://git.vlab.dustbox.kr/dustbox/kiki-incident-ai.git','https://github.com/tangt64/kiki-incident-ai.git',clean,auth)
    print(json.dumps(result))

if __name__=='__main__':main()
