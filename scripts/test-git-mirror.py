"""실제 임시 Git 저장소로 복제·장애·복구 경계를 검사한다."""
from pathlib import Path
import importlib.util,os,subprocess,tempfile,json
spec=importlib.util.spec_from_file_location('mirror',Path(__file__).with_name('sync-gitea-to-github.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
env=dict(os.environ,GIT_AUTHOR_NAME='검증',GIT_AUTHOR_EMAIL='test@example.test',GIT_COMMITTER_NAME='검증',GIT_COMMITTER_EMAIL='test@example.test')
def git(p,*a):return m.git(p,*a,env=env)
with tempfile.TemporaryDirectory(prefix='kiki-mirror-test-') as directory:
    base=Path(directory);source=base/'source';target=base/'target.git';source.mkdir();target.mkdir()
    git(source,'init','-b','main');(source/'README.md').write_text('검증 원본\n',encoding='utf-8')
    git(source,'add','.');git(source,'commit','-m','검증');git(source,'branch','v1');git(source,'tag','-a','v1.0.0','-m','검증 태그');git(target,'init','--bare')
    first=m.sync(str(source),str(target));assert first['branches']==2 and first['tags']==1
    git(source,'branch','v2');git(source,'tag','v2.0.0');second=m.sync(str(source),str(target));assert second['branches']==3 and second['tags']==2
    before=m.refs(base,str(target))
    try:m.sync(str(base/'missing'),str(target));raise AssertionError('원본 장애를 거부해야 합니다')
    except RuntimeError:pass
    assert m.refs(base,str(target))==before
    # 원본을 이용하지 않고 대상만으로 복원한다.
    restored=base/'restored.git';git(base,'clone','--mirror',str(target),str(restored));git(restored,'fsck','--full')
    assert m.refs(base,str(restored))==before
    assert git(restored,'show','main:README.md')=='검증 원본'
    # GitHub 쪽에 독자 변경이 생기면 덮어쓰지 않는다.
    work=base/'independent';git(base,'clone','--branch','main',str(target),str(work));(work/'extra').write_text('보존')
    git(work,'add','.');git(work,'commit','-m','대상 독자 변경');git(work,'push','origin','main')
    protected=m.refs(base,str(target));(source/'source-only').write_text('원본 새 변경');git(source,'add','.');git(source,'commit','-m','원본 새 변경')
    try:m.sync(str(source),str(target));raise AssertionError('분기 이력 덮어쓰기를 거부해야 합니다')
    except RuntimeError:pass
    assert m.refs(base,str(target))==protected
    print(json.dumps({'passed':True,'checks':['전체 브랜치·태그 복제','새 버전 ref 복제','원본 장애 시 기존 복제본 보존','대상만으로 복구·fsck','대상 독자 변경 강제 덮어쓰기 거부']}))
