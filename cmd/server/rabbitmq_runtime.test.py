import copy,hashlib,importlib.util,json,os,subprocess,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('rabbitmq_runtime',Path(__file__).with_name('rabbitmq_runtime.py'))
mq=importlib.util.module_from_spec(spec);spec.loader.exec_module(mq)

def fixture():
 cfg=dict(runtime='native',tool_directory='/usr/sbin',broker_user='rabbitmq',broker_node='a@host',cluster_name='test',expected_version='4.2.9',expected_nodes=['a@host','b@host','c@host'],target_node='c@host')
 scope='broker-'+hashlib.sha256('\0'.join(('native','','','','test')).encode()).hexdigest()
 profile=dict(resource=dict(kind='rabbitmq-stream',name="q';halt().",namespace='/',scope=scope),rabbitmq=cfg)
 row=dict(role='replica',epoch=1,offset=9,committed_offset=9,first_offset=0,segments=1)
 snapshot=dict(uid=0,cluster_name='test',running_nodes=cfg['expected_nodes'],versions={n:'4.2.9' for n in cfg['expected_nodes']},alarms_clear=True,partitions_clear=True,members=['a@host','b@host'],rows=[dict(row,node='a@host',role='writer'),dict(row,node='b@host')],scope_id='scope',stream_id='generation')
 return profile,snapshot

class Tests(unittest.TestCase):
 def test_expression_values_are_integer_literals(self):
  p,s=fixture();expression=mq.addition_expression(p['resource'],"id');halt().",'c@host')
  self.assertNotIn('halt()',expression);self.assertIn('rabbit_stream_coordinator:add_replica(Q,N)',expression);self.assertIn('iolist_to_binary',expression)
 def test_complete_and_unknown_replica_evidence(self):
  p,s=fixture();self.assertTrue(mq.analysis(p,s)['ready'])
  for change in [lambda s:s['rows'][1].pop('epoch'),lambda s:s['rows'][1].update(node='a@host'),lambda s:s['rows'][1].update(role='writer')]:
   value=copy.deepcopy(s);change(value)
   with self.assertRaises(ValueError):mq.analysis(p,value)
  for change in [lambda s:s.update(alarms_clear=False),lambda s:s['versions'].update({'a@host':'4.2.8'}),lambda s:s['rows'][1].update(offset=8,committed_offset=8),lambda s:s['rows'][1].update(epoch=2)]:
   value=copy.deepcopy(s);change(value);self.assertFalse(mq.analysis(p,value)['ready'])
 def test_inspect_never_opens_recovery_journal(self):
  p,s=fixture()
  class Broker:
   def __init__(self,p):pass
   def inspect(self):return s
  with patch.object(mq,'trusted_directory',side_effect=AssertionError('journal write')),patch.object(mq.os,'geteuid',return_value=0):self.assertEqual(mq.run(dict(operation='inspect',profile=p),Broker),s)
 def test_durable_audit_duplicate_unknown_reapproval_and_finalize(self):
  p,s=fixture();calls=[]
  with tempfile.TemporaryDirectory() as folder,patch.object(mq,'JOURNAL_ROOT',folder),patch.object(mq,'trusted_directory'),patch.object(mq.os,'geteuid',return_value=0):
   class Broker:
    fail=False
    def __init__(self,p):pass
    def inspect(self):return s
    def command(self,*args,**kwargs):
     record=json.loads(next(Path(folder).glob('*.json')).read_text());assert record['state']=='started';calls.append(args)
     if self.fail:raise TimeoutError()
     return dict(node='a@host',result='ok',value=dict(acknowledged=True))
   request=dict(operation='recover',profile=p,action='add_replica',not_after=int(time.time())+40,scope_id='scope',stream_id='generation',grant_id='grant1',attempt_id='attempt1',members=s['members'])
   self.assertTrue(mq.run(request,Broker)['command_succeeded']);self.assertEqual(len(calls),1)
   with self.assertRaises(ValueError):mq.run(request,Broker)
   request['attempt_id']='attempt2'
   with self.assertRaises(ValueError):mq.run(request,Broker)
   request.update(grant_id='new-human-grant');Broker.fail=True
   with self.assertRaises(TimeoutError):mq.run(request,Broker)
   self.assertEqual(json.loads(next(Path(folder).glob('*.json')).read_text())['state'],'requires_review')
   request.update(grant_id='review-after-timeout',attempt_id='attempt3');Broker.fail=False;mq.run(request,Broker)
   s['members'].append('c@host');s['rows'].append(dict(s['rows'][1],node='c@host'))
   request['operation']='finalize';self.assertTrue(mq.run(request,Broker)['finalized']);self.assertEqual(len(calls),3)
   self.assertEqual(json.loads(next(Path(folder).glob('*.json')).read_text())['state'],'verified')
 def test_generation_change_and_expired_deadline_never_mutate(self):
  p,s=fixture()
  class Broker:
   def __init__(self,p):pass
   def inspect(self):return s
   def command(self,*a,**kw):raise AssertionError('must never mutate')
  with tempfile.TemporaryDirectory() as folder,patch.object(mq,'JOURNAL_ROOT',folder),patch.object(mq,'trusted_directory'),patch.object(mq.os,'geteuid',return_value=0):
   r=dict(operation='recover',profile=p,action='add_replica',not_after=int(time.time())+40,scope_id='different',stream_id='generation',grant_id='grant',attempt_id='attempt',members=s['members'])
   with self.assertRaises(ValueError):mq.run(r,Broker)
   r['scope_id']='scope';r['not_after']=int(time.time())-1
   with self.assertRaises(ValueError):mq.run(r,Broker)
   self.assertEqual(list(Path(folder).glob('*.json')),[])
 def test_docker_uses_local_daemon_and_no_shell(self):
  p,s=fixture();p['rabbitmq'].update(runtime='docker',container='broker',container_mode='rootful',container_owner='root',tool_directory='')
  p['resource']['scope']='broker-'+hashlib.sha256('\0'.join(('docker','broker','rootful','root','test')).encode()).hexdigest()
  captured=[]
  def run(argv,**kwargs):captured.append((argv,kwargs));return subprocess.CompletedProcess(argv,0,b'{}')
  with patch.dict(os.environ,{'DOCKER_HOST':'tcp://bad:2375','CONTAINER_HOST':'ssh://bad'}):mq.Broker(p,run).command('rabbitmqctl','cluster_status')
  argv,kwargs=captured[0];self.assertEqual(argv[:3],['/usr/bin/docker','--host','unix:///var/run/docker.sock']);self.assertEqual(kwargs['cwd'],'/');self.assertNotIn('shell',kwargs);self.assertNotIn('DOCKER_HOST',kwargs['env'])
 def test_rootless_podman_has_explicit_owner_runtime(self):
  p,s=fixture();p['rabbitmq'].update(runtime='podman',container='broker',container_mode='rootless',container_owner='alice',tool_directory='')
  p['resource']['scope']='broker-'+hashlib.sha256('\0'.join(('podman','broker','rootless','alice','test')).encode()).hexdigest()
  account=type('Account',(),dict(pw_uid=1001,pw_name='alice'))();captured=[]
  with patch.object(mq.pwd,'getpwnam',return_value=account):mq.Broker(p,lambda argv,**kw:(captured.append(argv) or subprocess.CompletedProcess(argv,0,b'{}'))).command('rabbitmqctl','cluster_status')
  self.assertEqual(captured[0][:4],['/usr/sbin/runuser','-u','alice','--']);self.assertIn('XDG_RUNTIME_DIR=/run/user/1001',captured[0]);self.assertIn('--remote=false',captured[0])

if __name__=='__main__':unittest.main()
