"""Fixed RabbitMQ 4.2 stream probes and one generation-bound replica addition.

No request-provided commands/Erlang expressions. Queue/node values become only
integer lists in fixed expressions. Read-only probes never open the journal.
"""
import base64
import datetime
import fcntl
import hashlib
import json
import os
import pathlib
import pwd
import re
import stat
import subprocess
import sys
import time
import unicodedata

FLAGS = '+S 1:1 +SDcpu 1 +SDio 1 +A 1'
NODE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}@[A-Za-z0-9][A-Za-z0-9_.-]{0,189}$')
USER = re.compile(r'^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$')
CONTAINER = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}$')
JOURNAL_ROOT = '/var/lib/kiki-incident-ai/rabbitmq-recovery'


def text(value, limit=255):
    return isinstance(value, str) and 0 < len(value.encode()) <= limit and not value.startswith('-') and value.strip() and all(unicodedata.category(c) != 'Cc' for c in value)


def policy(profile):
    resource, cfg = profile['resource'], profile['rabbitmq']
    if resource['kind'] != 'rabbitmq-stream' or not text(resource['name']) or not text(resource['namespace']):
        raise ValueError('invalid stream scope')
    nodes = cfg['expected_nodes']
    if (not isinstance(nodes, list) or not 3 <= len(nodes) <= 7 or len(set(nodes)) != len(nodes)
            or any(not isinstance(n, str) or not NODE.fullmatch(n) for n in nodes)
            or cfg['broker_node'] not in nodes or cfg['target_node'] not in nodes
            or not text(cfg['cluster_name']) or not re.fullmatch(r'4\.2\.[0-9]+', cfg['expected_version'])):
        raise ValueError('invalid broker policy')
    if cfg['runtime'] not in ('native', 'docker', 'podman') or not USER.fullmatch(cfg['broker_user']):
        raise ValueError('invalid runtime policy')
    directory = cfg.get('tool_directory', '')
    if directory and (not directory.startswith('/') or str(pathlib.PurePosixPath(directory)) != directory or not text(directory, 512)):
        raise ValueError('invalid tool directory')
    if cfg['runtime'] == 'native' and (not directory or cfg.get('container')):
        raise ValueError('invalid native runtime')
    mode, owner = cfg.get('container_mode', ''), cfg.get('container_owner', '')
    if cfg['runtime'] == 'native' and (mode or owner):
        raise ValueError('native broker cannot select container owner')
    if cfg['runtime'] != 'native' and (mode not in ('rootful', 'rootless') or not USER.fullmatch(owner)
            or mode == 'rootful' and owner != 'root' or mode == 'rootless' and (owner == 'root' or cfg['runtime'] != 'podman')):
        raise ValueError('container runtime owner mismatch')
    if cfg['runtime'] != 'native' and not CONTAINER.fullmatch(cfg.get('container', '')):
        raise ValueError('invalid container runtime')
    seed='\0'.join((cfg['runtime'],cfg.get('container',''),mode,owner,cfg['cluster_name']))
    if resource.get('scope') != 'broker-'+hashlib.sha256(seed.encode()).hexdigest():
        raise ValueError('broker context does not match resource scope')
    return resource, cfg


def binary(value):
    return 'list_to_binary([' + ','.join(str(b) for b in value.encode()) + '])'


def queue_lookup(resource):
    return 'rabbit_amqqueue:lookup(rabbit_misc:r(' + binary(resource['namespace']) + ',queue,' + binary(resource['name']) + '))'


def identity_expression(resource):
    return 'case ' + queue_lookup(resource) + ' of {ok,Q} -> #{stream_id => maps:get(name,amqqueue:get_type_state(Q))}; _ -> #{} end.'


def addition_expression(resource, stream_id, node):
    # Pass the already-resolved queue record to the same coordinator operation
    # used by rabbitmq-streams add_replica. It retains the approved internal ID
    # if a different queue is concurrently created under the same public name.
    target = 'list_to_existing_atom(binary_to_list(' + binary(node) + '))'
    return ('case ' + queue_lookup(resource) + ' of {ok,Q} -> '
        'case iolist_to_binary(maps:get(name,amqqueue:get_type_state(Q))) =:= ' + binary(stream_id) + ' of '
        'true -> N=' + target + ', case lists:member(N,rabbit_nodes:list_running()) of '
        'true -> case rabbit_stream_coordinator:add_replica(Q,N) of ok -> #{acknowledged => true}; _ -> #{acknowledged => false} end; '
        'false -> #{acknowledged => false} end; false -> #{acknowledged => false} end; _ -> #{acknowledged => false} end.')


class Broker:
    def __init__(self, profile, run=subprocess.run):
        self.resource, self.cfg = policy(profile)
        self.run = run

    def command(self, tool, command, args=(), timeout=4):
        cfg = self.cfg
        executable = str(pathlib.PurePosixPath(cfg['tool_directory']) / tool) if cfg.get('tool_directory') else tool
        argv = [executable, '-q', '-n', cfg['broker_node'], '--timeout', str(max(1, timeout - 1))]
        if cfg.get('long_names'):
            argv.append('--longnames')
        argv += [command, *args, '--formatter', 'json']
        if cfg['runtime'] == 'native':
            account = pwd.getpwnam(cfg['broker_user'])
            argv = ['/usr/sbin/runuser', '-u', cfg['broker_user'], '--', '/usr/bin/env',
                    'HOME=' + account.pw_dir, 'ERL_FLAGS=' + FLAGS, *argv]
        else:
            engine = ['/usr/bin/docker','--host','unix:///var/run/docker.sock'] if cfg['runtime']=='docker' else ['/usr/bin/podman','--remote=false']
            argv = [*engine, 'exec', '--user', cfg['broker_user'],
                    '--env', 'ERL_FLAGS=' + FLAGS, cfg['container'], *argv]
            if cfg.get('container_mode')=='rootless':
                owner=pwd.getpwnam(cfg['container_owner'])
                if owner.pw_uid==0:raise ValueError('rootless owner is root')
                argv=['/usr/sbin/runuser','-u',owner.pw_name,'--','/usr/bin/env','XDG_RUNTIME_DIR=/run/user/'+str(owner.pw_uid),*argv]
        environment=dict(os.environ)
        for key in ('CONTAINER_HOST','CONTAINER_CONNECTION','DOCKER_HOST','DOCKER_CONTEXT'):
            environment.pop(key,None)
        answer = self.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=timeout, check=False,env=environment,cwd="/")
        if answer.returncode or len(answer.stdout) > 1024 * 1024:
            raise ValueError('broker command failed or inventory exceeded limit')
        return json.loads(answer.stdout)

    def inspect(self):
        resource, cfg = self.resource, self.cfg
        initial_identity=self.command('rabbitmqctl','eval',(identity_expression(resource),))
        cluster = self.command('rabbitmqctl', 'cluster_status')
        inventory = self.command('rabbitmqctl', 'list_queues', ('--vhost', resource['namespace'], 'name', 'type', 'members'))
        if not isinstance(inventory, list) or len(inventory) > 2048:
            raise ValueError('invalid stream inventory')
        rows = [r for r in inventory if r.get('name') == resource['name']]
        if len(rows) != 1 or rows[0].get('type') != 'stream':
            raise ValueError('missing, duplicate or unsupported queue')
        states = self.command('rabbitmq-streams', 'stream_status', ('--vhost', resource['namespace'], resource['name']))
        identity = self.command('rabbitmqctl', 'eval', (identity_expression(resource),))
        if identity != initial_identity:raise ValueError('stream generation changed during inspection')
        if identity.get('node') != cfg['broker_node'] or identity.get('result') != 'ok':
            raise ValueError('unsupported stream generation protocol')
        stream_id = identity.get('value', {}).get('stream_id')
        if not text(stream_id, 2048):
            raise ValueError('missing stream generation')
        if not isinstance(cluster.get('alarms'), list) or not isinstance(cluster.get('partitions'), dict):
            raise ValueError('incomplete cluster health')
        versions = cluster.get('versions', {})
        snapshot = dict(checked_at=datetime.datetime.now(datetime.timezone.utc).isoformat(), uid=os.geteuid(),
            cluster_name=cluster.get('cluster_name'), running_nodes=cluster.get('running_nodes'),
            versions={n: versions.get(n, {}).get('rabbitmq_version') for n in cfg['expected_nodes']},
            alarms_clear=not cluster['alarms'], partitions_clear=not cluster['partitions'],
            queue_type=rows[0]['type'], members=rows[0].get('members'), rows=states, stream_id=stream_id)
        seed='\0'.join((str(snapshot['cluster_name']),resource['scope'], resource['namespace'], resource['name'], stream_id))
        snapshot['scope_id']='rabbitmq-stream-'+hashlib.sha256(seed.encode()).hexdigest()
        return snapshot


def analysis(profile, snapshot):
    _, cfg = policy(profile)
    members, rows = snapshot.get('members'), snapshot.get('rows')
    if snapshot.get('uid') != 0 or not isinstance(members, list) or not isinstance(rows, list) or not members or len(set(members)) != len(members):
        raise ValueError('incomplete runtime evidence')
    known = set(cfg['expected_nodes'])
    if not set(members) <= known or not isinstance(snapshot.get('running_nodes'), list):
        raise ValueError('unknown cluster membership')
    clear = (snapshot['cluster_name'] == cfg['cluster_name'] and set(snapshot['running_nodes']) == known
        and len(snapshot['running_nodes']) == len(known) and snapshot['alarms_clear'] is True and snapshot['partitions_clear'] is True
        and snapshot.get('versions') == {n: cfg['expected_version'] for n in cfg['expected_nodes']})
    if len(rows) != len(members) or len({r.get('node') for r in rows}) != len(rows) or {r.get('node') for r in rows} != set(members):
        raise ValueError('incomplete replica inventory')
    for row in rows:
        if row.get('role') not in ('writer', 'replica') or any(type(row.get(key)) is not int for key in ('epoch','offset','committed_offset','first_offset','segments')):
            raise ValueError('replica has no live counters')
        if row['epoch'] < 1 or row['offset'] < -1 or row['committed_offset'] < -1 or row['offset'] < row['committed_offset'] or row['segments'] < 1 or row['first_offset'] < 0:
            raise ValueError('invalid replica counters')
    writers = [r for r in rows if r['role'] == 'writer']
    if len(writers) != 1:
        raise ValueError('exactly one writer required')
    writer = writers[0]
    clear = clear and all(r['epoch'] == writer['epoch'] and r['offset'] >= writer['committed_offset'] for r in rows)
    missing = known - set(members)
    return dict(clear=clear, normal=clear and not missing, ready=clear and missing == {cfg['target_node']},
                writer=writer['node'], epoch=writer['epoch'], committed_offset=writer['committed_offset'])


def trusted_directory(value):
    p=pathlib.Path(value)
    p.mkdir(mode=0o700, exist_ok=True)
    s=p.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
        raise ValueError('untrusted recovery journal directory')


def load_record(file):
    try:
        fd=os.open(str(file), os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        s=os.fstat(stream.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_nlink != 1 or s.st_mode & 0o077 or s.st_size > 4096:
            raise ValueError('untrusted recovery journal')
        return json.load(stream)


def persist_record(file, value):
    temporary=str(file)+'.'+str(os.getpid())+'.tmp'
    fd=os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, separators=(',', ':'));stream.flush();os.fsync(stream.fileno())
        os.replace(temporary, file)
        parent=os.open(str(file.parent), os.O_RDONLY | os.O_DIRECTORY)
        try:os.fsync(parent)
        finally:os.close(parent)
    finally:
        try:os.unlink(temporary)
        except FileNotFoundError:pass


def run(request, broker_type=Broker):
    if os.geteuid() != 0:
        raise ValueError('root SSH or explicit existing sudo is required')
    profile=request['profile'];resource,cfg=policy(profile);broker=broker_type(profile)
    operation=request.get('operation')
    if operation == 'inspect':
        return broker.inspect()
    if operation not in ('recover', 'finalize') or request.get('action') != 'add_replica':
        raise ValueError('unsupported operation')
    now=time.time();deadline=request.get('not_after')
    if type(deadline) is not int or not now < deadline <= now+45:
        raise ValueError('execution deadline expired or unbounded')
    for key in ('scope_id','stream_id','grant_id','attempt_id'):
        if not text(request.get(key), 2048):raise ValueError('reviewed execution identity required')
    for value in ('/var/lib/kiki-incident-ai', JOURNAL_ROOT):trusted_directory(value)
    key=hashlib.sha256('\0'.join((cfg['cluster_name'],resource['scope'],resource['namespace'],resource['name'])).encode()).hexdigest()
    directory=pathlib.Path(JOURNAL_ROOT);journal=directory/(key+'.json')
    fd=os.open(str(directory/(key+'.lock')),os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'r+b') as lock:
        s=os.fstat(lock.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_nlink != 1 or s.st_mode & 0o077:raise ValueError('untrusted recovery lock')
        fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        snapshot=broker.inspect();state=analysis(profile,snapshot)
        if snapshot['scope_id'] != request['scope_id'] or snapshot['stream_id'] != request['stream_id'] or time.time() >= deadline:
            raise ValueError('stream generation or authorization changed')
        previous=load_record(journal)
        if operation == 'finalize':
            if not state['normal'] or not previous or any(previous.get(k) != request[k] for k in ('scope_id','grant_id','attempt_id')):
                raise ValueError('verification journal changed')
            previous['state']='verified';persist_record(journal,previous)
            return dict(finalized=True)
        if not state['ready'] or sorted(snapshot['members']) != sorted(request.get('members', [])):
            raise ValueError('fresh replica plan changed or unsafe')
        if previous and previous.get('scope_id') == request['scope_id'] and previous.get('target_node') == cfg['target_node']:
            if previous.get('attempt_id') == request['attempt_id'] or previous.get('state') != 'verified' and previous.get('grant_id') == request['grant_id']:
                raise ValueError('uncertain or duplicate action requires new human approval')
        record={k:request[k] for k in ('scope_id','grant_id','attempt_id')}
        record.update(state='started',target_node=cfg['target_node'],at=datetime.datetime.now(datetime.timezone.utc).isoformat())
        persist_record(journal,record)  # durable audit precedes the only mutation
        try:
            if time.time() >= deadline:raise ValueError('execution authorization expired')
            expression=addition_expression(resource,request['stream_id'],cfg['target_node'])
            answer=broker.command('rabbitmqctl','eval',(expression,),timeout=max(2,min(25,int(deadline-time.time()))))
            if answer.get('node') != cfg['broker_node'] or answer.get('result') != 'ok' or answer.get('value',{}).get('acknowledged') is not True:
                raise ValueError('replica command outcome is not acknowledged')
            record['state']='acknowledged';persist_record(journal,record)
            return dict(command_succeeded=True, action='add_replica', uid=0, scope_id=request['scope_id'], target_node=cfg['target_node'])
        except Exception:
            record['state']='requires_review';persist_record(journal,record)
            raise


if __name__ == '__main__':
    try:
        if len(sys.argv) != 2 or len(sys.argv[1]) > 65536:raise ValueError('bounded request required')
        request=json.loads(base64.b64decode(sys.argv[1],validate=True))
        print(json.dumps(run(request),separators=(',',':')))
    except Exception:
        print(json.dumps(dict(error='RabbitMQ evidence or approved action could not be verified')))
        sys.exit(1)
