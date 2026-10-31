"""Read-only identity/tools/capability probe and sudo authorization query.

The recovery plan is ONLY an argument to sudo -l; it must never be executed.
No subprocess output (including sudo policy contents) crosses the SSH boundary.
"""
import base64
import json
import os
import pwd
import shlex
import shutil
import subprocess
import sys

IDENTITY = """import json,os,pwd,shutil
cap=0
with open('/proc/self/status') as f:
 for line in f:
  if line.startswith('CapEff:'): cap=int(line.split()[1],16)
print(json.dumps(dict(user=pwd.getpwuid(os.geteuid()).pw_name,uid=os.geteuid(),podman=bool(shutil.which('podman')),mount=bool(shutil.which('mount')),mount_nfs=bool(shutil.which('mount.nfs')),mount_capability=bool(cap & (1<<21)))))
"""


def inspect(request, run=subprocess.run):
    result = {'ssh_user': pwd.getpwuid(os.geteuid()).pw_name, 'ssh_uid': os.geteuid(),
              'sudo_plan': 'skipped', 'effective': None}
    try:
        command = [sys.executable, '-c', IDENTITY]
        if request.get('elevate'):
            command = ['sudo', '-n', '-H', '-u', 'root', '--'] + command
        probe = run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, timeout=4, check=False)
        if probe.returncode == 0 and len(probe.stdout) < 2048:
            result['effective'] = json.loads(probe.stdout)
    except Exception:
        pass
    if request.get('elevate') and request.get('plan'):
        try:
            args = shlex.split(request['plan'])
            # Only the two fixed Python plan builders are accepted, never a shell.
            if len(args) != 4 or args[:2] != ['python3', '-c']:
                raise ValueError('invalid plan')
            query = run(['sudo', '-n', '-l', '-u', 'root', '--'] + args,
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL, timeout=4, check=False)
            result['sudo_plan'] = 'passed' if query.returncode == 0 else 'failed'
        except Exception:
            result['sudo_plan'] = 'unknown'
    return result


if __name__ == '__main__':
    request = json.loads(base64.b64decode(sys.argv[1], validate=True))
    print(json.dumps(inspect(request), separators=(',', ':')))
