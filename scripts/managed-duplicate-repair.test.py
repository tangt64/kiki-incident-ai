"""Execute the autonomous helper against a simulated Podman runtime."""
import copy, json, pathlib, sys, tempfile, types, unittest
from unittest.mock import patch

SOURCE = pathlib.Path(__file__).resolve().parents[1] / 'cmd/server/managed_duplicate_repair.py'

class DuplicateRepairTest(unittest.TestCase):
    def exercise(self, mode, owned=True, replacement=True, restarts=20, ready=True, progressing=True):
        self.calls = []
        def container(labels, running=True, count=0):
            return {'Config': {'Labels': labels}, 'State': {'Running': running}, 'RestartCount': count, 'HostConfig': {'RestartPolicy': {'Name': 'unless-stopped'}}}
        containers = {
            'own-prom': container({'com.docker.compose.project': 'kiki-observability' if owned else 'other', 'com.docker.compose.service': 'prometheus'}, count=restarts),
            'kiki-prometheus': container({'kiki.managed': 'node-bootstrap'}, running=replacement),
            'unrelated': container({'com.docker.compose.project': 'other'}, count=1000),
        }
        def run(args, **kwargs):
            self.calls.append(args)
            if args[1] == 'ps': text = '\n'.join(containers)
            elif args[1] == 'inspect':
                if args[2] == 'own-prom' and progressing and containers['own-prom']['State']['Running']:
                    containers['own-prom']['RestartCount'] += 1
                text = json.dumps([copy.deepcopy(containers[args[2]])])
            elif args[1] == 'stop': containers[args[-1]]['State']['Running'] = False; text = ''
            elif args[1] == 'update': containers[args[-1]]['HostConfig']['RestartPolicy']['Name'] = 'no'; text = ''
            else: raise AssertionError(args)
            return types.SimpleNamespace(returncode=0, stdout=text, stderr='')
        class Response:
            status = 200 if ready else 503
            def __enter__(self): return self
            def __exit__(self, *args): pass
        with tempfile.TemporaryDirectory() as root:
            source = SOURCE.read_text(encoding='utf-8').replace('/opt/kiki-observability/recovery-records', pathlib.Path(root).as_posix())
            with patch('subprocess.run', run), patch('urllib.request.urlopen', return_value=Response()), patch('time.sleep'), patch.object(sys, 'argv', ['helper', mode]):
                if owned and restarts >= 10 and (not replacement or not ready):
                    with self.assertRaises(RuntimeError): exec(compile(source, str(SOURCE), 'exec'), {})
                else:
                    exec(compile(source, str(SOURCE), 'exec'), {})
        self.assertTrue(containers['unrelated']['State']['Running'])
        self.assertTrue(containers['kiki-prometheus']['State']['Running'] == replacement)
        return containers

    def test_check_is_read_only(self):
        self.exercise('check')
        self.assertFalse(any(c[1] in ['stop', 'update'] for c in self.calls))

    def test_execute_retires_only_owned_duplicate_and_preserves_replacement(self):
        containers = self.exercise('execute')
        self.assertFalse(containers['own-prom']['State']['Running'])
        self.assertEqual(containers['own-prom']['HostConfig']['RestartPolicy']['Name'], 'no')

    def test_unmanaged_and_low_restart_counts_are_not_candidates(self):
        for kwargs in [{'owned': False}, {'restarts': 1}, {'progressing': False}]:
            self.exercise('check', **kwargs)
            self.assertFalse(any(c[1] in ['stop', 'update'] for c in self.calls))

    def test_missing_or_unready_replacement_blocks_every_change(self):
        for kwargs in [{'replacement': False}, {'ready': False}]:
            self.exercise('execute', **kwargs)
            self.assertFalse(any(c[1] in ['stop', 'update'] for c in self.calls))

if __name__ == '__main__': unittest.main()
