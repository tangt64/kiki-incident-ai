"""Exercise the shipped helper with fake Podman and HTTP; no hosts are modified."""
import json, pathlib, subprocess, tempfile, types, unittest
from unittest.mock import patch

SOURCE = pathlib.Path(__file__).resolve().parents[1] / 'cmd/server/monitoring_apply.py'

class HelperTest(unittest.TestCase):
    def run_helper(self, bootstrap=True, invalid=False, unmanaged=False, retirement_failure=False):
        self.calls = []
        with tempfile.TemporaryDirectory() as root:
            root = pathlib.Path(root)
            stage, previous = root / 'stage', root / 'previous'
            stage.mkdir(); previous.mkdir()
            (stage / 'monitoring.json').write_text('{"stack":"prometheus"}')
            for name in ['prometheus.yml', 'alerts.yml']:
                (stage / name).write_text('reviewed')
                (previous / name).write_text('original')
            containers = {'own-prom': {'com.docker.compose.project': 'kiki-observability', 'com.docker.compose.service': 'prometheus'}, 'own-loki': {'com.docker.compose.project': 'kiki-observability', 'com.docker.compose.service': 'loki'}}
            if bootstrap:
                containers['kiki-prometheus'] = {'kiki.managed': 'node-bootstrap'}
            if unmanaged:
                containers = {}
            def run(args, **kwargs):
                self.calls.append(args)
                rc, text = 0, ''
                if args[1] == 'inspect':
                    if args[2] in containers:
                        text = json.dumps([{'Config': {'Labels': containers[args[2]]}}])
                    else:
                        rc = 1
                elif args[1] == 'ps':
                    text = '\n'.join(containers)
                elif args[1] == 'exec' and invalid:
                    rc, text = 1, 'invalid configuration'
                elif args[1] == 'update' and retirement_failure:
                    rc, text = 1, 'cannot retire duplicate'
                return types.SimpleNamespace(returncode=rc, stdout=text, stderr=text if rc else '')
            class Response:
                status = 200
                def __enter__(self): return self
                def __exit__(self, *args): pass
            source = SOURCE.read_text(encoding='utf-8').replace('/opt/kiki-observability', stage.as_posix()).replace('/opt/kiki-node-bootstrap', previous.as_posix())
            with patch('subprocess.run', run), patch('urllib.request.urlopen', return_value=Response()):
                if invalid or unmanaged or retirement_failure:
                    with self.assertRaises(RuntimeError):
                        exec(compile(source, str(SOURCE), 'exec'), {})
                else:
                    exec(compile(source, str(SOURCE), 'exec'), {})
            if invalid or retirement_failure:
                self.assertEqual((previous / 'prometheus.yml').read_text(), 'original')
                self.assertEqual((previous / 'alerts.yml').read_text(), 'original')
            elif bootstrap:
                self.assertEqual((previous / 'alerts.yml').read_text(), 'reviewed')

    def test_bootstrap_reuse_preserves_other_stack(self):
        self.run_helper()
        self.assertIn(['podman', 'restart', 'kiki-prometheus'], self.calls)
        self.assertNotIn(['podman', 'stop', 'own-loki'], self.calls)
        update = ['podman', 'update', '--restart=no', 'own-prom']
        self.assertIn(update, self.calls)
        self.assertLess(self.calls.index(['podman', 'stop', 'own-prom']), self.calls.index(update))
        self.assertNotIn(['podman', 'update', '--restart=no', 'own-loki'], self.calls)
        self.assertNotIn(['podman', 'update', '--restart=no', 'kiki-prometheus'], self.calls)

    def test_invalid_managed_config_rolls_back(self):
        self.run_helper(invalid=True)

    def test_failed_duplicate_retirement_restores_reviewed_configuration(self):
        self.run_helper(retirement_failure=True)
        self.assertFalse(any(c[1] == 'compose' for c in self.calls))

    def test_existing_compose_restarts_to_load_config(self):
        self.run_helper(bootstrap=False)
        self.assertIn(['podman', 'restart', 'own-prom'], self.calls)

    def test_unmanaged_port_is_not_taken_over(self):
        self.run_helper(bootstrap=False, unmanaged=True)
        self.assertFalse(any(c[1] in ['stop', 'compose', 'restart'] for c in self.calls))

if __name__ == '__main__':
    unittest.main()
