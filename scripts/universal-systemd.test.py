"""Regression tests for diagnostic completeness; no real commands are executed."""
import base64
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

SOURCE = (Path(__file__).resolve().parents[1] / 'cmd/server/universal_systemd.py').read_text(encoding='utf-8')
STATUS = 'Id=regression.service\nLoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nFragmentPath=/usr/lib/systemd/system/regression.service\nExecMainCode=1\nExecMainStatus=1\nNRestarts=0\nConditionResult=yes\nAssertResult=yes\n'


class DiagnosticCompleteness(unittest.TestCase):
    def run_tool(self, result, operation='diagnostics'):
        calls = []
        def remote(args, **kwargs):
            calls.append(args[0])
            if args[0] == 'systemctl':
                return subprocess.CompletedProcess(args, 0, STATUS, '')
            self.assertEqual(args[0], 'journalctl')
            return result
        original_open = open
        def machine(name, *args, **kwargs):
            return io.StringIO('regression-machine') if str(name) == '/etc/machine-id' else original_open(name, *args, **kwargs)
        request = base64.b64encode(json.dumps({'operation': operation, 'unit': 'regression.service'}).encode()).decode()
        output = io.StringIO()
        with patch.object(sys, 'argv', ['regression', request]), patch('subprocess.run', remote), patch('builtins.open', machine), contextlib.redirect_stdout(output):
            exec(compile(SOURCE, 'fixed-systemd-tool', 'exec'), {'__name__': '__main__'})
        return json.loads(output.getvalue()), calls

    def test_unavailable_journal_never_becomes_no_signal(self):
        for stdout in ['', '{"MESSAGE":"failed"}\n']:
            with self.subTest(stdout=stdout):
                value, _ = self.run_tool(subprocess.CompletedProcess([], 1, stdout, 'Permission denied'))
                self.assertEqual(value['diagnostics_status'], 'failed')
                self.assertEqual(value['facts']['DiagnosticSignals'], 'unavailable')

    def test_invalid_and_partial_responses_are_incomplete(self):
        for text in ['not-json', '{"MESSAGE":"failed"}\nbroken\n', '[]', '{"MESSAGE":[1,2]}']:
            with self.subTest(text=text):
                value, _ = self.run_tool(subprocess.CompletedProcess([], 0, text, ''))
                self.assertEqual(value['diagnostics_status'], 'invalid')
                self.assertEqual(value['facts']['DiagnosticSignals'], 'unavailable')

    def test_success_exit_with_restricted_visibility_warning_is_incomplete(self):
        for stdout in ['', '{"MESSAGE":"failed"}\n']:
            with self.subTest(stdout=stdout):
                value, _ = self.run_tool(subprocess.CompletedProcess([], 0, stdout, 'Hint: not seeing messages from the system'))
                self.assertEqual(value['diagnostics_status'], 'incomplete')
                self.assertEqual(value['facts']['DiagnosticSignals'], 'unavailable')

    def test_oversized_response_is_incomplete(self):
        value, _ = self.run_tool(subprocess.CompletedProcess([], 0, 'x' * 65537, ''))
        self.assertEqual(value['diagnostics_status'], 'truncated')

    def test_successful_empty_query_is_explicitly_complete(self):
        value, _ = self.run_tool(subprocess.CompletedProcess([], 0, '', ''))
        self.assertEqual(value['diagnostics_status'], 'complete')
        self.assertEqual(value['facts']['DiagnosticSignals'], 'no_classified_signal')

    def test_successful_diagnostics_preserve_blocking_causes(self):
        value, _ = self.run_tool(subprocess.CompletedProcess([], 0, '{"MESSAGE":"Permission denied: configuration error"}\n', ''))
        self.assertEqual(value['diagnostics_status'], 'complete')
        self.assertIn('permission_denied', value['facts']['DiagnosticSignals'])
        self.assertIn('configuration_error', value['facts']['DiagnosticSignals'])

    def test_status_does_not_claim_journal_was_collected(self):
        value, calls = self.run_tool(None, operation='status')
        self.assertNotIn('diagnostics_status', value)
        self.assertEqual(calls, ['systemctl'])


if __name__ == '__main__':
    unittest.main()
