"""외부 실행 없이 XCCDF 결과의 보수적인 판정과 XML 경계를 검증한다."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('scanner', Path(__file__).resolve().parents[2] / 'integrations/security-worker/openscap_scan.py')
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)

def report(outcome='fail', profile='profile', extra=''):
    return (f'<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2"><Rule id="rule" severity="high"><title>검사 제목</title><fixtext>검토 후 조치</fixtext></Rule><TestResult><profile idref="{profile}"/><rule-result idref="rule"><result>{outcome}</result></rule-result>{extra}</TestResult></Benchmark>').encode()

class ParserTests(unittest.TestCase):
    def test_real_outcomes_and_detail(self):
        for outcome in ['pass', 'fail', 'error', 'unknown', 'notchecked', 'notapplicable', 'notselected']:
            row = scanner.parse_results(report(outcome), 'profile')[0]
            self.assertEqual(row['result'], outcome)
            self.assertEqual(row['title'], '검사 제목')
            self.assertEqual(row['recommendation'], '검토 후 조치')

    def test_fixed_is_not_verified_pass(self):
        for outcome in ['fixed', 'informational']:
            self.assertEqual(scanner.parse_results(report(outcome), 'profile')[0]['result'], 'unknown')

    def test_scope_duplicates_and_unknown_outcomes_rejected(self):
        cases = [report(profile='other'), report('success'), report(extra='<rule-result idref="rule"><result>pass</result></rule-result>'), b'<Benchmark/>']
        for data in cases:
            with self.assertRaises(ValueError):
                scanner.parse_results(data, 'profile')

    def test_dtd_and_entities_rejected(self):
        for data in [b'<!DOCTYPE x><x/>', b'<!ENTITY secret SYSTEM "file:///etc/passwd"><x/>']:
            with self.assertRaises(ValueError):
                scanner.xml_document(data)

if __name__ == '__main__':
    unittest.main()
