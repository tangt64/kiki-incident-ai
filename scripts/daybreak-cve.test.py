"""고정 보고서·가짜 프로세스로 패키지 CVE 판정과 실패 경계를 검사한다."""
import copy,datetime,importlib.util,json,pathlib,subprocess,unittest
from unittest.mock import patch
from types import SimpleNamespace
ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('cve',ROOT/'cmd/server/daybreak_cve.py');cve=importlib.util.module_from_spec(spec);spec.loader.exec_module(cve)
NOW=datetime.datetime(2026,11,5,tzinfo=datetime.timezone.utc)
def version():return {'Version':'0.76.1','VulnerabilityDB':{'UpdatedAt':NOW.isoformat()}}
def report():return {'SchemaVersion':2,'Metadata':{'OS':{'Family':'rocky','Name':'9.6'}},'Results':[{'Class':'os-pkgs','Packages':[{'Name':'openssl-libs','Version':'3.2.2-6.el9'}],'Vulnerabilities':[{'VulnerabilityID':'CVE-2026-12345','PkgName':'openssl-libs','InstalledVersion':'3.2.2-6.el9','FixedVersion':'1:3.2.2-7.el9_6','Severity':'HIGH','Status':'fixed','DataSource':{'Name':'Rocky Linux'}}]}]}
class CVETests(unittest.TestCase):
 def test_versions_severity_and_vendor_source(self):
  r=cve.normalize_cves(report(),version(),NOW);v=r['vulnerabilities'][0];self.assertEqual(r['state'],'complete');self.assertEqual(r['package_count'],1);self.assertEqual(v['fixed_version'],'1:3.2.2-7.el9_6');self.assertEqual(v['source'],'Rocky Linux');self.assertEqual(r['by_severity']['HIGH'],1)
 def test_unfixed_is_visible_and_not_claimed_fixed(self):
  doc=report();doc['Results'][0]['Vulnerabilities'][0]['FixedVersion']='';v=cve.normalize_cves(doc,version(),NOW)['vulnerabilities'][0];self.assertFalse(v['fix_available']);self.assertEqual(v['fixed_version'],'')
  doc['Results'][0]['Vulnerabilities'][0]['FixedVersion']=None;self.assertEqual(cve.normalize_cves(doc,version(),NOW)['vulnerabilities'][0]['fixed_version'],'')
 def test_non_os_and_non_cve_do_not_become_cves(self):
  doc=report();doc['Results'].append({'Class':'lang-pkgs','Vulnerabilities':doc['Results'][0]['Vulnerabilities']});doc['Results'][0]['Vulnerabilities'][0]['VulnerabilityID']='RHSA-2026:123';self.assertEqual(cve.normalize_cves(doc,version(),NOW)['total'],0)
 def test_empty_inventory_is_not_healthy(self):
  doc=report();doc['Results'][0]['Packages']=[];self.assertEqual(cve.normalize_cves(doc,version(),NOW)['state'],'unsupported')
 def test_eol_preserves_findings_but_does_not_claim_complete(self):
  doc=report();doc['Metadata']['OS']['EOSL']=True;r=cve.normalize_cves(doc,version(),NOW);self.assertEqual(r['state'],'unsupported');self.assertEqual(r['total'],1)
 def test_missing_stale_and_future_database(self):
  for stamp in ['',(NOW-datetime.timedelta(hours=73)).isoformat(),(NOW+datetime.timedelta(hours=1)).isoformat()]:
   v=version();v['VulnerabilityDB']['UpdatedAt']=stamp;self.assertEqual(cve.normalize_cves(report(),v,NOW)['state'],'stale')
 def test_nanosecond_timestamp_is_compatible_with_python39(self):
  class StrictDatetime(datetime.datetime):
   @classmethod
   def fromisoformat(cls,value):
    self.assertNotIn('926777429',value)
    return super().fromisoformat(value)
  v=version();v['VulnerabilityDB']['UpdatedAt']='2026-11-04T23:00:54.926777429Z'
  with patch.object(cve.datetime,'datetime',StrictDatetime):self.assertEqual(cve.normalize_cves(report(),v,NOW)['state'],'complete')
 def test_duplicates_and_conflicting_evidence(self):
  doc=report();rows=doc['Results'][0]['Vulnerabilities'];rows.append(copy.deepcopy(rows[0]));self.assertEqual(cve.normalize_cves(doc,version(),NOW)['total'],1);rows[1]['FixedVersion']='conflict'
  with self.assertRaises(ValueError):cve.normalize_cves(doc,version(),NOW)
 def test_truncation_preserves_full_counts_and_risk_order(self):
  doc=report();template=doc['Results'][0]['Vulnerabilities'][0];doc['Results'][0]['Vulnerabilities']=[dict(template,VulnerabilityID='CVE-2026-'+str(10000+i),Severity='CRITICAL' if i==220 else 'LOW') for i in range(230)];r=cve.normalize_cves(doc,version(),NOW);self.assertEqual(r['total'],230);self.assertEqual(len(r['vulnerabilities']),200);self.assertTrue(r['truncated']);self.assertEqual(r['vulnerabilities'][0]['severity'],'CRITICAL')
 def test_unknown_severity_not_promoted(self):
  doc=report();doc['Results'][0]['Vulnerabilities'][0]['Severity']='UNTRUSTED';self.assertEqual(cve.normalize_cves(doc,version(),NOW)['vulnerabilities'][0]['severity'],'UNKNOWN')
 def test_missing_scanner_does_not_execute(self):
  with patch.object(cve.os.path,'isfile',return_value=False),patch.object(cve.subprocess,'run') as run:self.assertEqual(cve.collect_cves()['state'],'unavailable');run.assert_not_called()
 def test_fixed_command_offline_and_report_pipeline(self):
  calls=[]
  def run(args,**kwargs):
   calls.append(args);self.assertEqual(kwargs['cwd'],'/');self.assertNotIn('TRIVY_IGNORE_UNFIXED',kwargs['env'])
   if 'version' in args:
    v=version();v['VulnerabilityDB']['UpdatedAt']=datetime.datetime.now(datetime.timezone.utc).isoformat();return SimpleNamespace(stdout=json.dumps(v).encode())
   self.assertIn('--skip-db-update',args);self.assertIn('--offline-scan',args);self.assertIn('--list-all-pkgs',args);self.assertIn('--ignorefile',args);self.assertNotIn('--ignore-unfixed',args);self.assertEqual(args[-1],'/');pathlib.Path(args[args.index('--output')+1]).write_text(json.dumps(report()),encoding='utf-8');return SimpleNamespace(stdout=b'')
  with patch.object(cve.os.path,'isfile',return_value=True),patch.object(cve.os,'access',return_value=True),patch.object(cve.os,'geteuid',return_value=1000,create=True),patch.object(cve.subprocess,'run',side_effect=run):
   r=cve.collect_cves();self.assertEqual(r['state'],'complete');self.assertEqual(calls[0][:2],['/usr/bin/sudo','-n'])
 def test_timeout_does_not_report_zero_vulnerabilities_as_success(self):
  with patch.object(cve.os.path,'isfile',return_value=True),patch.object(cve.os,'access',return_value=True),patch.object(cve.os,'geteuid',return_value=0,create=True),patch.object(cve.subprocess,'run',side_effect=subprocess.TimeoutExpired('trivy',10)):self.assertEqual(cve.collect_cves()['state'],'error')
 def test_malformed_version_keeps_failure_inside_cve_result(self):
  with patch.object(cve.os.path,'isfile',return_value=True),patch.object(cve.os,'access',return_value=True),patch.object(cve.os,'geteuid',return_value=0,create=True),patch.object(cve.subprocess,'run',return_value=SimpleNamespace(stdout=b'[]')):self.assertEqual(cve.collect_cves()['state'],'error')
if __name__=='__main__':unittest.main()
