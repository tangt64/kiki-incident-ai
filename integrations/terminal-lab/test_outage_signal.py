import unittest
from outage_signal import observation_signal
class SignalTests(unittest.TestCase):
 def fixture(self):return {'public_status':503,'probes':{'proxy':{'status':503}},'backend':{'status':'DOWN'}}
 def test_drift_reports_failure_without_granting_repair(self):
  v=observation_signal('unknown','deployment_changed',self.fixture())
  self.assertEqual(v,{'state':'failed','detail':'manual_intervention_required:deployment_changed'})
 def test_health(self):self.assertEqual(observation_signal('healthy','verified',{})['state'],'passed')
 def test_unconfirmed_error(self):self.assertEqual(observation_signal('unknown','connection_failed',{'public_status':503})['state'],'unknown')
 def test_maintenance(self):self.assertEqual(observation_signal('unknown','maintenance',self.fixture(),True)['state'],'unknown')
