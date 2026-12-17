import json
import runpy
import unittest
from pathlib import Path

clear=runpy.run_path(str(Path(__file__).resolve().parents[1]/"cmd/server/target_probe.py"))["user_journal_clear"]

class TestJournal(unittest.TestCase):
    def test_frames(self):
        messages=["[perf] slow-api {","requestId: '32f27db5-a3f8-483e-b16f-d49c21a63d15',","instance: 1,","role: 'primary',","method: 'GET',","path: '/api/test',","status: 200,","ms: 1100,","dbPool: { initialized: true, max: 20, total: 3, idle: 3, waiting: 0 }","}"]
        records=[dict(MESSAGE=m,_COMM="conmon",_PID="22",PRIORITY="3",__REALTIME_TIMESTAMP=str(j)) for j,m in enumerate(messages)]
        records.insert(2,dict(_PID="23",_COMM="conmon",PRIORITY="3",MESSAGE="2026-12-17 11:25:41.301 UTC [51] LOG:  checkpoint starting: time"))
        raw="\n".join(map(json.dumps,records))
        self.assertTrue(clear(raw))
        self.assertFalse(clear(raw.replace("200,","503,")))
        self.assertFalse(clear(raw.replace("checkpoint starting","checkpoint failed")))
        self.assertFalse(clear(raw.split("\n",1)[1]))
        self.assertFalse(clear(None))
        self.assertFalse(clear(raw+"\ninvalid"))
        self.assertFalse(clear(raw+"\n"+json.dumps(dict(_PID="42",_COMM="conmon",PRIORITY="3",MESSAGE="worker failed"))))
if __name__=="__main__":
    unittest.main()
