import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cmd/server"))
from target_probe import production_rows


class ValidationTest(unittest.TestCase):
    def test_only_verified_sources(self):
        scope = {"events": {"123": "42"}, "ids": ["a"*64]}
        rows = [
            {"_COMM": "pasta", "_PID": "42", "__REALTIME_TIMESTAMP": "123"},
            {"_COMM": "conmon", "CONTAINER_ID_FULL": "a"*64},
            {"_COMM": "pasta", "_PID": "43", "__REALTIME_TIMESTAMP": "123"},
            {"_COMM": "pasta", "_PID": "42", "__REALTIME_TIMESTAMP": "124"},
            {"_COMM": "conmon", "CONTAINER_ID_FULL": "a"*12},
            {"_COMM": "unknown", "CONTAINER_ID_FULL": "a"*64},
        ]
        raw = "\n".join(map(json.dumps, rows))
        self.assertEqual(production_rows(raw, None), raw)
        self.assertEqual(list(map(json.loads, production_rows(raw, scope).splitlines())), rows[2:])
        self.assertIsNone(production_rows(None, scope))
        self.assertIsNone(production_rows("{}\n"*2000, scope))


if __name__ == "__main__":
    unittest.main()
