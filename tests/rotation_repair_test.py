import importlib.util
import os
import pathlib
import tempfile
import unittest

path = pathlib.Path(__file__).resolve().parents[1] / "cmd/server/rotation_repair.py"
spec = importlib.util.spec_from_file_location("rotation", path)
rotation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rotation)


@unittest.skipUnless(getattr(os,"geteuid",lambda:-1)() == 0 and os.path.isfile(os.getenv("TEST_LOGROTATE", rotation.BINARY)), "격리된 Linux root 시험 환경 필요")
class Rotation(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = rotation.ROOT = pathlib.Path(folder.name)
        rotation.BINARY = os.getenv("TEST_LOGROTATE", rotation.BINARY)
        d = self.root / "logrotate.d"
        d.mkdir()
        (self.root / "logrotate.conf").write_text("include " + str(d) + "\n")
        self.a, self.b = d / "first", d / "second"
        self.text = str(self.root / "app.log") + " {\n daily\n missingok\n rotate 3\n}\n"
        self.a.write_text(self.text)
        self.b.write_text(self.text)

    def overlap(self):
        logs = ["/var/log/" + n for n in ("messages", "secure", "cron", "maillog", "spooler")]
        self.a.write_text("\n".join(sorted(logs)) + "\n{\n missingok\n sharedscripts\n postrotate\n  /bin/true\n endscript\n}\n")
        self.body = "{\n daily\n rotate 30\n dateext\n missingok\n notifempty\n compress\n create 0600 root root\n sharedscripts\n postrotate\n  /bin/true\n endscript\n}\n"
        self.b.write_text(" ".join(logs) + " /var/log/boot.log " + self.body)
        self.b.chmod(0o600)

    def test_keep_later(self):
        self.overlap()
        rotation.KEEP_LATER = True
        self.addCleanup(setattr, rotation, "KEEP_LATER", False)
        original = self.a.read_bytes()
        custom = self.b.read_bytes()
        preview = rotation.repair("")
        self.assertEqual(preview["keep"], str(self.b))
        self.assertIn("rotate 30", preview["retained"])
        result = rotation.repair(preview["digest"])
        self.assertEqual(result["state"], "verified")
        self.assertEqual(self.b.read_bytes(), custom)
        self.assertEqual(pathlib.Path(result["backup"]).read_bytes(), original)
        self.assertTrue(self.a.read_bytes().startswith(b"# Duplicate"))
        self.assertEqual(rotation.repair("")["state"], "clean")

    def test_partial(self):
        self.overlap()
        before = self.b.read_bytes()
        keep = self.a.read_bytes()
        p = rotation.repair("")
        self.assertEqual(p.get("remaining"), "/var/log/boot.log", p)
        self.assertEqual(len(p["log"].split(", ")), 5)
        self.assertEqual(self.b.read_bytes(), before)
        r = rotation.repair(p["digest"])
        self.assertEqual(r["state"], "verified")
        self.assertEqual(pathlib.Path(r["backup"]).read_bytes(), before)
        self.assertEqual(self.b.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.b.read_text(), "/var/log/boot.log " + self.body)
        self.assertEqual(self.a.read_bytes(), keep)

    def test_partial_rollback(self):
        self.overlap()
        before = self.b.read_bytes()
        p = rotation.repair("")
        original = rotation.verify
        self.addCleanup(setattr, rotation, "verify", original)
        rotation.verify = lambda conf: (1, "failure") if conf.parent == self.root and self.b.read_bytes() != before else original(conf)
        self.assertEqual(rotation.repair(p["digest"])["state"], "rolled_back")
        self.assertEqual(self.b.read_bytes(), before)

    def test_partial_drift(self):
        self.overlap()
        p = rotation.repair("")
        self.b.write_text(self.b.read_text().replace("30", "31"))
        self.assertEqual(rotation.repair(p["digest"])["state"], "changed")

    def test_single_overlap(self):
        self.a.write_text("/var/log/one {\n missingok\n}\n")
        self.b.write_text("/var/log/one /var/log/two {\n daily\n missingok\n}\n")
        self.assertEqual(rotation.repair("")["remaining"], "/var/log/two")

    def preview(self):
        p = rotation.repair("")
        self.assertEqual(p["state"], "preview")
        self.assertEqual(p["remove"], str(self.b))
        self.assertTrue(self.b.exists())
        return p["digest"]

    def test_apply(self):
        r = rotation.repair(self.preview())
        self.assertEqual(r["state"], "verified")
        self.assertEqual(pathlib.Path(r["backup"]).read_text(), self.text)
        self.assertEqual(rotation.repair("")["state"], "clean")

    def test_rollback(self):
        digest = self.preview()
        original = rotation.verify
        self.addCleanup(setattr, rotation, "verify", original)
        rotation.verify = lambda conf: original(conf) if self.b.exists() else (1, "failure")
        self.assertEqual(rotation.repair(digest)["state"], "rolled_back")
        self.assertEqual(self.b.read_text(), self.text)
        self.assertEqual(self.a.read_text(), self.text)

    def test_drift(self):
        digest = self.preview()
        self.b.write_text(self.text.replace("daily", "weekly"))
        self.assertEqual(rotation.repair(digest)["state"], "changed")
        self.assertEqual(rotation.repair("")["state"], "manual")

    def test_link(self):
        self.b.unlink()
        self.b.symlink_to(self.a)
        with self.assertRaises(ValueError):
            rotation.repair("")


if __name__ == "__main__":
    unittest.main()