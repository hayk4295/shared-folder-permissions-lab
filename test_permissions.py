import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parent


class PermissionTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)/"lab"
        result = subprocess.run([sys.executable, str(ROOT/"make_lab.py"),str(self.root)],
                                capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)
        self.policy = self.root/"policy.json"

    def cli(self):
        return subprocess.run([sys.executable,str(ROOT/"audit_permissions.py"),"--root",str(self.root),
                               "--policy",str(self.policy)],capture_output=True,text=True,timeout=10)

    def test_real_fixture_pass_and_ancestor_evidence(self):
        run = self.cli()
        self.assertEqual(run.returncode,0,run.stderr)
        data = json.loads(run.stdout)
        self.assertEqual(data["mismatches"],0)
        self.assertEqual(data["checks"][0]["permission_class"],"group")
        self.assertEqual(data["checks"][3]["blocked_ancestors"],["shared/team"])

    def test_real_group_mode_change_is_detected(self):
        file = self.root/"shared"/"team"/"note.txt"
        file.chmod(0o660)
        run = self.cli()
        self.assertEqual(run.returncode,1,run.stderr)
        self.assertTrue(json.loads(run.stdout)["checks"][1]["mode_allows"])
        self.assertEqual(file.stat().st_mode & 0o777,0o660)

    def test_symlink_is_rejected(self):
        original = self.root/"shared"/"team"/"note.txt"
        original.rename(original.with_suffix(".real"))
        original.symlink_to(original.with_suffix(".real"))
        run = self.cli()
        self.assertEqual(run.returncode,2)
        self.assertIn("Symlinks",run.stderr)

    def test_traversal_and_root_identity_rejected(self):
        original = self.policy.read_text()
        for bad in ("path","uid"):
            data = json.loads(original)
            if bad == "path":
                data["checks"][0]["path"] = "../other"
            else:
                data["identities"]["team"]["uid"] = 0
            self.policy.write_text(json.dumps(data))
            self.assertEqual(self.cli().returncode,2)
