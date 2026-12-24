"""What the website says while it reads: the bar moves."""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class ProgressTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "needs Node")
    def test_the_bar_keeps_moving_through_a_file_table(self):
        run = subprocess.run(["node", str(ROOT / "tests" / "worker_progress.js"), str(ROOT), "40000"],
                             capture_output=True, text=True, encoding="utf-8", timeout=120)
        if run.returncode == 3:
            self.skipTest("needs Node 20 or later")
        self.assertEqual(run.returncode, 0, run.stderr)
        out = json.loads(run.stdout)
        shares = [p["fraction"] for p in out["said"]]
        self.assertEqual(shares, sorted(shares), "the bar went backwards")
        self.assertLessEqual(shares[-1], 1)
        # Nothing is read while names are checked, so the bar once stood still there and said "0 files".
        checking = [p for p in out["said"] if p.get("what") == "Checking each name"]
        self.assertGreaterEqual(len(checking), 8)
        self.assertLess(max(b["fraction"] - a["fraction"] for a, b in zip(checking, checking[1:])), 0.15)
        files = [p["files"] for p in checking]
        self.assertEqual(files, sorted(set(files)), "the count of files did not rise")
        self.assertGreater(out["files"], files[-1])
        # Half a gigabyte to work in, and 400 bytes for each of 40,000 files.
        self.assertTrue(all(5.1e8 < p["needs"] < 5.3e8 for p in checking), checking[0]["needs"])



if __name__ == "__main__":
    unittest.main()
