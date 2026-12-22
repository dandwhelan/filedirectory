"""docs/patterns.js must match the Python rules."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class StaticPatternsTest(unittest.TestCase):
    def test_patterns_js_is_up_to_date(self):
        done = subprocess.run([sys.executable, str(ROOT / "tools" / "build_static.py"), "--check"],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
