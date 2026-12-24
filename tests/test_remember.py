"""Carrying on after a refresh: docs/remember.js, and how the page loads it."""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "Node is not installed")
class RememberTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        done = subprocess.run([NODE, str(ROOT / "tests" / "remember_node.js")], capture_output=True,
                              text=True, encoding="utf-8", timeout=60, check=True)
        cls.out = json.loads(done.stdout)

    def test_place_is_kept_and_forgotten(self):
        on = self.out["on"]
        self.assertTrue(on["wrote"])
        self.assertEqual(on["read"], {"v": 1, "label": "made"})
        self.assertEqual(on["left"], [])

    def test_storage_off_or_full_is_silent(self):
        for state in ("off", "full"):
            with self.subTest(state):
                got = self.out[state]
                self.assertFalse(got["wrote"])
                self.assertIsNone(got["read"])
                self.assertFalse(got["put"])
                self.assertIsNone(got["get"])

    def test_files_are_known_again_without_their_names(self):
        got = self.out["print"]
        self.assertTrue(got["order"] and got["size"] and got["when"] and got["name"])
        self.assertFalse(got["names"])
        self.assertEqual(got["untouched"], "b/two")

    def test_folder_handles_give_the_paths_a_drop_does(self):
        self.assertEqual(self.out["walked"], ["Case/sub/y", "Case/z.csv", "a.csv"])

    def test_permission_is_only_asked_for_after_a_click(self):
        self.assertEqual(self.out["allowed"], {"open": True, "quiet": False, "askedQuietly": 0, "yes": True, "no": False})


class PageTest(unittest.TestCase):
    def test_page_loads_it_before_the_app(self):
        page = (DOCS / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="remember.css"', page)
        self.assertLess(page.index('src="remember.js"'), page.index('src="app.js"'))

    def test_only_pointers_go_into_the_database(self):
        script = (DOCS / "remember.js").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"s\.(?:put|add)\((.*?)\);", script),
                         ["{ tab: tab(), when: Date.now(), handles: list }"])


if __name__ == "__main__":
    unittest.main()
