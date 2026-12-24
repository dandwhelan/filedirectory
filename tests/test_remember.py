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

    def test_the_list_keeps_nothing_that_was_typed(self):
        trimmed = self.out["trimmed"]
        self.assertNotIn("Jane", json.dumps(trimmed))
        self.assertEqual(trimmed["find"], {"v": 1, "base": 0, "pos": 0, "ticks": [4], "relevant": {"777": ["2026-03-12T11:00:00Z", ""]}, "aside": {"12345": ["2026-03-12T10:00:00Z", ""]}, "stack": [{"place": "folder", "folder": 7}], "inv": {"view": "time", "q": ""}})
        self.assertEqual(trimmed["tool"]["stack"], [{"place": "toolkit", "folder": 0, "tk": {"tool": "prefetch", "mark": 12}}])
        self.assertIsNone(trimmed["none"])

    def test_clearing_takes_everything_and_settings_only_when_asked(self):
        kept = {"gone": True, "databases": ["trawl"], "session": ["other"]}
        self.assertEqual(self.out["wiped"]["false"], {**kept, "local": ["jeb-countries", "trawl-look", "trawl-shade", "trawl-tour-offered", "other"]})
        self.assertEqual(self.out["wiped"]["true"], {**kept, "local": ["other"]})
        self.assertTrue(self.out["wipedOff"])  # storage is off, so there was nothing

    def test_permission_is_only_asked_for_after_a_click(self):
        self.assertEqual(self.out["allowed"], {"open": True, "quiet": False, "askedQuietly": 0, "yes": True, "no": False})


class PageTest(unittest.TestCase):
    def test_page_loads_it_before_the_app(self):
        page = (DOCS / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="remember.css"', page)
        self.assertLess(page.index('src="remember.js"'), page.index('src="app.js"'))

    def test_every_setting_kept_is_one_that_can_be_cleared(self):
        known = set(re.findall(r'"([\w-]+)"', re.search(r"SETTINGS = \[(.*?)\]", (DOCS / "remember.js").read_text(encoding="utf-8"))[1]))
        used = set()
        for name in ("app.js", "explorer.js", "look.js", "toolkit.js"):
            script = (DOCS / name).read_text(encoding="utf-8")
            if "localStorage" in script:
                used |= set(re.findall(r'"((?:jeb|trawl)-(?:countries|tour-offered|look|shade))"', script))
                self.assertLessEqual(set(re.findall(r'localStorage\.setItem\("([^"]+)"', script)), known)
        self.assertEqual(used - {"trawl-look"}, known - {"trawl-look"})

    def test_only_pointers_go_into_the_database(self):
        script = (DOCS / "remember.js").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"s\.(?:put|add)\((.*?)\);", script),
                         ["{ tab: tab(), when: Date.now(), handles: list }", "entry"])
        # What the list on the start page keeps of each listing, and nothing else.
        entry = re.search(r"Remember\.recent\.put\(\{(.*?)\}\)", (DOCS / "app.js").read_text(encoding="utf-8"), re.S)[1]
        self.assertEqual(re.findall(r"(\w+): ", re.sub(r"\? .*", "", entry)), ["id", "when", "label", "made", "real", "used", "place", "handles"])

    def test_the_list_outlives_the_tab_and_says_so(self):
        page = (DOCS / "index.html").read_text(encoding="utf-8")
        script = (DOCS / "remember.js").read_text(encoding="utf-8")
        self.assertIn("WEEK = 7 * DAY, MOST = 10", script)
        self.assertIn("last ten things you opened", page)
        self.assertIn("for seven days", page)


if __name__ == "__main__":
    unittest.main()
