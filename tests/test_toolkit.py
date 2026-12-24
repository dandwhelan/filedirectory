"""The Toolkit: what docs/worker.js gives it for a made-up break-in. Everything here is made up."""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TYPES = {"text", "time", "size", "number", "path", "code"}


@unittest.skipUnless(shutil.which("node"), "needs Node")
class ToolkitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        run = subprocess.run(["node", str(ROOT / "tests" / "worker_toolkit.js"), str(ROOT), "webshell"],
                             capture_output=True, text=True, encoding="utf-8", timeout=120)
        if run.returncode == 3:
            raise unittest.SkipTest("needs Node 20 or later")
        if run.returncode:
            raise AssertionError(run.stderr)
        cls.got = json.loads(run.stdout)
        cls.tools = {t["id"]: t for t in cls.got["tools"]}

    def test_every_tool_says_what_it_has_or_why_not(self):
        self.assertTrue(self.got["ready"])
        for t in self.tools.values():
            with self.subTest(t["id"]):
                self.assertTrue(t["name"] and t["what"] and t["unit"] and t["group"])
                if t["n"]:
                    self.assertEqual(t["why"], "")
        for wanted in ("prefetch", "remembered", "journal", "signins", "logs", "browser", "network", "web", "starts", "collected"):
            self.assertGreater(self.tools[wanted]["n"], 0, wanted)

    def test_a_tool_is_a_table_with_as_many_rows_as_it_says(self):
        for name, view in self.got["views"].items():
            with self.subTest(name):
                self.assertEqual(view["total"], self.tools[name]["n"])
                self.assertEqual(len(view["rows"]), min(50, view["total"]))
                self.assertLessEqual({c["type"] for c in view["columns"]}, TYPES)
                self.assertTrue(all(len(r["cells"]) == len(view["columns"]) for r in view["rows"]))
                if view.get("when"):
                    self.assertEqual(sum(view["when"]["n"]) + view["when"]["before"] <= view["total"], True)
                    self.assertLessEqual(len(view["when"]["n"]), 400)

    def test_the_days_are_shared_by_every_tool(self):
        days = self.got["days"]
        self.assertEqual((days["step"], days["n"], days["from"] % 86400), (86400, 42, 0))
        for t in self.tools.values():
            if t["days"]:
                self.assertEqual(len(t["days"]["n"]), 42)
                self.assertLessEqual(sum(t["days"]["n"]) + t["days"]["before"] + t["days"]["after"], t["n"])

    def test_search_filter_dates_and_order(self):
        asked = self.got["asked"]
        kinds = next(f for f in self.got["views"]["browser"]["filters"] if f["id"] == "kind")["options"]
        self.assertEqual(asked["filtered"]["total"], kinds[0]["n"])  # clicking a choice gives as many as it said
        self.assertEqual({r["cells"][1].lower() for r in asked["searched"]["rows"]}, {"chisel.exe"})
        day = asked["day"]
        self.assertTrue(0 < day["total"] < self.tools["prefetch"]["n"])
        self.assertEqual(sum(day["when"]["n"]) + day["when"]["before"], self.tools["prefetch"]["n"])  # the strip still shows every day
        newest, oldest = self.got["views"]["journal"]["rows"], asked["up"]["rows"]
        self.assertGreater(newest[0]["t"], oldest[0]["t"])
        self.assertEqual([r["cells"] for r in asked["page"]["rows"]], [r["cells"] for r in newest[5:10]])

    def test_files_open(self):
        opened = self.got["opened"]
        self.assertGreater(len(opened), 8)
        for path, v in opened.items():
            with self.subTest(path):
                self.assertTrue(v["rows"] or v["branches"] or v["text"], v["notes"])
                self.assertLessEqual(set(v["columns"]), TYPES)
        self.assertIn("not in this collection", self.got["secret"])

    def test_web_shell_is_marked(self):
        web = self.got["views"]["web"]
        shells = [r for r in web["rows"] if "web shell" in r["cells"][1].lower()]
        self.assertEqual({r["mark"] for r in shells}, {"Look at this first"})
        self.assertTrue(all(r["open"].endswith(".log") for r in shells))


if __name__ == "__main__":
    unittest.main()
