"""Investigate: the catalogue of artefacts, what a listing gives it, and the website's copy. All names are made up."""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from backend import artefacts, listings
from backend.db import get_db
from backend.readers import ListingError, read_listing
from tests.test_pii import _PiiTestBase

ROOT = Path(__file__).resolve().parent.parent
HEADER = ("EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,Extension,FileSize,"
          "IsDirectory,IsAds,Created0x10,Created0x30,LastModified0x10,LastRecordChange0x10,LastAccess0x10\n")
# folder, name, size, created, name written, last changed, last opened, still there
FILES = [
    ("Windows\\System32\\sru", "SRUDB.dat", 9000, "2019-12-07 09:00:00.1234567", "", "2024-03-14 02:10:00.1234567", "2024-03-14 02:10:00.1234567", True),
    ("Windows\\System32\\sru\\old", "SRUDB.dat", 9000, "2019-12-07 09:00:00.1234567", "", "2020-01-01 10:00:00.1234567", "", True),
    ("Windows\\Prefetch", "RCLONE.EXE-1A2B3C4D.pf", 21000, "2024-03-13 23:39:10.5550000", "", "2024-03-13 23:41:00.1230000", "", True),
    ("Windows\\Prefetch", "NOTEPAD.EXE-0A0B0C0D.pf", 9000, "2023-05-01 08:00:00.5550000", "", "2023-06-01 08:00:00.1230000", "", True),
    ("Users\\j.example\\AppData\\Local\\Temp", "ct.exe", 16000, "2024-03-12 18:56:00.1111111", "", "2024-03-12 18:57:30.1111111", "", True),
    ("Users\\j.example\\AppData\\Local\\Temp", "helper.dll", 210000, "2019-01-01 00:00:00.0000000", "2024-03-13 22:00:00.4440000", "2019-01-01 00:00:00.0000000", "", True),
    ("Users\\j.example\\AppData\\Local\\Google\\Chrome\\User Data\\Default", "Login Data", 40000, "2023-01-05 10:00:00.1000000", "", "2024-03-10 09:00:00.1000000", "2024-03-13 22:09:17.1000000", True),
    ("ProgramData\\tools", "rclone.exe", 5000000, "2024-03-13 23:30:00.2000000", "", "2024-03-13 23:30:05.2000000", "", False),
    ("Share\\HR", "payslip jan.pdf", 100, "2024-01-31 09:00:00.3000000", "", "2024-01-31 09:00:00.3000000", "2024-03-13 22:15:00.3000000", True),
    ("Share\\HR", "payslip feb.pdf", 100, "2024-02-29 09:00:00.3000000", "", "2024-02-29 09:00:00.3000000", "2024-03-01 08:00:00.3000000", True),
    ("Share", "notes.txt", 5, "2024-02-01 09:00:00.3000000", "", "2024-02-01 09:00:00.3000000", "2024-03-13 08:00:00.3000000", True),
    ("home\\sam", ".bash_history", 300, "2023-02-01 09:00:00.3000000", "", "2024-03-13 21:00:00.3000000", "", True),
]


def mft_csv() -> str:
    """An MFTECmd listing of FILES, with a row for every folder as a real one has."""
    lines, numbers = [], {"": 5}
    def folder(path: str) -> int:
        if path not in numbers:
            parent, _, name = path.rpartition("\\")
            up = folder(parent)
            numbers[path] = 100 + len(numbers)
            lines.append(f'{numbers[path]},1,True,{up},1,.{chr(92) + parent if parent else ""},{name},,0,True,False,'
                         "2019-12-07 09:00:00.1234567,,2019-12-07 09:00:00.1234567,2019-12-07 09:00:00.1234567,")
        return numbers[path]
    for i, (where, name, size, created, born, changed, opened, there) in enumerate(FILES):
        up = folder(where)
        ext = name[name.rindex("."):] if "." in name[1:] else ""
        lines.append(f"{900 + i},1,{there},{up},1,.\\{where},{name},{ext},{size},False,False,{created},{born},{changed},{changed},{opened}")
    return HEADER + "\n".join(lines) + "\n"


class CatalogueTests(unittest.TestCase):
    def test_every_rule_is_complete(self):
        questions = {q["id"] for q in artefacts.catalogue()["questions"]}
        ids = [r["id"] for r in artefacts.RULES]
        self.assertEqual(len(ids), len(set(ids)))
        for r in artefacts.catalogue()["rules"]:
            with self.subTest(r["id"]):
                self.assertIn(r["question"], questions)
                self.assertIn(r["weight"], (1, 2, 3))
                self.assertIn(r["clock"], ("created", "modified", "accessed", "born"))
                self.assertIn(r["system"], ("", "windows", "linux"))
                self.assertEqual(len(r["times"]), 2)
                for field in ("title", "shows", "cannot", "next"):
                    self.assertTrue(r[field].strip(), field)
        self.assertEqual(questions, {r["question"] for r in artefacts.RULES})

    def found(self, *files, size=5000):
        spotter = artefacts.Spotter()
        for folder, name in files:
            spotter.see(folder, name, size, "2024-03-13 10:00:00", "2024-03-13 09:00:00")
        return {(f["rule"], f["folder"], f["name"]) for f in spotter.findings()}

    def test_names_and_folders(self):
        got = self.found(("C:\\Windows\\System32\\sru", "srudb.DAT"), ("Windows\\System32\\sru\\old", "SRUDB.dat"),
                         ("D:\\anything", "RCLONE.EXE"), ("Windows\\Prefetch", "RCLONE.EXE-1A2B3C4D.pf"),
                         ("Share\\Prefetch", "RCLONE.EXE-1A2B3C4D.pf"), ("home\\sam", ".bash_history"),
                         ("Share\\HR", "payslip jan.pdf"), ("Share", "rclone notes.txt"))
        rules = {r for r, _, _ in got}
        self.assertIn(("srum", "C:\\Windows\\System32\\sru", "srudb.DAT"), got)  # any drive letter, any case
        self.assertNotIn("Windows\\System32\\sru\\old", {folder for r, folder, _ in got if r == "srum"})  # that folder only
        self.assertIn(("rclone", "D:\\anything", "RCLONE.EXE"), got)  # a name with no folder is found anywhere
        self.assertTrue({"pf-transfer", "prefetch", "sh-history"} <= rules)
        self.assertEqual({f for _, f, _ in got if f.startswith("Share")}, set())  # nothing from ordinary files

    def test_a_copy_of_a_drive_is_one_finding(self):
        """The files of another machine, kept in a folder here, are not this machine's own."""
        copy = "Users\\sam\\cases\\C\\Windows"
        got = self.found((copy + "\\System32\\config", "SYSTEM"), (copy + "\\Prefetch", "RCLONE.EXE-1A2B3C4D.pf"),
                         (copy + "\\System32\\winevt\\Logs", "Security.evtx"))
        self.assertEqual({r for r, _, _ in got}, {"drive-copy"})
        self.assertEqual(len(got), 1)  # one row for all of it
        # The machine's own, and Windows.old, are not a copy.
        own = self.found(("Windows\\System32\\config", "SYSTEM"), ("Windows.old\\Windows\\System32\\config", "SYSTEM"), ("Windows\\Prefetch", "RCLONE.EXE-1A2B3C4D.pf"))
        self.assertNotIn("drive-copy", {r for r, _, _ in own})
        self.assertIn("pf-transfer", {r for r, _, _ in own})

    def test_a_folder_named_like_a_drive_hides_nothing(self):
        """Only a copied registry file, event log or Prefetch file makes a folder a copy of a drive."""
        for folder in ("Users\\Public\\inetpub", "Users\\Public\\c\\windows", "Users\\Public\\Users\\x"):
            got = {r for r, _, _ in self.found((folder, "payload.exe"))}
            self.assertEqual(got, {r for r, _, _ in self.found(("Users\\Public\\stuff", "payload.exe"))}, folder)
            self.assertTrue(got, folder)
        spotter = artefacts.Spotter()
        spotter.see("Users\\Public\\inetpub", "anydesk.exe", 5000, "2024-03-13 10:00:00", "2024-03-13 09:00:00")
        spotter.see("Users\\sam\\kape\\C\\Users\\bob", "NTUSER.DAT", 5000, "2024-03-13 10:00:00", "2024-03-13 09:00:00")
        spotter.see("Users\\sam\\kape\\C\\inetpub", "anydesk.exe", 5000, "2024-03-13 10:00:00", "2024-03-13 09:00:00")
        calm = {f["folder"]: bool(artefacts.calm(f["rule"], f["folder"], f["files"], f["flags"])) for f in spotter.findings() if f["name"] == "anydesk.exe"}
        self.assertEqual(calm, {"Users\\Public\\inetpub": False, "Users\\sam\\kape\\C\\inetpub": True})

    def test_things_a_rule_does_not_mean(self):
        temp = "Users\\sam\\AppData\\Local\\Temp"
        # PowerShell writes a script of its own to test the policy each time it starts.
        self.assertEqual(self.found((temp, "__PSScriptPolicyTest_ab12cd34.ef5.ps1"), size=60), set())
        # The name by itself is easy to copy.
        self.assertTrue(self.found((temp, "__PSScriptPolicyTest_ab12cd34.ef5.ps1"), size=5000))
        self.assertTrue(self.found((temp, "__PSScriptPolicyTest_stage2.ps1"), size=60))
        self.assertTrue(self.found((temp, "run.ps1")))
        self.assertIn("tool-scan", {r for r, _, _ in self.found(("Users\\sam\\Downloads", "netscan64.exe"))})

    def test_what_looks_ordinary_is_kept_with_a_reason(self):
        self.assertIn("developer", artefacts.calm("portable-python", "Users\\sam\\code\\.venv\\Scripts", 1))
        self.assertIn("Ollama", artefacts.calm("ssh-private", "C:\\Users\\sam\\.ollama", 1))
        self.assertEqual(artefacts.calm("ssh-private", "Users\\sam\\.ssh", 1), "")
        for folder in ("Users\\sam\\AppData\\Roaming\\uv", "Users\\Public\\venv\\Scripts", "ProgramData\\x\\node_modules", "Users\\sam\\AppData\\Local\\Programs\\x"):
            for rule in ("portable-python", "backdated"):
                self.assertEqual(artefacts.calm(rule, folder, 1), "", folder)
        self.assertEqual(artefacts.calm("driver-abuse", "Program Files\\x", 1), "")
        self.assertIn("installed program", artefacts.calm("driver-abuse", "Program Files (x86)\\MSI Afterburner", 1))
        self.assertEqual(artefacts.calm("driver-abuse", "Users\\Public", 1), "")
        self.assertEqual(artefacts.calm("backdated", "ProgramData\\tools", 5), "")  # five are five findings
        self.assertIn("unpacking", artefacts.calm("backdated", "ProgramData\\tools", 6))
        rules = {r["id"] for r in artefacts.RULES}
        for c in artefacts.CALM:
            self.assertLessEqual(set(c["rules"]), rules)  # no reason for a rule that is not there

    def test_things_unpacked_together_are_one_finding(self):
        spotter = artefacts.Spotter()
        def see(folder, name):
            spotter.see(folder, name, 5000, "2019-01-01 00:00:00", "2019-01-01 00:00:00", born="2024-03-13 22:00:00", zero=True)
        for i in range(8):
            see(f"ProgramData\\Example Tool\\lib\\part{i}", f"piece{i}.dll")
        see("ProgramData", "alone.exe")
        # One that came to the same folder on another day is not one of them.
        spotter.see("ProgramData\\Example Tool", "later.exe", 5000, "2019-01-01 00:00:00", "2019-01-01 00:00:00", born="2024-03-15 22:00:00", zero=True)
        got = [f for f in spotter.findings() if f["rule"] == "backdated"]
        self.assertEqual(sorted((f["name"] if f["files"] == 1 else "", f["files"]) for f in got), [("", 8), ("alone.exe", 1), ("later.exe", 1)])
        together = next(f for f in got if f["files"] == 8)
        self.assertEqual({together["folder"] + "\\" + together["name"], *together["names"]}, {f"ProgramData\\Example Tool\\lib\\part{i}\\piece{i}.dll" for i in range(8)})

    def test_the_time_a_finding_sits_at(self):
        times = dict(created="2024-01-01 01:00:00", modified="2024-02-02 02:00:00", changed="2024-03-03 03:00:00", born="2024-04-04 04:00:00")
        self.assertEqual(artefacts.when({"clock": "created"}, **times), times["created"])
        self.assertEqual(artefacts.when({"clock": "modified"}, **times), times["modified"])
        self.assertEqual(artefacts.when({"clock": "accessed"}, accessed="2024-05-05 05:00:00", **times), "2024-05-05 05:00:00")
        self.assertEqual(artefacts.when({"clock": "accessed"}, **times), times["modified"])  # no last-opened time kept
        self.assertEqual(artefacts.when({"clock": "created"}, "", "", "", times["born"]), times["born"])


class ListingTests(_PiiTestBase):
    def setUp(self):
        super().setUp()
        self.src = Path(self._tmp.name) / "mft.csv"
        self.src.write_text(mft_csv(), encoding="utf-8")
        self.conn = get_db()
        self.addCleanup(self.conn.close)

    def tearDown(self):
        self.conn.close()
        super().tearDown()

    def load(self, **kw):
        lid = listings.import_listing(self.conn, self.src, "Made-up", **kw)["id"]
        return lid, listings.findings(self.conn, lid, {})

    def test_reader_gives_every_time_and_deleted_files_only_as_traces(self):
        rows = {e.name: e for e in read_listing(self.src, traces=True)[1] if e.name}
        self.assertEqual(len(rows), len({name for _, name, *_ in FILES}))
        dll, gone = rows["helper.dll"], rows["rclone.exe"]
        self.assertEqual((dll.created, dll.born, dll.zero, dll.gone), ("2019-01-01 00:00:00", "2024-03-13 22:00:00", True, False))
        self.assertEqual((rows["Login Data"].accessed, rows["ct.exe"].zero, gone.gone), ("2024-03-13 22:09:17", False, True))
        self.assertNotIn("rclone.exe", {e.name for e in read_listing(self.src)[1]})

    def test_findings(self):
        lid, got = self.load()
        by_rule = {}
        for f in got["findings"]:
            by_rule.setdefault(f["rule"], []).append(f)
        self.assertEqual((got["ready"], got["utc"], got["partial"], got["examined"], got["gone"]), (True, True, False, len(FILES), 1))
        self.assertEqual(len(listings.files(self.conn, lid, {})["files"]), len(FILES) - 1)  # the deleted file is not listed
        self.assertTrue({"srum", "prefetch", "pf-transfer", "finger-copy", "backdated", "browser-logins", "rclone", "sh-history"} <= set(by_rule))
        self.assertEqual([f["folder"] for f in by_rule["srum"]], ["Windows\\System32\\sru"])
        many = by_rule["prefetch"][0]  # one row stands for every Prefetch file
        self.assertEqual((len(by_rule["prefetch"]), many["files"], many["first"], many["when"]), (1, 2, "2023-06-01 08:00:00", "2024-03-13 23:41:00"))
        self.assertEqual((by_rule["rclone"][0]["gone"], by_rule["rclone"][0]["folder_seq"] >= 0), (1, True))
        late = by_rule["backdated"][0]  # it sits at the time its name was written, not the created time it shows
        self.assertEqual((late["name"], late["flags"], late["when"]), ("helper.dll", "bz", "2024-03-13 22:00:00"))
        self.assertEqual(by_rule["finger-copy"][0]["when"], "2024-03-12 18:56:00")  # when it arrived
        self.assertEqual(by_rule["browser-logins"][0]["when"], "2024-03-13 22:09:17")  # when it was last read
        self.assertEqual({f["folder"] for f in got["findings"] if f["folder"].startswith("Share")}, set())
        self.assertEqual(got["totals"]["prefetch"], 2)
        self.assertEqual(len(got["catalogue"]["rules"]), len(artefacts.RULES))

    def test_last_opened_counts_sensitive_files_and_filters_any(self):
        lid, got = self.load()
        opened = dict(got["opened"])
        self.assertEqual(opened.get("2024-03-01"), 1)  # payslip feb.pdf
        self.assertNotIn("2024-03-14", opened)  # SRUDB.dat matches no personal data rule
        names = lambda span: sorted(f["name"] for f in listings.files(self.conn, lid, {"opened": span})["files"])
        self.assertEqual(names("2024-03-13..2024-03-13"), ["Login Data", "notes.txt", "payslip jan.pdf"])
        self.assertEqual(names("2024-03-01..2024-03-12"), ["payslip feb.pdf"])
        self.assertEqual(len(names("")), len(FILES) - 1)

    def test_checks_are_kept_by_listing_name(self):
        lid, _ = self.load()
        self.assertEqual(list(listings.set_check(self.conn, lid, {"rule": "srum", "on": True})["checked"]), ["srum"])
        lid, got = self.load(replace=True)
        self.assertEqual(list(got["checked"]), ["srum"])
        self.assertEqual(listings.set_check(self.conn, lid, {"rule": "srum", "on": False})["checked"], {})
        with self.assertRaises(ListingError):
            listings.set_check(self.conn, lid, {"rule": "no-such-rule", "on": True})

    def test_a_marked_finding_is_kept_by_listing_name(self):
        lid, got = self.load()
        key = got["findings"][0]["key"]
        self.assertEqual((got["relevant"], got["aside"]), ({}, {}))
        self.assertEqual(len({f["key"] for f in got["findings"]}), len(got["findings"]))
        listings.set_mark(self.conn, lid, {"key": key, "as": "aside", "why": " Installed by IT "})
        lid, got = self.load(replace=True)
        self.assertEqual({k: v[1] for k, v in got["aside"].items()}, {str(key): "Installed by IT"})
        self.assertEqual(got["relevant"], {})
        got = listings.set_mark(self.conn, lid, {"key": key, "as": "relevant", "why": "Run at night"})  # one mark or none
        self.assertEqual(({k: v[1] for k, v in got["relevant"].items()}, got["aside"]), ({str(key): "Run at night"}, {}))
        self.assertEqual(listings.set_mark(self.conn, lid, {"key": str(key), "as": ""}), {"relevant": {}, "aside": {}})
        for bad in (12, "no", None, 2 ** 70, -1, float("inf")):
            with self.assertRaises(ListingError):
                listings.set_mark(self.conn, lid, {"key": bad, "as": "relevant"})

    def test_a_listing_from_before_investigate(self):
        lid, _ = self.load()
        self.conn.execute("DELETE FROM listing_forensics WHERE listing_id = ?", (lid,))
        self.assertFalse(listings.findings(self.conn, lid, {})["ready"])

    @unittest.skipUnless(shutil.which("node"), "needs Node")
    def test_website_finds_the_same(self):
        run = subprocess.run(["node", str(ROOT / "tests" / "worker_findings.js"), str(ROOT), str(self.src), "2024-03-13"],
                             capture_output=True, text=True, encoding="utf-8", timeout=120)
        if run.returncode == 3:
            self.skipTest("needs Node 20 or later")
        self.assertEqual(run.returncode, 0, run.stderr)
        theirs = json.loads(run.stdout)
        lid, ours = self.load()
        keys = [k for k in ours["findings"][0] if k != "id"]
        rows = lambda data: sorted([f[k] for k in keys] for f in data["findings"])
        self.assertEqual(rows(theirs), json.loads(json.dumps(rows(ours))))
        for key in ("ready", "utc", "partial", "examined", "gone", "totals", "days", "opened"):
            self.assertEqual(theirs[key], json.loads(json.dumps(ours[key])), key)
        self.assertEqual(theirs["catalogue"], len(ours["catalogue"]["rules"]))
        self.assertEqual(theirs["opened_files"], sorted(f["name"] for f in listings.files(self.conn, lid, {"opened": "2024-03-13..2024-03-13"})["files"]))
        self.assertEqual(theirs["checked"], [theirs["findings"][0]["rule"]])


if __name__ == "__main__":
    unittest.main()
