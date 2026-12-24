"""What a person chooses in Investigate: dates to look at, findings marked relevant or not, and the
file a review is saved in. All names are made up."""
from __future__ import annotations

import csv
import functools
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.test_evidence import usn

ROOT = Path(__file__).resolve().parent.parent
JUNE = {"from": "2026-06-01", "to": "2026-06-30"}


def node(script: str, *args: str, given: str = "") -> object:
    done = subprocess.run(["node", str(ROOT / "tests" / script), str(ROOT), *args], input=given, capture_output=True, text=True, encoding="utf-8")
    if done.returncode == 3:
        raise unittest.SkipTest("Node is older than 20")
    if done.returncode:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout)


def reads(*calls):
    return node("explorer_reads.js", given=json.dumps(calls))


@functools.cache
def marked() -> dict:
    """Everything worker_choices.js does with three made-up findings: one in the chosen dates, two before them."""
    journal = b"".join([usn(200, 77, "2026-03-12 23:40:00", 0x80000102, "rclone.exe"), usn(201, 77, "2026-01-05 10:00:00", 0x80000102, "mimikatz.exe"),
                        usn(202, 77, "2026-01-06 10:00:00", 0x80000102, "psexec.exe")])
    with tempfile.TemporaryDirectory() as tmp:
        made, listing = Path(tmp) / "j", Path(tmp) / "l"
        made.write_bytes(journal)
        listing.write_text("C:\\Shared\\Plans\\notes.txt\nC:\\Shared\\Rota\\week.txt\n", encoding="utf-8")
        return node("worker_choices.js", f"{listing}=list.txt", f"{made}=C/$Extend/$J")


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class DateTests(unittest.TestCase):
    def place(self, dates, **finding):
        return reads(["placeOf", finding, dates])[0]

    def test_a_finding_stays_when_any_record_of_it_is_in_the_dates(self):
        old = {"when": "2015-02-03 09:15:20", "created": "2015-02-03 09:15:20", "born": "2020-02-04 08:00:00"}
        self.assertEqual(self.place(JUNE, **old), "left out")
        self.assertEqual(self.place(None, **old), old["when"])
        # It ran in June, so it is there, at the first time it did.
        said = [{"t": "2026-06-20 12:30:45"}, {"t": "2026-06-09 10:00:00"}, {"t": "2024-02-06 10:20:30"}]
        self.assertEqual(self.place(JUNE, **old, said=said), "2026-06-09 10:00:00")
        self.assertEqual(self.place(JUNE, **old, ran={"runs": ["2026-06-02 01:00:00"]}), "2026-06-02 01:00:00")
        self.assertEqual(self.place(JUNE, **old, log={"made": "", "gone": "2026-06-03 01:00:00", "events": []}), "2026-06-03 01:00:00")

    def test_whole_days_count(self):
        for when, there in (("2026-05-31 23:59:59", False), ("2026-06-01 00:00:00", True), ("2026-06-30 23:59:59", True), ("2026-07-01 00:00:00", False)):
            self.assertEqual(self.place(JUNE, when=when), when if there else "left out")

    def test_one_end_can_be_left_open(self):
        self.assertEqual(self.place({"from": "2026-06-01", "to": ""}, when="2031-01-01 00:00:00"), "2031-01-01 00:00:00")
        self.assertEqual(self.place({"from": "", "to": "2026-06-30"}, when="1999-01-01 00:00:00"), "1999-01-01 00:00:00")

    def test_what_went_on_through_the_dates_and_what_has_no_date_are_kept(self):
        self.assertEqual(self.place(JUNE, when="2026-08-01 00:00:00", first="2026-02-01 00:00:00"), "2026-06-01 00:00:00")
        self.assertIsNone(self.place(JUNE, when=""))


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class AnswerTests(unittest.TestCase):
    def test_every_account_is_named_with_its_own_count(self):
        said = [{"by": "UserAssist", "learn": "userassist", "who": "a.example", "t": "2024-02-06 10:20:30", "n": 0},
                {"by": "UserAssist", "learn": "userassist", "who": "b.example", "t": "2026-03-09 12:30:45", "n": 4},
                {"by": "UserAssist", "learn": "userassist", "who": "b.example", "t": "2026-03-09 12:30:45", "n": 4},  # the same profile twice
                {"by": "Amcache", "learn": "amcache", "who": "", "t": "2025-01-07 08:09:10"}]
        self.assertEqual(reads(["startedBy", said], ["runsBy", said]), [
            "UserAssist: b.example (4 times, last 9 Mar 2026 12:30:45); a.example (6 Feb 2024 10:20:30).", [["b.example", 4]]])
        self.assertEqual(reads(["startedBy", said[3:]]), [""])

    def test_a_download_is_matched_on_its_whole_name(self):
        for program, download, same in (
                ("advanced_ip_scanner.exe", "Advanced_Port_Scanner_1.2.345.exe", False),
                ("advanced_port_scanner.exe", "Advanced_Port_Scanner_1.2.345.exe", True),
                ("advanced_port_scanner_console.exe", "Advanced_Port_Scanner_1.2.345.exe", True),
                ("ScreenConnect.WindowsClient.exe", "ScreenConnect.ClientSetup.exe", True),
                ("rclone.exe", "rclone-v1.65.2-windows-amd64.zip", True),
                ("WinRAR.exe", "winrar-x64-624.exe", True),
                ("AnyDesk.exe", "AnyDesk (1).exe", True),
                ("setup.exe", "Setup.exe", False),  # a name that says nothing
                ("scanner.exe", "port_scanner.zip", False)):
            with self.subTest(program=program, download=download):
                self.assertEqual(reads(["alikeName", program, download]), [same])


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class MarkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.got = marked()

    def test_one_finding_is_set_aside_and_put_back(self):
        got = self.got
        self.assertEqual(len(got["keys"]), len(set(got["keys"])))
        (when, why), = got["aside"].values()
        self.assertRegex(when, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(why, "A <test> of ours")
        self.assertEqual(got["again"], got["aside"])
        self.assertEqual(got["back"], {})
        self.assertEqual(got["put"], got["aside"])  # after a refresh

    def test_the_report_lists_it_apart(self):
        before, after = self.got["plain"], self.got["report"]
        self.assertNotIn("Set aside", before)
        found, _, apart = after.partition("<h2>Set aside as not relevant</h2>")
        self.assertIn("1 finding was set aside by hand", found)
        self.assertNotIn("mimikatz.exe", found)
        self.assertIn("mimikatz.exe", apart)
        self.assertIn("A &lt;test&gt; of ours", apart)
        self.assertIn("rclone.exe", found)

    def test_the_report_keeps_to_the_dates_and_says_so(self):
        report = self.got["dated"]
        self.assertIn("Dates chosen: 12 March 2026 to 13 March 2026.", report)
        self.assertIn("1 of the 3 findings in this case has a record in those dates", report)
        self.assertIn("The other 2 are not in this report.", report)
        self.assertIn("rclone.exe", report)
        self.assertNotIn("psexec.exe", report)

    def test_the_download_has_every_finding_and_says_what_was_chosen(self):
        rows = {r["File"]: r for r in csv.DictReader(io.StringIO(self.got["csv"].lstrip("\ufeff")))}
        said = {name: (r["Marked"], r["Note"], r["In the chosen dates"]) for name, r in rows.items()}
        self.assertEqual(said, {"rclone.exe": ("", "", "Yes"), "mimikatz.exe": ("Not relevant", "A <test> of ours", "No"), "psexec.exe": ("", "", "No")})

    def test_a_relevant_finding_comes_first_whatever_its_dates(self):
        got = self.got
        self.assertEqual(([v[1] for v in got["relevant"]["relevant"].values()], got["relevant"]["aside"]), (["Run <after> the sign-in"], {}))
        first, _, rest = got["kept"].partition("<h2>In short</h2>")
        first = first.partition("<h2>Marked relevant</h2>")[2]
        self.assertIn("mimikatz.exe", first)
        self.assertIn("Run &lt;after&gt; the sign-in", first)
        self.assertIn("Outside the chosen dates", first)
        self.assertNotIn("mimikatz.exe", rest)  # the rest keeps to the dates
        self.assertIn("1 finding was marked relevant by hand", got["kept"])
        self.assertIn("The other 2 are not in this report, apart from those marked relevant.", got["kept"])
        self.assertNotIn("Marked relevant", got["plain"])
        rows = {r["File"]: (r["Marked"], r["Note"]) for r in csv.DictReader(io.StringIO(got["keptCsv"].lstrip("\ufeff")))}
        self.assertEqual(rows["mimikatz.exe"], ("Relevant", "Run <after> the sign-in"))


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class ReviewTests(unittest.TestCase):
    """The file Save review makes, and what Load review does with it."""

    @classmethod
    def setUpClass(cls):
        cls.got = marked()

    def test_everything_done_by_hand_comes_back(self):
        got = self.got
        self.assertEqual(got["after"], got["before"])
        self.assertTrue(got["before"]["ticks"] and got["before"]["checked"] and got["before"]["relevant"] and got["before"]["aside"])
        self.assertEqual(got["loaded"], {"relevant": 1, "aside": 1, "checked": 1, "ticked": len(got["before"]["ticks"]), "missing": 0, "custom": True,
                                         "dates": {"from": "2026-03-12", "to": ""}})

    def test_the_file_names_nothing_from_the_listing(self):
        saved = json.loads(self.got["saved"])
        self.assertEqual((saved["what"], saved["v"], saved["listing"]["name"]), ("Trawl review", 1, "A case"))
        self.assertEqual(list(saved["checked"]), ["rclone"])  # Trawl's own name for a kind of finding
        for name in ("mimikatz", "rclone.exe", "psexec", "Shared", "Rota"):
            self.assertNotIn(name.lower(), self.got["saved"].lower())

    def test_one_from_another_listing_is_only_put_on_when_asked(self):
        other = self.got["other"]
        self.assertEqual((other["other"], other["name"], other["files"], other["marks"], other["fits"]), (True, "Another", 9, 3, 2))
        self.assertEqual(self.got["untouched"], {"relevant": {}, "aside": {}})
        self.assertEqual((self.got["sure"]["relevant"], self.got["sure"]["aside"], self.got["sure"]["missing"]), (1, 1, 1))
        self.assertEqual(self.got["more"].get("other"), None)

    def test_the_later_mark_on_a_finding_stays(self):
        merged = self.got["merged"]
        self.assertEqual([v[1] for v in merged["relevant"].values()], ["Mine, later"])
        self.assertEqual([v[1] for v in merged["aside"].values()], ["Ours"])

    def test_a_file_that_is_not_a_review_is_refused_in_plain_words(self):
        *others, newer = self.got["bad"]
        self.assertEqual(set(others), {"That is not a saved review. Choose a file that Save review made."})
        self.assertIn("newer copy of Trawl", newer)

    def test_rubbish_in_a_review_is_left_out(self):
        clean = self.got["clean"]
        (note,), key = [v[1] for v in clean["relevant"].values()], self.got["relevant"]["relevant"]
        self.assertEqual((len(note), list(clean["relevant"])), (300, list(key)))
        self.assertEqual((clean["aside"], clean["checked"], clean["ticks"], self.got["rubbish"]["dates"]), ({}, {}, [], None))
        self.assertEqual(self.got["dates"], [None, None, {"from": "", "to": "2026-06-01"}])


if __name__ == "__main__":
    unittest.main()
