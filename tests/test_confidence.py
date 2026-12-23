"""How sure a match is, the confidence bar, and the website's copy of both. All names are made up."""
from __future__ import annotations

import csv
import io
import json
import shutil
import subprocess
import unittest
from pathlib import Path

from backend import confidence, db, listings, pii
from backend.db import get_db
from backend.readers import ListingError
from tests.test_pii import _PiiTestBase

ROOT = Path(__file__).resolve().parent.parent
# path -> (where, what, type, agreement, alone), or None for a file that matches nothing
FILES = {
    "Example Ltd\\Shared\\AB123456C.pdf": (2, 3, 1, 0, 0),                    # an ID number
    "Example Ltd\\Shared\\P45.pdf": (2, 2, 1, 0, 1),                          # a code with a digit in it, and nothing else
    "Example Ltd\\Payslips\\payslip Jane Example.pdf": (2, 1, 1, 1, 0),       # the folder and a person's name agree
    "Example Ltd\\Shared\\Jane Example.docx": (2, 1, 1, 0, 0),                # a detector never counts as alone
    "Example Ltd\\Shared\\id passport.pdf": (2, 1, 1, 0, 0),
    "Example Ltd\\Shared\\bank.xlsx": (2, 0, 1, 0, 1),                        # one short word
    "Example Ltd\\Shared\\old bank.xlsx": (2, 0, 1, 0, 0),
    "Example Ltd\\Shared\\passport.zip": (2, 1, 0, 0, 1),                     # not a type records are kept in
    "Example Ltd\\Payslips\\March 2024.pdf": (1, 1, 1, 0, 1),                 # the folder the file is in
    "Example Ltd\\Payslips\\2024\\March.pdf": (0, 1, 1, 0, 1),                # a folder further up, still called nothing but Payslips
    "Example Ltd\\Shared\\Jane Example\\scan0001.pdf": (1, 1, 1, 0, 0),
    "Example Ltd\\Shared\\Jane Example\\Old\\scan0002.pdf": (0, 1, 1, 0, 0),
    "Example Ltd\\HR\\rota.pdf": (1, 0, 1, 0, 1),
    "Example Ltd\\HR lunch\\menu.pdf": (1, 0, 1, 0, 0),
    "Example Ltd\\HR\\Old\\2015\\Misc\\logo.png": (0, 0, 1, 0, 1),
    "Example Ltd\\Shared\\notes.txt": None,
    "Example Ltd\\Shared\\setup.exe": None,
}
POINTS = {path: min(sum(why), 6) for path, why in FILES.items() if why}


class PointsTests(unittest.TestCase):
    def test_points_and_levels(self):
        self.assertEqual([confidence.level(p) for p in range(7)], [1, 1, 1, 2, 2, 3, 3])
        self.assertEqual(confidence.unpack(confidence.pack(2, 3, True, False)), (2, 3, 1, 0, 0))
        self.assertEqual(confidence.unpack(confidence.pack(1, 0, False, True, True)), (1, 0, 0, 1, 1))
        self.assertEqual(confidence.points(confidence.pack(2, 3, True, True, True)), confidence.MOST)  # never more than the most
        self.assertEqual(confidence.words(4), "Fair, 4 of 6")
        self.assertEqual([confidence.bar(v) for v in (None, "", "0", "3", "6", "7", "-1", "x")], [0, 0, 0, 3, 6, 0, 0, 0])

    def test_how_specific_a_term_is(self):
        for term, points in (("bank statement", 2), ("p45", 2), ("v5c", 2), ("passport", 1), ("payslip", 1), ("bank", 0), ("cv", 0)):
            self.assertEqual(pii.keyword_weight(term), points, term)

    def test_a_rule_reports_its_most_specific_term(self):
        rules = [{"label": "Made up", "category": "Other", "severity": "high", "score": 30, "region": "",
                  "keywords": ["bank", "bank statement", "statement"]}]
        self.assertEqual(pii.Matcher(rules).find("Old bank statement 2020"), {0: "bank statement"})
        self.assertEqual(pii.Matcher(rules).find("statement from the bank"), {0: "statement"})  # a long word beats a short one
        self.assertEqual(pii.Matcher(rules).find("bank"), {0: "bank"})

    def test_detectors_named_here_exist(self):
        from backend.names import DETECTORS, FOLDER_DETECTORS
        self.assertLessEqual(set(confidence.DETECTOR_POINTS), {d[0] for d in (*DETECTORS, *FOLDER_DETECTORS)})
        self.assertLessEqual(set(confidence.FITTING_KINDS), set(pii.FILE_KINDS))

    def test_each_answer(self):
        classifier = listings.Classifier(pii.default_patterns(), ["GB"])
        for path, why in FILES.items():
            folder, _, name = path.rpartition("\\")
            found = classifier.classify(folder, name)
            with self.subTest(path):
                if why is None:
                    self.assertEqual(found[6:], (0, 0))
                else:
                    self.assertEqual(confidence.unpack(found[7]), why)
                    self.assertEqual(found[6], min(sum(why), confidence.MOST) + 1)


class BarTests(_PiiTestBase):
    def setUp(self):
        super().setUp()
        self.src = Path(self._tmp.name) / "paths.txt"
        self.src.write_text("\n".join(FILES) + "\n", encoding="utf-8")
        self.conn = get_db()
        self.addCleanup(self.conn.close)
        self.lid = listings.import_listing(self.conn, self.src, "Made-up")["id"]

    def tearDown(self):
        self.conn.close()
        super().tearDown()

    def files(self, **params):
        return {f"{f['folder']}\\{f['name']}": f for f in listings.files(self.conn, self.lid, {k: str(v) for k, v in params.items()})["files"]}

    def counts(self, **params):
        return listings.folders(self.conn, self.lid, {"parent": "0", **{k: str(v) for k, v in params.items()}})["folder"]["counts"]

    def test_files_carry_their_points(self):
        got = self.files()
        for path, why in FILES.items():
            with self.subTest(path):
                self.assertEqual(got[path]["confidence"], POINTS.get(path))
                self.assertEqual(got[path]["why"], list(why) if why else None)
                self.assertIsNone(got[path]["below"])

    def test_what_is_there(self):
        sure = listings.confidence_of(self.conn, self.lid, {})
        self.assertEqual((sure["ready"], sure["bar"]), (True, 0))
        self.assertEqual(sure["points"], [sum(1 for p in POINTS.values() if p == n) for n in range(7)])
        self.assertEqual(listings.confidence_of(self.conn, self.lid, {"confidence": "4"})["bar"], 4)

    def test_the_bar_counts_weak_matches_as_no_match(self):
        before = self.counts()
        for bar in range(1, 7):
            under = {path for path, p in POINTS.items() if p < bar}
            got, counts = self.files(confidence=bar), self.counts(confidence=bar)
            with self.subTest(bar):
                self.assertEqual(sum(counts), sum(before))
                self.assertEqual(sum(counts[:3]), len(POINTS) - len(under))
                self.assertEqual(counts[3], before[3] + len(under))
                self.assertEqual({path for path, f in got.items() if f["below"]}, under)
                for path in under:
                    f = got[path]
                    self.assertEqual((f["severity"], f["rule"], f["category"], f["evidence"], f["term"], f["also"]), (0, "", "", "", "", ""))
                    self.assertGreater(f["below"]["severity"], 0)
                    self.assertTrue(f["below"]["rule"] and f["below"]["term"])
                    self.assertEqual(f["confidence"], POINTS[path])  # it still says how sure the match was
                # Every way of asking gives the same files.
                self.assertEqual(set(self.files(confidence=bar, level="under")), under)
                cells = listings.cells(self.conn, self.lid, {"confidence": str(bar)})
                self.assertEqual(sum(c[3] for c in cells["cells"] if c[1] > 0), len(POINTS) - len(under))
                self.assertEqual(sum(c[2] for c in cells["likely"]), len(POINTS) - len(under))
                rules = listings.summary(self.conn, self.lid, {"confidence": str(bar)})["rules"]
                self.assertEqual(sum(r["files"] for r in rules if r["severity"] > 0), len(POINTS) - len(under))
                high = sum(f["files"] for f in listings.hot_folders(self.conn, self.lid, {"confidence": str(bar), "severity": "3"})["folders"])
                self.assertEqual(high, counts[0])

    def test_filter_by_how_sure(self):
        for level, wanted in (("3", (5, 6)), ("2", (3, 4)), ("1", (0, 1, 2))):
            self.assertEqual(set(self.files(level=level)), {path for path, p in POINTS.items() if p in wanted}, level)
            # The level is of the match itself, whatever the bar counts.
            self.assertEqual(set(self.files(level=level, confidence=6)), set(self.files(level=level)), level)
        self.assertEqual(self.files(level="under"), {})
        with self.assertRaises(ListingError):
            self.files(level="9")

    def test_downloads_follow_the_bar(self):
        def rows(**params):
            text = b"".join(listings.export_csv(self.conn, self.lid, {"kind": "files", **params})).decode("utf-8-sig")
            return {f"{row['Folder']}\\{row['File']}": row for row in csv.DictReader(io.StringIO(text))}
        bank, ni = "Example Ltd\\Shared\\bank.xlsx", "Example Ltd\\Shared\\AB123456C.pdf"
        self.assertEqual((rows()[bank]["Sensitivity"], rows()[bank]["Confidence"]), ("Medium", "Fair, 4 of 6"))
        self.assertEqual(rows()["Example Ltd\\Shared\\notes.txt"]["Confidence"], "")
        left_out = rows(confidence="5")
        self.assertEqual((left_out[bank]["Sensitivity"], left_out[bank]["Likely data type"], left_out[bank]["Confidence"]),
                         ("No match", "", "Fair, 4 of 6 (not counted)"))
        self.assertEqual((left_out[ni]["Sensitivity"], left_out[ni]["Confidence"]), ("High", "Strong, 6 of 6"))
        folders = b"".join(listings.export_csv(self.conn, self.lid, {"kind": "folders", "confidence": "6"})).decode("utf-8-sig")
        self.assertNotIn("Bank and card records", folders)
        self.assertIn("NI number in file name (1)", folders)

    def test_offline_copy_keeps_every_match_and_where_the_bar_was(self):
        lines = [json.loads(line) for line in listings.package_lines(self.conn, self.lid, {"confidence": "5"})]
        self.assertEqual(lines[0]["bar"], 5)
        rows = {row[0]: row for row in lines[1:] if isinstance(row, list)}
        bank = rows["bank.xlsx"]
        self.assertEqual(bank[4], 2)                                 # written as it was found, not as the bar counts it
        self.assertEqual(confidence.unpack(bank[9]), (2, 0, 1, 0, 1))
        self.assertEqual(len(rows["notes.txt"]), 1)                  # nothing to say about a file with no match
        self.assertNotIn("bar", json.loads(next(listings.package_lines(self.conn, self.lid, {})))["rules"])
        self.assertEqual(json.loads(next(listings.package_lines(self.conn, self.lid, {})))["bar"], 0)

    def test_a_listing_from_before_is_never_hidden(self):
        """Matches with no confidence yet: the bar leaves them alone until the terms are applied again."""
        self.conn.execute("UPDATE listing_files SET confidence = 0, why = 0")
        listings._count(self.conn, self.lid)
        self.conn.commit()
        listings._forget()
        sure = listings.confidence_of(self.conn, self.lid, {"confidence": "6"})
        self.assertEqual((sure["ready"], sure["bar"], sum(sure["points"])), (False, 0, 0))
        self.assertTrue(sure["why"])
        self.assertEqual(self.counts(confidence=6), self.counts())
        self.assertFalse(any(f["below"] for f in self.files(confidence=6).values()))
        self.assertNotIn("bar", json.loads(next(listings.package_lines(self.conn, self.lid, {"confidence": "6"}))))
        listings.rescan_listing(self.conn, self.lid)
        self.assertTrue(listings.confidence_of(self.conn, self.lid, {})["ready"])
        self.assertEqual(self.files()["Example Ltd\\Shared\\P45.pdf"]["confidence"], 6)

    def test_upgrade_from_the_old_totals_table(self):
        """Migration 009 builds listing_cells again with the confidence in its key, from the files."""
        before, at_five = self.counts(), self.counts(confidence=5)
        self.assertNotEqual(before, at_five)
        self.conn.executescript(
            """
            DROP TABLE listing_cells;
            CREATE TABLE listing_cells (
                listing_id INTEGER NOT NULL, folder_seq INTEGER NOT NULL, status INTEGER NOT NULL, severity INTEGER NOT NULL,
                rule TEXT NOT NULL, evidence TEXT NOT NULL, category TEXT NOT NULL, files INTEGER NOT NULL, bytes INTEGER NOT NULL,
                PRIMARY KEY (listing_id, folder_seq, status, severity, rule, evidence)
            ) WITHOUT ROWID;
            INSERT INTO listing_cells
            SELECT listing_id, folder_seq, status, severity, rule, evidence, category, COUNT(*), SUM(size)
            FROM listing_files GROUP BY 1, 2, 3, 4, 5, 6;
            ALTER TABLE listing_files DROP COLUMN confidence;
            ALTER TABLE listing_files DROP COLUMN why;
            DELETE FROM schema_migrations WHERE id = 9;
            """)
        db._migrate(self.conn)
        listings._forget()
        self.assertEqual(self.counts(), before)
        self.assertFalse(listings.confidence_of(self.conn, self.lid, {})["ready"])
        listings.rescan_listing(self.conn, self.lid)
        self.assertEqual(self.counts(confidence=5), at_five)

    def worker(self, source: Path, bars: str) -> dict:
        run = subprocess.run(["node", str(ROOT / "tests" / "worker_confidence.js"), str(ROOT), str(source), bars],
                             capture_output=True, text=True, encoding="utf-8", timeout=120)
        if run.returncode == 3:
            self.skipTest("needs Node 20 or later")
        self.assertEqual(run.returncode, 0, run.stderr)
        return json.loads(run.stdout)

    def ours(self, bar: str) -> dict:
        p = {"confidence": bar}
        row = lambda f: [f[k] for k in ("folder", "name", "severity", "rule", "category", "evidence", "term", "also", "confidence", "why", "below")]
        rows = lambda **more: sorted((row(f) for f in listings.files(self.conn, self.lid, {**p, **more, "limit": "500"})["files"]), key=json.dumps)
        sure, cells = listings.confidence_of(self.conn, self.lid, p), listings.cells(self.conn, self.lid, p)
        text = b"".join(listings.export_csv(self.conn, self.lid, {**p, "kind": "files"})).decode("utf-8-sig")
        return json.loads(json.dumps({
            "sure": {k: sure[k] for k in ("ready", "bar", "points")}, "counts": self.counts(confidence=bar),
            "files": rows(), "under": rows(level="under"), "fair": rows(level="2"), "high": rows(severity="3"),
            "cells": sorted(cells["cells"], key=json.dumps), "likely": cells["likely"], "forms": cells["forms"],
            "hot": [[f["path"], f["files"], f["rules"]] for f in listings.hot_folders(self.conn, self.lid, {**p, "severity": "3"})["folders"]],
            # The server's download ends with three columns for the review, which the website has none of.
            "csv": sorted(line[:-3] for line in text.split("\r\n")[1:] if line)}))

    def same(self, theirs: dict, bar: str):
        ours = self.ours(bar)
        for key, mine in ours.items():
            yours = theirs[key]
            if key in ("files", "under", "fair", "high", "cells"):
                yours = sorted(yours, key=json.dumps)
            self.assertEqual(yours, mine, f"{key} with the bar at {bar}")

    @unittest.skipUnless(shutil.which("node"), "needs Node")
    def test_website_agrees(self):
        theirs = self.worker(self.src, "0,3,5,6")
        for bar in ("0", "3", "5", "6"):
            self.same(theirs[bar], bar)

    @unittest.skipUnless(shutil.which("node"), "needs Node")
    def test_website_reads_the_offline_copy(self):
        """An offline copy opens with the bar where it was, and gives the same answers as the server did."""
        copy = Path(self._tmp.name) / "copy.txt"
        copy.write_bytes(b"".join(listings.package_lines(self.conn, self.lid, {"confidence": "4"})))
        theirs = self.worker(copy, "copy")
        self.assertEqual(list(theirs), ["4", "lines"])
        self.same(theirs["4"], "4")
        again = [json.loads(line) for line in theirs["lines"]]
        self.assertEqual(again[0]["bar"], 4)
        self.assertEqual({row[0]: row[9] for row in again[1:] if isinstance(row, list) and len(row) > 9},
                         {path.rpartition("\\")[2]: confidence.pack(*why) for path, why in FILES.items() if why and confidence.pack(*why)})


if __name__ == "__main__":
    unittest.main()
