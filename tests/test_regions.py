"""Tests for country packs, accents, scoring weights and the file type filter."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from backend import listings, names, pii, regions
from backend.db import get_db
from backend.readers import ListingError
from tests.test_pii import _PiiTestBase


def _node(name: str) -> dict:
    return {"name": name, "path": name, "is_dir": False}


class PackTests(unittest.TestCase):
    def test_every_pack_is_a_known_country_with_unique_labels(self):
        self.assertEqual(set(regions.PACKS) | {"GB"}, set(regions.CODES))
        labels = [p["label"] for p in pii.BUILTIN_PATTERNS]
        self.assertEqual(len(labels), len(set(labels)))
        for p in pii.BUILTIN_PATTERNS:
            self.assertIn(p["region"], regions.CODES | {""})
            self.assertEqual(pii.validate_pattern_input(p)[1], None, p["label"])

    def test_uk_only_labels_exist(self):
        self.assertLessEqual(regions.UK_ONLY_LABELS, {p["label"] for p in pii.UK_PATTERNS})

    def test_accents_and_spelt_out_umlauts(self):
        self.assertEqual(pii.split_words("Nómina_Año2024"), ["nomina", "ano", "2024"])
        self.assertEqual(pii.split_words("Straße"), ["strasse"])
        patterns = regions.PACKS["DE"] + regions.PACKS["ES"] + regions.PACKS["FR"]
        matcher = pii.Matcher(patterns)

        def labels(text):
            return {patterns[i]["label"] for i in matcher.find(text)}
        for text in ("Kündigung Beispiel", "Kuendigung_Beispiel", "KUNDIGUNG"):
            self.assertEqual(labels(text), {"Germany: staff files"}, text)
        self.assertEqual(labels("nomina enero"), {"Spain: payslips and tax"})
        self.assertEqual(labels("Nóminas 2024"), {"Spain: payslips and tax"})
        self.assertEqual(labels("carte_d_identite"), {"France: identity documents"})
        self.assertEqual(labels("Carte d'identité"), {"France: identity documents"})
        self.assertEqual(labels("nominal ledger"), set())

    def test_id_numbers_belong_to_their_country(self):
        samples = {"US": "claim 123-45-6789", "IN": "ABCPE1234F scan", "BR": "123.456.789-09",
                   "ES": "x1234567l", "IT": "RSSMRA85T10A562S", "DE": "12150385A123", "GB": "AB123456C"}
        for code, text in samples.items():
            found = {d[5] for d in names.DETECTORS if d[5] and d[4](text)}
            self.assertEqual(found, {code}, text)
        for text in ("2024-01-15", "123-45-67890", "000-12-3456", "invoice 1234567", "ABCDE1234F"):
            self.assertFalse([d[0] for d in names.DETECTORS if d[5] not in ("", "GB") and d[4](text)], text)
        self.assertEqual({d[5] for d in names.for_regions(names.DETECTORS, ["BR"])}, {"", "BR"})

    def test_classifier_runs_only_the_chosen_countries(self):
        patterns = pii.default_patterns()
        both = listings.Classifier(patterns, ["GB", "US"])
        self.assertEqual(both.classify("", "123-45-6789.pdf")[1], "US Social Security number in file name")
        self.assertEqual(listings.Classifier(patterns, ["GB"]).classify("", "123-45-6789.pdf")[1], "")
        self.assertEqual(listings.Classifier(patterns, []).classify("Paid", "AB12CCJ.pdf")[1], "")

    def test_shared_term_counts_once(self):
        patterns = [p for p in pii.BUILTIN_PATTERNS if p["region"] in ("GB", "IE")]
        signals, _, _ = pii.compute_pii([_node("P45 Example.pdf")], patterns)
        self.assertEqual([s["pattern_label"] for s in signals], ["UK payroll forms"])
        # Different categories are separate evidence, and so are general rules.
        patterns = [p for p in pii.BUILTIN_PATTERNS if p["region"] in ("", "GB")]
        signals, _, _ = pii.compute_pii([_node("driving licence.pdf")], patterns)
        self.assertEqual(len(signals), 2)


class SettingsTests(_PiiTestBase):
    def setUp(self):
        super().setUp()
        self.conn = get_db()

    def tearDown(self):
        self.conn.close()  # before the folder goes: Windows will not delete an open file
        super().tearDown()

    def labels(self) -> set[str]:
        return {p["label"] for p in pii.load_patterns(self.conn)}

    def test_default_countries_and_switching(self):
        self.assertEqual(pii.get_regions(self.conn), ["GB"])
        self.assertNotIn("United States: tax forms", self.labels())
        self.assertEqual(self.labels(), {p["label"] for p in pii.default_patterns()})
        self.assertNotIn("Germany: payslips and tax", self.labels())

        self.assertEqual(pii.set_regions(self.conn, ["de", "XX", "GB"]), ["GB", "DE"])
        self.assertIn("Germany: payslips and tax", self.labels())
        self.assertNotIn("United States: tax forms", self.labels())
        self.assertIn("Pay, salaries and timesheets", self.labels())  # general English stays on

        pii.set_regions(self.conn, [])
        self.assertEqual({p["region"] for p in pii.load_patterns(self.conn)}, {""})
        by_code = {r["code"]: r for r in pii.list_regions(self.conn)}
        self.assertFalse(by_code["GB"]["enabled"])
        self.assertEqual(by_code["DE"]["patterns"], len(regions.PACKS["DE"]))

    def test_us_terms_need_the_us(self):
        def hit(name):
            return [s["pattern_label"] for s in pii.compute_pii([_node(name)], pii.load_patterns(self.conn))[0]]
        self.assertEqual(hit("W-2 2023.pdf"), [])  # off until the US is ticked
        pii.set_regions(self.conn, ["GB", "US"])
        self.assertEqual(hit("W-2 2023.pdf"), ["United States: tax forms"])
        self.assertEqual(hit("ssn card.pdf"), ["United States: Social Security and tax IDs"])
        pii.set_regions(self.conn, ["GB"])
        self.assertEqual(hit("W-2 2023.pdf"), [])
        self.assertEqual(hit("tax return 2023.pdf"), ["Tax forms and identifiers"])

    def test_pattern_region_is_kept_unless_sent(self):
        data, err = pii.validate_pattern_input(
            {"label": "X", "category": "C", "severity": "low", "score": 1, "keywords": ["zz"], "region": "fr"})
        self.assertIsNone(err)
        new_id = pii.create_pattern(self.conn, data)
        clean, _ = pii.validate_pattern_input({**data, "label": "Y"} | {"region": "FR"})
        del clean["region"]
        pii.update_pattern(self.conn, new_id, clean)
        row = next(p for p in pii.list_patterns(self.conn) if p["id"] == new_id)
        self.assertEqual((row["label"], row["region"]), ("Y", "FR"))
        self.assertIsNotNone(pii.validate_pattern_input({**data, "region": "ZZ"})[1])

    def test_older_database_gets_regions_once(self):
        # Put the table back to how it was before country packs.
        old_core = {label: pii_keywords + moved for label, moved in pii._MOVED_FROM_CORE.items()
                    for pii_keywords in [next(p["keywords"] for p in pii.CORE_PATTERNS if p["label"] == label)]}
        self.conn.execute("DELETE FROM pii_patterns WHERE region NOT IN ('', 'GB')")
        self.conn.execute("UPDATE pii_patterns SET region = ''")
        for label, keywords in old_core.items():
            self.conn.execute("UPDATE pii_patterns SET keywords = ? WHERE label = ?", (json.dumps(keywords), label))
        edited = ["dmv", "my own term"]
        self.conn.execute("UPDATE pii_patterns SET keywords = ? WHERE label = 'Driver license records'",
                          (json.dumps(edited),))
        self.conn.execute("DELETE FROM schema_migrations WHERE id = ?", (pii._REGION_SEED_MIGRATION,))
        self.conn.commit()

        pii.seed_builtin_patterns(self.conn)
        rows = {p["label"]: p for p in pii.list_patterns(self.conn)}
        self.assertEqual(len(rows), len(pii.BUILTIN_PATTERNS))
        self.assertEqual(rows["UK payroll forms"]["region"], "GB")
        self.assertEqual(rows["Pay, salaries and timesheets"]["region"], "")
        self.assertNotIn("ssn", rows["National ID / SSN"]["keywords"])
        self.assertEqual(rows["Driver license records"]["keywords"], edited)  # edited rules are left alone
        self.assertEqual(rows["Germany: staff files"]["region"], "DE")

        self.conn.execute("DELETE FROM pii_patterns WHERE label = 'Germany: staff files'")
        self.conn.commit()
        pii.seed_builtin_patterns(self.conn)  # a deleted rule does not come back
        self.assertNotIn("Germany: staff files", {p["label"] for p in pii.list_patterns(self.conn)})

    def test_scoring_weights(self):
        self.assertEqual(pii.get_scoring(self.conn), pii.DEFAULT_SCORING)
        for bad in ({"intensity": "8"}, {"breadth": -1}, {"high_band": 30, "medium_band": 40}, {"density": True}, []):
            self.assertIsNotNone(pii.validate_scoring(bad)[1], bad)
        nodes = [_node("contract.pdf"), _node("notes.txt"), _node("plan.docx"), _node("list.xlsx")]
        patterns = pii.load_patterns(self.conn)
        signals, score, band = pii.compute_pii(nodes, patterns)
        self.assertEqual((score, band), (pii.explain_score(signals, len(nodes))["score"], "High"))

        clean, err = pii.validate_scoring({"intensity": 2, "breadth": 1.5, "high_band": 90})
        self.assertIsNone(err)
        pii.set_scoring(self.conn, clean)
        weights = pii.get_scoring(self.conn)
        self.assertEqual((weights["intensity"], weights["density"]), (2, 40))
        _, lower, lower_band = pii.compute_pii(nodes, patterns, weights)
        self.assertLess(lower, score)
        self.assertEqual(lower_band, "Low")
        explained = pii.explain_score(signals, len(nodes), weights)
        self.assertEqual((explained["score"], explained["band"]), (lower, lower_band))
        self.assertEqual(explained["weights"]["breadth"], 1.5)

    def test_likelihood_grows_with_evidence(self):
        def signal(rule, score, category="Employment records"):
            return {"pattern_label": rule, "category": category, "score": score, "severity": "high"}
        one = pii.category_likelihood([signal("HR", 36)])
        many = pii.category_likelihood([signal("HR", 36)] * 10)
        two_rules = pii.category_likelihood([signal("HR", 36)] * 10 + [signal("Grievance", 43)])
        self.assertEqual(one, {"Employment records": 36})
        self.assertEqual(many, {"Employment records": 59})
        self.assertGreater(two_rules["Employment records"], many["Employment records"])
        self.assertLess(pii.category_likelihood([signal("HR", 100)] * 5000)["Employment records"], 101)
        mixed = pii.category_likelihood([signal("HR", 36), signal("Bank", 24, "Financial accounts")])
        self.assertEqual(mixed, {"Employment records": 36, "Financial accounts": 24})
        explained = pii.explain_score([signal("HR", 36)] * 10, 50)
        self.assertEqual(explained["by_category"][0] | {}, {
            "category": "Employment records", "count": 10, "raw_score": 360, "rules": 1, "likelihood": 59})


class FileTypeTests(_PiiTestBase):
    def test_groups_cover_the_scanned_extensions_once(self):
        seen: list[str] = []
        for _, exts in pii.FILE_KINDS.values():
            seen += sorted(exts)
        self.assertEqual(len(seen), len(set(seen)))
        self.assertEqual(set(seen), pii.PII_RELEVANT_EXTENSIONS)

    def test_filter(self):
        src = Path(self._tmp.name) / "paths.txt"
        src.write_text("C:\\Share\\a.PDF\nC:\\Share\\b.xlsx\nC:\\Share\\c.msg\nC:\\Share\\d.exe\nC:\\Share\\readme\n",
                       encoding="utf-8")
        conn = get_db()
        try:
            lid = listings.import_listing(conn, src, "Types")["id"]

            def found(kind):
                return sorted(f["name"] for f in listings.files(conn, lid, {"filetype": kind})["files"])
            self.assertEqual(found("documents"), ["a.PDF"])
            self.assertEqual(found("spreadsheets"), ["b.xlsx"])
            self.assertEqual(found("email"), ["c.msg"])
            self.assertEqual(found("other"), ["d.exe", "readme"])
            self.assertEqual(len(found("")), 5)
            with self.assertRaises(ListingError):
                found("nonsense")
        finally:
            conn.close()


class FolderLikelihoodTests(_PiiTestBase):
    def test_each_folder_gets_its_own_likelihood(self):
        src = Path(self._tmp.name) / "paths.txt"
        north = [f"C:\\Share\\North\\payslip {n}.pdf" for n in range(10)] + ["C:\\Share\\North\\P45 leaver.pdf"]
        src.write_text("\n".join([*north, "C:\\Share\\South\\brochure.pdf", "C:\\Share\\South\\payslip.pdf"]) + "\n",
                       encoding="utf-8")
        conn = get_db()
        try:
            lid = listings.import_listing(conn, src, "Likely")["id"]
            seq = {f["name"]: f["seq"] for f in conn.execute(
                "SELECT name, seq FROM listing_folders WHERE listing_id = ?", (lid,))}

            def likely(folder):
                out = listings.cells(conn, lid, {"folder": seq[folder]})
                self.assertTrue(all(len(c) == 6 for c in out["cells"]))
                return {category: (percent, files, rules) for category, percent, files, rules in out["likely"]}
            north, south = likely("North")["Tax & payroll"], likely("South")["Tax & payroll"]
            self.assertEqual(north[1:], (11, 2))
            self.assertEqual(south[1:], (1, 1))
            self.assertGreater(north[0], south[0])
            self.assertLessEqual(north[0], 100)
            # The parent folder covers both, so it is at least as likely as either.
            self.assertGreaterEqual(likely("Share")["Tax & payroll"][0], north[0])

            # A rule's score can change without a rescan, and the likelihood follows.
            before = likely("South")["Tax & payroll"][0]
            conn.execute("UPDATE pii_patterns SET score = 5 WHERE category = 'Tax & payroll'")
            conn.commit()
            self.assertLess(likely("South")["Tax & payroll"][0], before)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
