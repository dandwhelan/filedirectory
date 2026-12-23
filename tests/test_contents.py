"""The guess at what is inside a file, from its type, its size and its group (backend/contents.py)."""
import json
import sqlite3
import unittest
from pathlib import Path

from backend import contents, names, pii, regions

ROOT = Path(__file__).resolve().parent.parent
KB, MB, GB = contents.KB, contents.MB, contents.GB


def built_in_groups():
    """The group of every rule, country pack and detector (names and number plates)."""
    return sorted({p["category"] for p in pii.BUILTIN_PATTERNS}
                  | {p["category"] for pack in regions.PACKS.values() for p in pack}
                  | {d[1] for d in names.DETECTORS + names.FOLDER_DETECTORS})


class ContentsTest(unittest.TestCase):
    def test_size_changes_the_guess(self):
        small = contents.guess("docx", 40 * KB, "Government ID")
        large = contents.guess("docx", 3 * MB, "Government ID")
        self.assertIn("no pictures", small)
        self.assertEqual(large, "A document with pictures or scans pasted in. Possibly showing ID documents.")
        self.assertEqual((contents.band("docx", 40 * KB)[0], contents.band("docx", 3 * MB)[0]), ("text", "scanned"))

    def test_type_changes_the_guess(self):
        self.assertTrue(contents.guess("jpg", 3 * MB, "Government ID").startswith("A photo or scan."))
        self.assertIn("rows", contents.guess("xlsx", 30 * MB, "Tax & payroll"))
        self.assertIn("mailbox", contents.guess("pst", 2 * GB, "Employment records"))

    def test_a_tiny_picture_is_not_called_a_scan(self):
        tiny = contents.guess("png", 12 * KB, "Government ID")
        self.assertIn("Too small", tiny)
        self.assertNotIn("Possibly", tiny)
        self.assertEqual(contents.band("png", 12 * KB)[0], "icon")

    def test_nothing_to_go_on_gives_no_guess(self):
        # No size in the listing, a type that says nothing, no extension.
        for ext, size in (("pdf", 0), ("pdf", None), ("pdf", -1), ("dll", 5 * MB), ("", 100)):
            self.assertEqual(contents.guess(ext, size, "Health data"), "", (ext, size))
            self.assertIsNone(contents.band(ext, size))

    def test_no_match_gives_the_form_alone(self):
        self.assertEqual(contents.guess("docx", 2 * MB, ""), "A document with pictures or scans pasted in.")
        self.assertEqual(contents.phrase("bundle", ""), "Zip bundles")

    def test_a_group_typed_in_settings_is_quoted(self):
        self.assertTrue(contents.guess("csv", 500 * KB, "Boat records").endswith("Possibly about \u201cBoat records\u201d."))
        self.assertEqual(contents.phrase("icon", "Boat records"), "Icons and thumbnails matched as \u201cBoat records\u201d")

    def test_every_built_in_group_has_plain_words(self):
        groups = built_in_groups()
        self.assertIn("Named people", groups)
        for group in groups:
            self.assertIn(group, contents.SUBJECTS)
            self.assertNotIn("\u201c", contents.phrase("picture", group), group)

    def test_a_rule_can_have_words_of_its_own(self):
        # An ordinary invoice is in "Financial accounts", but it is not bank or card details.
        self.assertEqual(contents.guess("pdf", 90 * KB, "Financial accounts", "Invoice / billing records"),
                         "A few pages of text. Possibly about invoices.")
        self.assertEqual(contents.guess("pdf", 90 * KB, "Financial accounts", "Credit card data"),
                         "A few pages of text. Possibly about bank or card details.")
        # A rule renamed or typed in Settings has its group's words.
        self.assertEqual(contents.subject("Financial accounts", "My own rule"), "bank or card details")
        self.assertEqual(contents.subject("Financial accounts"), "bank or card details")

    def test_a_row_of_several_rules_names_each(self):
        invoices, expenses = "Invoice / billing records", "Expense / reimbursement"
        self.assertEqual(contents.phrase("text", "Financial accounts", {invoices}), "Text documents about invoices")
        self.assertEqual(contents.phrase("text", "Financial accounts", {expenses, invoices}),
                         "Text documents about invoices and expenses")
        self.assertEqual(contents.phrase("text", "Financial accounts", {expenses, "My own rule", invoices}),
                         "Text documents about invoices, expenses and bank or card details")
        self.assertEqual(contents.phrase("text", "Financial accounts", {"Credit card data", "Bank and card records"}),
                         "Text documents about bank or card details")
        self.assertEqual(contents.phrase("text", "Financial accounts"), "Text documents about bank or card details")

    def test_every_rule_with_its_own_words_is_built_in(self):
        built_in = {p["label"]: p for p in pii.BUILTIN_PATTERNS}
        for rule, words in contents.RULE_SUBJECTS.items():
            self.assertIn(rule, built_in)
            self.assertNotIn(words, contents.SUBJECTS.values(), rule)
            self.assertNotIn(" or ", words, rule)  # they are joined in a list
        # The built-in rules below their group's top level that would otherwise be worded as it.
        low = {p["label"] for p in pii.BUILTIN_PATTERNS if p["severity"] == "low" and p["category"] == "Financial accounts"}
        self.assertTrue(low)
        self.assertLessEqual(low, set(contents.RULE_SUBJECTS))

    def test_every_band_names_a_form_and_ends_open(self):
        seen = set()
        for exts, bands in contents.BANDS:
            for ext in exts.split():
                self.assertNotIn(ext, seen, "listed twice")
                seen.add(ext)
            self.assertIsNone(bands[-1][0], exts)
            limits = [b[0] for b in bands[:-1]]
            self.assertEqual(limits, sorted(limits), exts)
            for _, form, text, join in bands:
                self.assertIn(form, contents.FORMS, exts)
                self.assertFalse(text.endswith("."), text)
                self.assertIn(join, ("", "about", "showing", "holding"))
        self.assertEqual({b[1] for _, bands in contents.BANDS for b in bands}, set(contents.FORMS))

    def test_the_sql_gives_the_same_form(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        exts = sorted({e for exts, _ in contents.BANDS for e in exts.split()}
                      | {t for _, kinds in pii.FILE_KINDS.values() for t in kinds} | {"", "dll"})
        edges = sorted({b[0] for _, bands in contents.BANDS for b in bands if b[0]})
        sizes = sorted({0, 1, 100 * GB} | {e + d for e in edges for d in (-1, 0, 1)})
        sql = f"SELECT {contents.form_sql('?1', '?2')}"
        for ext in exts:
            for size in sizes:
                self.assertEqual(conn.execute(sql, (ext, size)).fetchone()[0],
                                 (contents.band(ext, size) or ("",))[0], (ext, size))

    def test_the_file_browser_lists_the_same_kinds(self):
        text = (ROOT / "web" / "explorer.js").read_text(encoding="utf-8")
        line = next(row.strip() for row in text.splitlines() if row.strip().startswith("const FORM_KINDS = "))
        self.assertEqual(json.loads(line[len("const FORM_KINDS = "):].rstrip(";")),
                         [[form, name] for form, (name, _) in contents.FORMS.items()])

    def test_the_browser_only_version_has_the_same_tables(self):
        text = (ROOT / "docs" / "patterns.js").read_text(encoding="utf-8")
        line = next(row for row in text.splitlines() if row.startswith('"contents": '))
        self.assertEqual(json.loads(line[len('"contents": '):].rstrip(",")), json.loads(json.dumps(contents.table())))


if __name__ == "__main__":
    unittest.main()
