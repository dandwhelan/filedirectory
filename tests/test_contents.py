"""The guess at what is inside a file (``Visuals.contents`` in web/visuals.js).

It is plain JavaScript with no build step, so it is run with Node. The test is
skipped where Node is not installed.
"""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

from backend import names, pii, regions

ROOT = Path(__file__).resolve().parent.parent

# Loads web/visuals.js with a stand-in for the page, then answers each case.
RUN = r"""
const vm = require("vm"), fs = require("fs");
const page = new Proxy(function () {}, { get: (t, k) => (k === Symbol.toPrimitive ? () => "" : page), apply: () => page, construct: () => page });
const window = {};
vm.runInNewContext(fs.readFileSync(process.argv[1], "utf8"), { window, document: page, addEventListener() {}, matchMedia: () => ({ matches: false }) });
const cases = JSON.parse(fs.readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify(cases.map(([name, bytes, group]) => window.Visuals.contents(name, bytes, group))));
"""

KB, MB, GB = 1000, 1000 ** 2, 1000 ** 3


def built_in_groups():
    """The group of every rule, country pack and detector (names and number plates)."""
    return sorted({p["category"] for p in pii.BUILTIN_PATTERNS}
                  | {p["category"] for pack in regions.PACKS.values() for p in pack}
                  | {d[1] for d in names.DETECTORS + names.FOLDER_DETECTORS})


class SubjectsTest(unittest.TestCase):
    """Runs without Node: reads the table of plain words straight from the file."""

    def test_every_built_in_group_is_in_the_table(self):
        text = (ROOT / "web" / "visuals.js").read_text(encoding="utf-8")
        table = text[text.index("const SUBJECTS = {"):]
        table = table[:table.index("};")]
        groups = built_in_groups()
        self.assertIn("Named people", groups)
        for group in groups:
            self.assertIn(json.dumps(group) + ": ", table, group)


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class ContentsTest(unittest.TestCase):
    def ask(self, cases):
        done = subprocess.run(["node", "-e", RUN, str(ROOT / "web" / "visuals.js")], input=json.dumps(cases),
                              capture_output=True, text=True, encoding="utf-8", check=True)
        return json.loads(done.stdout)

    def test_size_changes_the_guess(self):
        small, large = self.ask([["Driving licence.docx", 40 * KB, "Government ID"],
                                 ["Driving licence.docx", 3 * MB, "Government ID"]])
        self.assertIn("no pictures", small)
        self.assertIn("pictures or scans pasted in", large)
        self.assertTrue(large.endswith("Possibly showing ID documents."))

    def test_type_changes_the_guess(self):
        picture, sheet, mailbox = self.ask([["scan.JPG", 3 * MB, "Government ID"], ["pay.xlsx", 30 * MB, "Tax & payroll"],
                                            ["staff.pst", 2 * GB, "Employment records"]])
        self.assertTrue(picture.startswith("A photo or scan."))
        self.assertIn("rows", sheet)
        self.assertIn("mailbox", mailbox)

    def test_a_tiny_picture_is_not_called_a_scan(self):
        (tiny,) = self.ask([["licence.png", 12 * KB, "Government ID"]])
        self.assertIn("Too small", tiny)
        self.assertNotIn("Possibly", tiny)

    def test_nothing_to_go_on_gives_no_guess(self):
        # No size in the listing, a type that says nothing, no extension, no name.
        self.assertEqual(self.ask([["a.pdf", 0, "Health data"], ["setup.dll", 5 * MB, ""], ["README", 100, ""],
                                   [None, 5, "x"], ["a.pdf", None, ""]]), [""] * 5)

    def test_no_match_gives_the_form_alone(self):
        self.assertEqual(self.ask([["notes.docx", 2 * MB, ""]]), ["A document with pictures or scans pasted in."])

    def test_a_group_typed_in_settings_is_quoted(self):
        (answer,) = self.ask([["boats.csv", 500 * KB, "Boat records"]])
        self.assertTrue(answer.endswith("Possibly about \u201cBoat records\u201d."))

    def test_every_built_in_group_has_plain_words(self):
        groups = built_in_groups()
        for group, answer in zip(groups, self.ask([["a.pdf", 50 * KB, g] for g in groups])):
            self.assertIn("Possibly about ", answer, group)
            self.assertNotIn("\u201c", answer, group)

    def test_every_size_gets_an_answer(self):
        # One file of each type the file type filter knows, at sizes from 1 byte to 100 GB.
        types = sorted(t for _, kinds in pii.FILE_KINDS.values() for t in kinds)
        sizes = [1, 999, 10 * KB, 500 * KB, 5 * MB, 50 * MB, 5 * GB, 100 * GB]
        answers = self.ask([["x." + t, size, "Health data"] for t in types for size in sizes])
        self.assertEqual(len(answers), len(types) * len(sizes))
        for answer in answers:
            self.assertTrue(answer == "" or answer.endswith("."), answer)


if __name__ == "__main__":
    unittest.main()
