"""Whole archives, opened the way the website opens them. Everything in them is made up.

docs/worker.js does this with docs/unpack.js, so the tests run it in Node.
"""
from __future__ import annotations

import gzip
import io
import random
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path

from tests import test_evidence
from tests.archives import zip64
from tests.test_evidence import prefetch, recycled, usn
from tests.test_unpack import BODY, tar

EVIDENCE = {
    "C/$Extend/$J": usn(50, 5, "2024-03-01 10:00:00", 0x80000200, "payslip.pdf"),
    "C/$Recycle.Bin/S-1-5-21-1/$IABCDEF.docx": recycled(2, "C:\\Share\\old cv.docx", "2024-03-01 11:00:00", 70),
    "C/Windows/Prefetch/NOTEPAD.EXE-0A0B0C0D.pf": prefetch(23, ["2024-03-01 09:00:00"], 3),
}
LOGS = {"case/console.txt": b"made up", "case/summary.txt": b"made up"}
UAC = {"uac.log": b"made up", "bodyfile/bodyfile.txt": BODY.encode(),
       "[root]/home/ann/.ssh/known_hosts": b"files.example.com ssh-ed25519 AAAA\n", "[root]/root/.ssh/authorized_keys": b"ssh-ed25519 AAAA ann@example.com\n"}


def plain_zip(files: dict[str, bytes]) -> bytes:
    """An ordinary zip, its files with the same date as in ``zip64``."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(zipfile.ZipInfo(name, (2026, 12, 14, 0, 0, 0)), data, zipfile.ZIP_DEFLATED)
    return out.getvalue()


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class OpenTests(unittest.TestCase):
    run_worker, files = test_evidence.EvidenceTests.run_worker, test_evidence.EvidenceTests.files

    def open(self, made: dict[str, bytes], **kw):
        with tempfile.TemporaryDirectory() as folder:
            return self.run_worker(*self.files(made, Path(folder)), **kw)

    def refused(self, name: str, data: bytes) -> str:
        return self.open({name: data}, fails=True).strip()

    def same(self, a, b):
        for key in ("events", "findings", "changes", "totals", "timeline"):
            self.assertEqual(a[key], b[key], key)
        self.assertTrue(a["events"]["total"])

    def test_a_zip_inside_a_zip_says_what_its_files_say(self):
        usual = self.open({"in.zip": plain_zip(EVIDENCE)})
        inner = zip64(EVIDENCE)
        self.same(self.open({"in.zip": inner}), usual)
        self.same(self.open({"out.zip": plain_zip({**LOGS, "case/targets/one.zip": inner})}), usual)
        # Beside it, a zip of another tool's output, which is not a collection.
        both = {**LOGS, "case/targets/one.zip": inner, "case/modules/out.zip": zip64({"Out/list.csv": b"Path,Size\nC:\\a.txt,1\n"})}
        self.same(self.open({"out.zip": plain_zip(both)}), usual)

    def test_two_collections_in_one_zip_are_not_joined(self):
        said = self.refused("out.zip", plain_zip({"a/PC1.zip": zip64(EVIDENCE), "a/PC2.zip": zip64(EVIDENCE)}))
        self.assertIn("2 collections (PC1.zip, PC2.zip)", said)

    def test_a_zip_somebody_collected_stays_closed(self):
        holiday = {"C/Users/ann/Downloads/holiday.zip": plain_zip({"photo.jpg": b"x", "photo 2.jpg": b"y"})}
        self.assertEqual(self.open({"in.zip": plain_zip({**EVIDENCE, **holiday})})["summary"]["files"], 4)

    def test_a_damaged_zip_is_named(self):
        inner = zip64(EVIDENCE)
        said = self.refused("out.zip", plain_zip({**LOGS, "case/one.zip": inner[:len(inner) // 2]}))
        self.assertEqual(said, "one.zip, a zip inside this one, is damaged or cut short.")

    def test_a_uac_collection_lists_the_machines_files(self):
        for name, data in (("uac.tar.gz", gzip.compress(tar(UAC))), ("uac.tar", tar(UAC))):
            with self.subTest(name):
                got = self.open({name: data})
                self.assertEqual((got["summary"]["format"], got["summary"]["files"], got["summary"]["warnings"]), ("Bodyfile", 4, []))
                tools = got["evidence"]["kinds"]["tools"]
                self.assertEqual((tools["files"], tools["read"]), (2, 2))

    def test_a_uac_collection_cut_short_says_so(self):
        whole = gzip.compress(tar({**UAC, "[root]/var/log/big": random.Random(3).randbytes(90000)}))
        got = self.open({"uac.tar.gz": whole[:60000]})
        self.assertEqual(got["summary"]["files"], 4)
        self.assertIn("cut short", got["summary"]["warnings"][0])

    def test_a_tar_of_files_is_a_list_of_them(self):
        got = self.open({"share.tar.gz": gzip.compress(tar({"share/hr/payslip jan.pdf": b"x", "share/a.txt": b"y"}))})
        self.assertEqual(got["summary"]["files"], 2)

    def test_other_archives_are_refused_by_name(self):
        for name, magic in (("7z", b"7z\xbc\xaf\x27\x1c"), ("xz", b"\xfd7zXZ\0"), ("rar", b"Rar!\x1a\x07\x01\0")):
            self.assertIn(f"This archive is {name}", self.refused("in", magic + bytes(600)))


if __name__ == "__main__":
    unittest.main()
