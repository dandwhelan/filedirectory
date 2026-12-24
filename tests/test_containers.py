"""What the website finds the list of files in: a raw $MFT, a zip, a folder, a tar. Everything here is made up.

docs/worker.js does this with docs/unpack.js, so the tests run it in Node.
"""
from __future__ import annotations

import gzip
import io
import json
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from tests.archives import zip64
from tests.test_unpack import BODY, tar

ROOT = Path(__file__).resolve().parent.parent
SMALL = b"Path,Size,Modified\nC:\\HR\\payslip jan.pdf,10,2024-01-02 03:04:05\n"
LARGE = SMALL + b"C:\\HR\\payslip feb.pdf,20,2024-02-02 03:04:05\nC:\\Public\\menu.txt,5,2024-02-03 03:04:05\n"


def filetime(text: str) -> int:
    when = datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return (int(when.timestamp()) + 11644473600) * 10_000_000


def _attribute(kind: int, content: bytes) -> bytes:
    size = (24 + len(content) + 7) & ~7
    return struct.pack("<IIBBHHHIHH", kind, size, 0, 0, 24, 0, 0, len(content), 24, 0) + content.ljust(size - 24, b"\0")


def record(number: int, parent: int, name: str, *, folder=False, gone=False, size=0, changed="2024-05-06 07:08:09", opened="2024-06-07 08:09:10", short="") -> bytes:
    """One record of an $MFT, as NTFS lays it out, with its two protected sector ends."""
    times = struct.pack("<QQQQ", filetime("2020-01-01 00:00:00"), filetime(changed), filetime(changed), filetime(opened))
    link = lambda text, space: _attribute(0x30, struct.pack("<IHH", parent, 0, 1) + times + bytes(24) + bytes([len(text), space]) + text.encode("utf-16le"))
    body = _attribute(0x10, times + bytes(16)) + (link(short, 2) if short else b"") + link(name, 1)
    if not folder:
        # A file kept elsewhere on the drive: its true size is in the first extent.
        body += struct.pack("<IIBBHHHQQHHIQQQ", 0x80, 72, 1, 0, 64, 0, 0, 0, 0, 64, 0, 0, size, size, size) + bytes(8)
    body += struct.pack("<I", 0xFFFFFFFF)
    out = bytearray(1024)
    struct.pack_into("<4sHHQHHHHII", out, 0, b"FILE", 48, 3, 0, 1, 1, 56, (0 if gone else 1) | (2 if folder else 0), 56 + len(body), 1024)
    out[56:56 + len(body)] = body
    out[48:50] = b"\x07\x00"
    for i in (1, 2):  # the last two bytes of each sector are swapped for a check number
        end = i * 512 - 2
        out[48 + i * 2:50 + i * 2], out[end:end + 2] = out[end:end + 2], b"\x07\x00"
    return bytes(out)


def raw_mft() -> bytes:
    named = {5: record(5, 5, ".", folder=True), 6: record(6, 5, "HR", folder=True), 7: record(7, 6, "payslip january.pdf", size=5000, short="PAYSLI~1.PDF"),
             8: record(8, 6, "old cv.docx", size=70, gone=True), 9: record(9, 5, "menu.txt", size=12)}
    return b"".join(named.get(n) or record(n, 5, f"$Made{n}", size=1) for n in range(10))


def plain_zip(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return out.getvalue()


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class ContainerTests(unittest.TestCase):
    def open(self, made: dict[str, bytes], deleted: bool = False, fails: bool = False):
        with tempfile.TemporaryDirectory() as folder:
            pairs = []
            for i, (name, data) in enumerate(made.items()):
                (Path(folder) / str(i)).write_bytes(data)
                pairs.append(f"{Path(folder) / str(i)}={name}")
            done = subprocess.run(["node", str(ROOT / "tests" / "worker_open.js"), str(ROOT), str(int(deleted)), *pairs], capture_output=True, text=True, encoding="utf-8")
        if done.returncode == 3:
            self.skipTest("Node is older than 20")
        self.assertEqual(done.returncode, int(fails), done.stderr or done.stdout[:300])
        return done.stderr.strip() if fails else json.loads(done.stdout)

    names = staticmethod(lambda got: [f"{folder}\\{name}" for folder, name, *_ in got["files"]])

    def test_a_raw_mft(self):
        for name, data in (("$MFT", raw_mft()), ("mft.gz", gzip.compress(raw_mft())), ("case.zip", plain_zip({"C/$MFT": raw_mft()}))):
            with self.subTest(name):
                got = self.open({name: data})
                self.assertEqual((got["summary"]["format"], got["summary"]["warnings"]), ("Raw NTFS $MFT", []))
                files = {f[1]: f for f in got["files"] if not f[1].startswith("$")}
                self.assertEqual(sorted(files), ["menu.txt", "payslip january.pdf"])
                self.assertEqual(files["payslip january.pdf"][:5], ["HR", "payslip january.pdf", 5000, "2024-05-06 07:08:09", "2024-06-07 08:09:10"])
                self.assertEqual((files["payslip january.pdf"][5], files["menu.txt"][5]), (3, 0))
        self.assertIn("HR\\old cv.docx", self.names(self.open({"$MFT": raw_mft()}, deleted=True)))

    def test_a_damaged_record_is_passed_over(self):
        data = bytearray(raw_mft())
        data[9 * 1024 + 510] ^= 0xFF
        got = self.open({"$MFT": bytes(data)})
        self.assertNotIn("\\menu.txt", self.names(got))
        self.assertIn("1 damaged record", got["summary"]["warnings"][0])

    def test_the_largest_mft_is_read(self):
        both = {"C/$MFT": LARGE, "D/$MFT": SMALL, "notes.txt": b"made up"}
        for name, made in {"a folder": both, "a zip": {"in.zip": plain_zip(both)}, "a zip packed with Deflate64": {"in.zip": zip64(both)},
                           "a zip in a zip": {"out.zip": plain_zip({"case/log.txt": b"x", "case/pc.zip": zip64(both)})}}.items():
            with self.subTest(name):
                self.assertTrue({"C:\\HR\\payslip feb.pdf", "C:\\Public\\menu.txt"} <= set(self.names(self.open(made))))

    def test_the_only_list_in_a_zip_is_read(self):
        self.assertEqual(self.names(self.open({"in.zip": plain_zip({"out/list.csv": SMALL})})), ["C:\\HR\\payslip jan.pdf"])

    def test_the_bodyfile_in_a_tar_is_read(self):
        got = self.open({"uac.tar.gz": gzip.compress(tar({"uac.log": b"made up", "bodyfile/bodyfile.txt": BODY.encode()}))})
        self.assertEqual((got["summary"]["format"], got["summary"]["files"]), ("Bodyfile", 4))

    def test_a_tar_of_files_is_a_list_of_them(self):
        got = self.open({"share.tar.gz": gzip.compress(tar({"share/hr/payslip jan.pdf": b"x", "share/a.txt": b"y"}))})
        self.assertEqual(self.names(got), ["share\\a.txt", "share\\hr\\payslip jan.pdf"])

    def test_two_lists_side_by_side_are_not_guessed_between(self):
        self.assertIn("one listing at a time", self.open({"a.csv": SMALL, "b.csv": LARGE}, fails=True))

    def test_other_archives_are_refused_by_name(self):
        for name, magic in (("7z", b"7z\xbc\xaf\x27\x1c"), ("xz", b"\xfd7zXZ\0"), ("rar", b"Rar!\x1a\x07\x01\0")):
            self.assertIn(f"This archive is {name}", self.open({"in": magic + bytes(600)}, fails=True))

    def test_an_offline_copy_opens(self):
        got = self.open({"list.csv": LARGE})
        self.assertEqual(got["copy"]["files"], [[*f[:4], "", f[5]] for f in got["files"]])  # it leaves out when each was last opened
        self.assertEqual((got["copy"]["summary"]["files"], got["copy"]["summary"]["high"]), (3, got["summary"]["high"]))

    def test_a_review_goes_back_on_its_own_listing(self):
        got = self.open({"list.csv": LARGE})["review"]
        saved = got["saved"]
        self.assertEqual((saved["what"], saved["v"], saved["listing"]["name"], saved["listing"]["files"], len(saved["ticks"])), ("Trawl review", 1, "A share", 3, 1))
        self.assertEqual({"checked", "relevant", "aside", "dates"} - set(saved), set())  # Trawl DFIR Kit reads the same file
        self.assertNotIn("HR", json.dumps(saved))
        self.assertEqual((got["empty"], got["got"]["ticked"], got["put"]), ("on", 1, "off"))
        self.assertEqual((got["other"]["other"], got["other"]["name"], got["untouched"]), (True, "A share", "on"))
        self.assertEqual(got["sure"]["ticked"], 1)
        # pii: self.assertEqual(got["sure"]["marks"], 2)  # made in Trawl DFIR Kit: counted, and nothing else
        self.assertTrue(all("refused" in one for one in got["spoiled"][:3]))
        self.assertEqual(got["spoiled"][3]["ticked"], 0)


if __name__ == "__main__":
    unittest.main()
