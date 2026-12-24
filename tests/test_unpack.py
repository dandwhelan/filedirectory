"""Archives the browser cannot open by itself: Deflate64 zips and tar. Everything in them is made up.

docs/unpack.js opens them, so these run it in Node. The bodyfile format, which the server reads too, is at the end.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import random
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from backend.readers import clean_path, read_listing
from tests.archives import deflate64

ROOT = Path(__file__).resolve().parent.parent
DAMAGED = "The compressed file is damaged or cut short."


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def samples() -> dict[str, bytes]:
    r = random.Random(5)
    words = [bytes(r.choices(b"abcdefghijklmnop", k=r.randint(2, 9))) for _ in range(400)]
    text, noise = b" ".join(r.choices(words, k=20000)), r.randbytes(70000)
    return {
        "empty": b"", "one byte": b"x", "words": text, "noise": noise,
        "long codes": bytes(min(255, int(r.expovariate(0.08))) for _ in range(60000)),
        "a match longer than Deflate has": bytes(200000),
        "a match further back than Deflate goes": noise[:65000] + r.randbytes(536) + noise[:65000] + b"end",
        "a match of 258": b"abcd" + b"q" * 259 + b"z",
    }


def tar(files: dict[str, bytes], form: int = tarfile.GNU_FORMAT, extra=()) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=form) as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), 1700000000
            t.addfile(info, io.BytesIO(data))
        for info in extra:
            t.addfile(info)
    return out.getvalue()


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class UnpackTests(unittest.TestCase):
    def node(self, what: str, data: bytes, limit: int = 0):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "in"
            path.write_bytes(data)
            done = subprocess.run(["node", str(ROOT / "tests" / "unpack.js"), str(ROOT), what, str(path), str(limit)],
                                  capture_output=True, text=True, encoding="utf-8")
        if done.returncode == 3:
            self.skipTest("Node is older than 20")
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def test_deflate64_gives_back_what_went_in(self):
        for name, data in samples().items():
            for kinds in ("dynamic", "fixed", "stored", "stored dynamic fixed"):
                with self.subTest(name, kinds=kinds):
                    self.assertEqual(set(self.node("inflate64", deflate64(data, kinds), len(data))), {sha(data)})

    def test_damaged_deflate64_is_refused(self):
        data = samples()["words"]
        packed = deflate64(data)
        self.assertEqual(set(self.node("inflate64", packed[:len(packed) // 2], len(data))), {DAMAGED})
        for size in (len(data) - 1, len(data) + 1):
            self.assertEqual(set(self.node("inflate64", packed, size)), {DAMAGED})

    def test_tar_in_every_form(self):
        files = {"uac.log": b"made up\n", "[root]/var/log/" + "long-name/" * 14 + "access_log": b"x" * 1500,
                 "[root]/home/ann/r\u00e9sum\u00e9.txt": b"", "exactly one block": b"y" * 512}
        for form in (tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT):
            for data in (tar(files, form), gzip.compress(tar(files, form))):
                with self.subTest(form=form, zipped=data[:2] == b"\x1f\x8b"):
                    got = self.node("untar", data, 10**6)
                    self.assertFalse(got["short"])
                    self.assertEqual({f["name"]: f["sha"] for f in got["files"]}, {n: sha(d) for n, d in files.items()})
                    self.assertEqual({f["when"] for f in got["files"]}, {"2023-11-14 22:13:20"})

    def test_tar_lists_a_large_file_without_keeping_it(self):
        got = self.node("untar", tar({"big": b"x" * 5000, "small": b"y"}), 100)
        self.assertEqual([(f["name"], f["size"], f["sha"]) for f in got["files"]], [("big", 5000, None), ("small", 1, sha(b"y"))])

    def test_tar_links_folders_and_a_name_written_twice(self):
        folder, link, hard = tarfile.TarInfo("etc"), tarfile.TarInfo("etc/link"), tarfile.TarInfo("etc/second name")
        folder.type, link.type, hard.type = tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE
        link.linkname, hard.linkname = "../secret", "etc/passwd"
        data = tar({"etc/passwd": b"one"}, extra=[folder, link, hard])
        got = self.node("untar", data, 100)
        self.assertEqual([(f["name"], f["sha"]) for f in got["files"]], [("etc/passwd", sha(b"one")), ("etc/second name", sha(b"one"))])
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as t:
            for text in (b"old", b"newer"):
                info = tarfile.TarInfo("uac.log")
                info.size = len(text)
                t.addfile(info, io.BytesIO(text))
        self.assertEqual([f["sha"] for f in self.node("untar", out.getvalue(), 100)["files"]], [sha(b"newer")])

    def test_a_tar_cut_short_keeps_what_came_before(self):
        r = random.Random(1)
        whole = tar({"first": b"1", "second": r.randbytes(200000), "third": b"3"})
        for data in (whole[:100000], gzip.compress(whole)[:100000]):
            got = self.node("untar", data, 10**6)
            self.assertTrue(got["short"])
            self.assertEqual([(f["name"], f["sha"]) for f in got["files"]], [("first", sha(b"1")), ("second", None)])

    def test_other_files_are_not_tar(self):
        for data in (b"", b"path\n" * 200, bytes(1024), random.Random(2).randbytes(2048)):
            self.assertFalse(self.node("untar", data, 100)["isTar"])
        self.assertTrue(self.node("untar", tar({"a": b"b"}), 100)["isTar"])

    def test_a_bodyfile_reads_the_same_as_on_the_server(self):
        for text in (BODY, FLS):
            js = []
            for r in self.node("body", text.encode()):
                if not r["again"]:
                    full = clean_path(r["path"])
                    folder, _, name = full.rpartition("\\")
                    if full:
                        js.append((full, "") if r["folder"] else (folder, name, r["size"], r["modified"], r["created"], r["changed"], r["accessed"], r["gone"]))
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "in"
                path.write_bytes(text.encode())
                rows = list(read_listing(path, include_deleted=True)[1])
            self.assertEqual(js, [(e.folder, "") if not e.name else (e.folder, e.name, e.size, e.modified, e.created, e.changed, e.accessed, e.gone) for e in rows])


BODY = (
    "0|/|2|drwxr-xr-x|0|0|4096|1700000000|1700000001|1700000002|0\n"
    "0|/home/ann|11|drwxr-x---|1000|1000|4096|1700000000|1700000001|1700000002|0\n"
    "0|/home/ann/payslip jan.pdf|12|-rw-r--r--|1000|1000|1234|1700000000|1700000001|1700000002|1700000003\n"
    "0|/tmp/one|two;x|13|-rw-r--r--|48|48|10|1700000000|1700000001|1700000002|0\n"
    "0|/tmp/it\\'s \\\\ here|14|-rw-r--r--|48|48|10|0|1700000001|1700000002|0\n"
    "0|/slides' -> /srv/slides|15|lrwxrwxrwx|0|0|11|1700000000|1700000001|1700000002|0\n")
FLS = (
    "0|C:/Share/HR/cv.docx|40-128-1|r/rrwxrwxrwx|0|0|70|1700000000|1700000001|1700000002|1700000003\n"
    "0|C:/Share/HR/cv.docx ($FILE_NAME)|40-48-2|r/rrwxrwxrwx|0|0|90|1600000000|1600000000|1600000000|1600000000\n"
    "0|C:/Share/HR/old payslip.pdf (deleted)|41-128-1|r/rrwxrwxrwx|0|0|80|1700000000|1700000001|1700000002|1700000003\n"
    "0|C:/Share/HR|39-144-1|d/drwxrwxrwx|0|0|0|1700000000|1700000001|1700000002|1700000003\n")


class BodyfileTests(unittest.TestCase):
    def read(self, text: str, **kw):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "in"
            path.write_bytes(text.encode())
            kind, rows = read_listing(path, **kw)
            return kind, list(rows)

    def test_a_linux_bodyfile(self):
        kind, rows = self.read(BODY)
        self.assertEqual(kind, "body")
        self.assertEqual([(r.folder, r.name, r.size) for r in rows], [
            ("home\\ann", "", 0), ("home\\ann", "payslip jan.pdf", 1234), ("tmp", "one|two;x", 10),
            ("tmp", "it's %5C here", 10), ("", "slides", 11)])
        cv = rows[1]
        self.assertEqual((cv.accessed, cv.modified, cv.changed, cv.created),
                         ("2023-11-14 22:13:20", "2023-11-14 22:13:21", "2023-11-14 22:13:22", "2023-11-14 22:13:23"))
        self.assertEqual((rows[2].created, rows[3].accessed), ("", ""))

    def test_a_windows_bodyfile_with_deleted_files(self):
        kind, rows = self.read(FLS)
        self.assertEqual((kind, [(r.folder, r.name, r.size) for r in rows]),
                         ("body", [("C:\\Share\\HR", "cv.docx", 70), ("C:\\Share\\HR", "", 0)]))
        self.assertEqual([(r.name, r.gone) for r in self.read(FLS, include_deleted=True)[1] if r.name],
                         [("cv.docx", False), ("old payslip.pdf", True)])
        self.assertEqual([r.name for r in self.read(FLS, traces=True)[1] if r.gone], ["old payslip.pdf"])

    def test_a_csv_with_bars_is_still_a_csv(self):
        self.assertEqual(self.read("Path|Size|Modified\n/srv/a.txt|5|2024-01-01\n")[0], "csv")


if __name__ == "__main__":
    unittest.main()
