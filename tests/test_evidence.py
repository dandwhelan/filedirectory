"""Evidence: what the website reads from a collection besides its file list. All names are made up.

Only docs/worker.js reads these, so the tests run it in Node. The server does not read them yet.
"""
from __future__ import annotations

import json
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(__file__).resolve().parent / "data"


def filetime(text: str) -> int:
    when = datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return (int(when.timestamp()) + 11644473600) * 10_000_000


def usn(entry: int, parent: int, when: str, reason: int, name: str, version: int = 2) -> bytes:
    """One change journal record. Version 3 has 128-bit record numbers."""
    wide = name.encode("utf-16le")
    head = 60 if version == 2 else 76
    record = bytearray((head + len(wide) + 7) & ~7)
    struct.pack_into("<IHH", record, 0, len(record), version, 0)
    if version == 2:
        struct.pack_into("<IHHIHHQQIIIIHH", record, 8, entry, 0, 1, parent, 0, 1, 0, filetime(when), reason, 0, 0, 0x20, len(wide), head)
    else:
        struct.pack_into("<IHHQIHHQQQIIIIHH", record, 8, entry, 0, 1, 0, parent, 0, 1, 0, 0, filetime(when), reason, 0, 0, 0x20, len(wide), head)
    record[head:head + len(wide)] = wide
    return bytes(record)


def prefetch(version: int, runs: list[str], count: int, exe: str = "NOTEPAD.EXE") -> bytes:
    """An uncompressed Prefetch file, as Windows XP to 8.1 wrote them. The count's place depends on the version."""
    names = ("\\DEVICE\\HARDDISKVOLUME2\\WINDOWS\\SYSTEM32\\" + exe + "\0").encode("utf-16le")
    first = 304 if version >= 26 else 240
    b = bytearray(first) + names
    struct.pack_into("<I4sII", b, 0, version, b"SCCA", 0x11, len(b))
    b[16:16 + len(exe) * 2] = exe.encode("utf-16le")
    struct.pack_into("<I", b, 76, 0x0A0B0C0D)
    struct.pack_into("<9I", b, 84, first, 0, first, 0, first, len(names), len(b), 0, 0)
    at, count_at = {17: (120, 144), 23: (128, 152), 26: (128, 208)}[version]
    for i, run in enumerate(runs):
        struct.pack_into("<Q", b, at + i * 8, filetime(run))
    struct.pack_into("<I", b, count_at, count)
    return bytes(b)


def recycled(version: int, path: str, when: str, size: int) -> bytes:
    """A $I file. Version 1 keeps the path in a fixed 520 bytes, version 2 says how long it is."""
    wide = (path + "\0").encode("utf-16le")
    if version == 1:
        return struct.pack("<QQQ", 1, size, filetime(when)) + wide.ljust(520, b"\0")
    return struct.pack("<QQQI", 2, size, filetime(when), len(path) + 1) + wide


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class EvidenceTests(unittest.TestCase):
    def run_worker(self, *args: str, fails: bool = False):
        done = subprocess.run(["node", str(ROOT / "tests" / "worker_evidence.js"), str(ROOT), *args], capture_output=True, text=True, encoding="utf-8")
        if done.returncode == 3:
            self.skipTest("Node is older than 20")
        if fails:
            self.assertEqual(done.returncode, 1, done.stdout[:300])
            return done.stderr
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def files(self, made: dict[str, bytes], folder: Path) -> list[str]:
        args = ["files"]
        for i, (path, content) in enumerate(made.items()):
            (folder / str(i)).write_bytes(content)
            args.append(f"{folder / str(i)}={path}")
        return args

    def test_a_made_up_collection(self):
        got = self.run_worker("story:full")
        evidence = got["evidence"]
        self.assertTrue(got["summary"]["evidence"])
        self.assertEqual(evidence["index"], "MFTECmd $MFT CSV")
        self.assertEqual(got["has"], {"journal": True, "prefetch": True, "bin": True, "paths": True})
        self.assertGreater(evidence["journal"]["kept"], 1000)
        self.assertLess(evidence["journal"]["kept"], evidence["journal"]["seen"])  # only the closing record of each change
        self.assertEqual(evidence["kinds"]["prefetch"]["read"], evidence["kinds"]["prefetch"]["files"])
        self.assertEqual(evidence["bin"]["records"], evidence["kinds"]["bin"]["files"])
        self.assertEqual(evidence["failed"], [])
        self.assertEqual(sum(n for _, n in got["changes"]), evidence["journal"]["kept"])

        # A tool whose record the drive has used again: only the journal still has its name.
        lost = [f for f in got["findings"] if f["source"] == "journal" and f["rule"] == "tool-attack"]
        self.assertEqual([(f["folder"], f["name"], f["gone"]) for f in lost], [("Windows\\Temp", "lazagne.exe", 1)])
        self.assertEqual([what for _, what, _ in lost[0]["log"]["events"]], ["Created", "Deleted"])
        self.assertEqual(lost[0]["when"], lost[0]["log"]["events"][-1][0])
        self.assertEqual(lost[0]["ran"]["count"], 1)  # and Prefetch says it ran

        # A file the list still has gets what the journal and Prefetch saw of it.
        tool = next(f for f in got["findings"] if f["name"] == "mimikatz.exe" and f["rule"] == "tool-attack")
        self.assertEqual(tool["source"], "")
        self.assertEqual(tool["log"]["events"][0][1], "Created")
        self.assertTrue(tool["log"]["known"])
        self.assertEqual(tool["ran"]["files"][0]["path"], "PROGRAMDATA\\MIMIKATZ.EXE")

        # A file sent to the Recycle Bin is found where it was before.
        binned = [f for f in got["findings"] if f["source"] == "bin"]
        self.assertIn(("Users\\Public", "rclone.exe"), {(f["folder"], f["name"]) for f in binned})
        self.assertTrue(all(f["binned"].startswith("$I") and f["gone"] for f in binned))

        # Everything in time order, and a rename shown once, with the name it had before.
        times = [row["t"] for row in got["events"]["rows"]]
        self.assertEqual(times, sorted(times))
        self.assertEqual(got["events"]["total"], len(times))
        self.assertEqual({row["source"] for row in got["events"]["rows"]}, {"journal", "prefetch", "bin"})
        renamed = [row for row in got["events"]["rows"] if row["what"] == "Renamed"]
        self.assertEqual(len(renamed), 1)
        self.assertEqual(renamed[0]["other"], renamed[0]["name"] + ".tmp")
        self.assertFalse(any(row["what"] == "Renamed away" for row in got["events"]["rows"]))
        self.assertTrue(all(row["known"] for row in got["events"]["rows"] if row["source"] == "journal"))

        # The downloads: the time line in the columns Timesketch reads, oldest first, and one line a finding.
        self.assertEqual(got["timeline"][0], "datetime,timestamp_desc,message,source,folder,name,finding,strength")
        stamps = [line.split(",")[0] for line in got["timeline"][1:]]
        self.assertEqual(stamps, sorted(stamps))
        self.assertTrue(all(len(s) == 20 and s.endswith("Z") for s in stamps))
        self.assertGreater(len(stamps), evidence["journal"]["kept"])
        self.assertEqual(len(got["list"]), len(got["findings"]) + 1)

    def test_a_zip_reads_the_same_as_loose_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "files"
            loose = self.run_worker("story:rdp", str(out))
            # As Velociraptor names them: the drive and the stream written with percent signs.
            def named(path: Path) -> str:
                rel = path.relative_to(out).as_posix()
                if rel.endswith("$Extend/$J"):
                    return "uploads/ntfs/%5C%5C.%5CC%3A/$Extend/$UsnJrnl%3A$J"
                return "uploads/auto/C%3A/" + rel[2:] if rel.startswith("C/") else rel
            packed = Path(tmp) / "collection.zip"
            with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as z:
                for path in sorted(p for p in out.rglob("*") if p.is_file()):
                    z.write(path, named(path))
            zipped = self.run_worker("files", f"{packed}=collection.zip")
        for key in ("evidence", "has", "findings", "events", "timeline", "list"):
            self.assertEqual(zipped[key], loose[key], key)
        self.assertEqual(zipped["summary"]["files"], loose["summary"]["files"])

    def test_prefetch_as_windows_compresses_it(self):
        # tests/data has one made-up file compressed by Windows itself: three blocks, 188 KB when unpacked.
        with tempfile.TemporaryDirectory() as tmp:
            made = {"C/Windows/Prefetch/RCLONE.EXE-1A2B3C4D.pf": (DATA / "RCLONE.EXE-1A2B3C4D.pf").read_bytes(),
                    "C/Windows/Prefetch/OLD.EXE-0A0B0C0D.pf": prefetch(17, ["2026-03-01 08:00:00"], 3, "OLD.EXE"),
                    "C/Windows/Prefetch/SEVEN.EXE-0A0B0C0D.pf": prefetch(23, ["2026-03-02 08:00:00"], 5, "SEVEN.EXE"),
                    "C/Windows/Prefetch/EIGHT.EXE-0A0B0C0D.pf": prefetch(26, ["2026-03-03 08:00:00", "2026-03-02 09:00:00"], 7, "EIGHT.EXE"),
                    "C/Windows/Prefetch/BROKEN.EXE-0A0B0C0D.pf": b"MAM\x04" + struct.pack("<I", 5000) + bytes(range(256)) * 2,
                    "C/Windows/Prefetch/NOTONE.pf": b"not a Prefetch file at all" * 20}
            got = self.run_worker(*self.files(made, Path(tmp)))
        self.assertEqual(got["summary"]["format"], "Files in the collection")
        self.assertIn("no $MFT", " ".join(got["summary"]["warnings"]))
        self.assertEqual(got["evidence"]["prefetch"], {"programs": 4, "runs": 12})
        self.assertEqual(got["evidence"]["kinds"]["prefetch"], {"files": 6, "read": 4, "bytes": sum(len(v) for v in made.values())})
        ran = next(f["ran"] for f in got["findings"] if f["name"] == "RCLONE.EXE-1A2B3C4D.pf" and f["ran"])
        self.assertEqual(ran["count"], 14)
        self.assertEqual(ran["runs"], [f"2026-03-13 {h}:{m}:00" for h, m in (("23", "41"), ("23", "31"), ("23", "21"), ("23", "11"), ("23", "01"), ("22", "51"), ("22", "41"), ("22", "31"))])
        self.assertEqual(ran["files"], [{"file": "RCLONE.EXE-1A2B3C4D.pf", "count": 14, "path": "USERS\\PUBLIC\\RCLONE.EXE"}])
        self.assertEqual((ran["loaded"], ran["outside"]), (1402, ["USERS\\PUBLIC\\RCLONE.CONF"]))
        runs = {row["name"]: row["count"] for row in got["events"]["rows"] if row["source"] == "prefetch"}
        self.assertEqual(runs, {"RCLONE.EXE": 14, "OLD.EXE": 3, "SEVEN.EXE": 5, "EIGHT.EXE": 7})

    def test_journal_and_recycle_bin_by_themselves(self):
        made_at, gone_at = "2026-03-12 23:40:00", "2026-03-13 01:10:00"
        journal = bytes(8192) + b"".join([
            usn(200, 77, made_at, 0x100, "rclone.exe"),                       # being created: not the closing record
            usn(200, 77, made_at, 0x80000102, "rclone.exe"),
            usn(201, 77, "2026-03-12 23:50:00", 0x1000, "notes.txt", 3),      # version 3, renamed
            usn(201, 77, "2026-03-12 23:50:00", 0x80002000, "passwords.txt", 3),
            usn(202, 77, "2026-03-12 23:55:00", 0x80000800, "other.txt"),     # only its permissions changed
            b"\x10\x00\x00\x00junk that is not a record" + bytes(3),
            usn(200, 77, gone_at, 0x80000200, "rclone.exe"),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            made = {"C/$Extend/$J": journal,
                    "C/$Recycle.Bin/S-1-5-21-1-2-3-1001/$IAB12CD.exe": recycled(2, "C:\\Users\\Public\\rclone.exe", "2026-03-13 02:00:00", 58_000_000),
                    "C/$Recycle.Bin/S-1-5-21-1-2-3-1001/$IZZ99ZZ.txt": recycled(1, "C:\\Users\\j.example\\Desktop\\holiday list.txt", "2026-03-13 02:05:00", 900),
                    "C/$Recycle.Bin/S-1-5-21-1-2-3-1001/$IBAD000.txt": b"\x09" * 40,
                    "C/Windows/System32/config/SYSTEM": b"regf" + bytes(60), "C/Windows/System32/sru/SRUDB.dat": bytes(64),
                    "C/Windows/System32/winevt/Logs/Security.evtx": b"ElfFile\0" + bytes(56), "C/Users/j.example/NTUSER.DAT": b"regf" + bytes(60)}
            got = self.run_worker(*self.files(made, Path(tmp)))
        evidence = got["evidence"]
        self.assertEqual(evidence["journal"], {"seen": 6, "kept": 4, "dropped": 0, "first": made_at, "last": gone_at, "paths": False})
        self.assertEqual(evidence["bin"], {"records": 2})
        self.assertEqual({k: v["files"] for k, v in evidence["kinds"].items()}, {"index": 0, "journal": 1, "prefetch": 0, "bin": 3, "registry": 2, "srum": 1, "logs": 1, "links": 0, "other": 0})
        rows = [(row["t"], row["source"], row["what"], row["name"], row["other"], row["known"]) for row in got["events"]["rows"]]
        self.assertEqual(rows, [
            (made_at, "journal", "Created", "rclone.exe", "", False),
            ("2026-03-12 23:50:00", "journal", "Renamed", "passwords.txt", "notes.txt", False),
            (gone_at, "journal", "Deleted", "rclone.exe", "", False),
            ("2026-03-13 02:00:00", "bin", "Sent to the Recycle Bin", "rclone.exe", "", True),
            ("2026-03-13 02:05:00", "bin", "Sent to the Recycle Bin", "holiday list.txt", "", True)])
        # With no $MFT the journal has no folders, so a name it has is a finding with the folder not known.
        named = [f for f in got["findings"] if f["source"] == "journal" and f["name"] == "rclone.exe"]
        self.assertTrue(named)
        self.assertTrue(all(f["folder"] == "" and not f["log"]["known"] and f["gone"] and f["when"] == gone_at for f in named))
        self.assertEqual([what for _, what, _ in named[0]["log"]["events"]], ["Created", "Deleted"])
        binned = [f for f in got["findings"] if f["source"] == "bin"]
        self.assertEqual({(f["folder"], f["name"], f["binned"]) for f in binned}, {("Users\\Public", "rclone.exe", "$IAB12CD.exe")})
        # The hives, SRUM and logs are named in the collection's own file list, where Investigate's rules find them.
        self.assertIn("SRUDB.dat", {f["name"] for f in got["findings"]})

    def test_a_journal_from_another_drive_is_not_read(self):
        # Record numbers belong to one drive, so D:'s journal must not be given C:'s folders.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "files"
            first = self.run_worker("story:rdp", str(out))
            args = ["files"]
            for path in sorted(p for p in out.rglob("*") if p.is_file()):
                rel = path.relative_to(out).as_posix()
                args.append(f"{path}={rel}")
                if rel.endswith("$Extend/$J"):
                    args.append(f"{path}=D/$Extend/$J")
            got = self.run_worker(*args)
        self.assertEqual(got["evidence"]["journal"], first["evidence"]["journal"])
        self.assertEqual(got["evidence"]["kinds"]["journal"]["files"], 2)
        self.assertEqual(got["evidence"]["kinds"]["journal"]["read"], 1)
        self.assertEqual(len(got["evidence"]["failed"]), 1)
        self.assertIn("drive D", got["evidence"]["failed"][0]["why"])

    def test_several_listings_are_not_a_collection(self):
        with tempfile.TemporaryDirectory() as tmp:
            made = {"one.csv": b"Path,Size\nC:\\a\\b.txt,10\n", "two.csv": b"Path,Size\nC:\\a\\c.txt,10\n"}
            said = self.run_worker(*self.files(made, Path(tmp)), fails=True)
        self.assertIn("Open one listing at a time", said)


if __name__ == "__main__":
    unittest.main()
