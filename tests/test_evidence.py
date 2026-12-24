"""Evidence: what the website reads from a collection besides its file list. All names are made up.

Only docs/worker.js reads these, so the tests run it in Node. The server does not read them yet.
"""
from __future__ import annotations

import json
import os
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
    def run_worker(self, *args: str, fails: bool = False, readers: str = ""):
        env = dict(os.environ)
        if readers:
            env["TRAWL_READERS_FROM"] = str(ROOT / "tests" / readers)
        # A story has more files than a Windows command line can name, so the list goes in a file.
        with tempfile.TemporaryDirectory() as listed:
            if args and args[0] == "files":
                (Path(listed) / "files.txt").write_text("\n".join(args[1:]), encoding="utf-8", newline="\n")
                args = ("files", "@" + str(Path(listed) / "files.txt"))
            done = subprocess.run(["node", str(ROOT / "tests" / "worker_evidence.js"), str(ROOT), *args], capture_output=True, text=True, encoding="utf-8", env=env)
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
        self.assertEqual(got["has"], {"journal": True, "prefetch": True, "bin": True, "paths": True, "registry": True, "logs": True, "srum": True, "links": True, "tasks": True, "history": True, "browser": True, "tools": True, "ual": True, "amcache": True, "weblog": False, "live": False})
        # Every other kind of evidence in the story is read by its own reader, and what they say becomes findings.
        self.assertEqual(evidence["failed"], [])
        for kind in ("registry", "srum", "ual", "logs", "links", "tasks", "history", "browser", "tools"):
            self.assertGreater(evidence["kinds"][kind]["files"], 0, kind)
            self.assertEqual(evidence["kinds"][kind]["read"], evidence["kinds"][kind]["files"], kind)
        fired = {f["rule"] for f in got["findings"]}
        for rule in ("ev-log-cleared", "ev-rdp-tunnel", "ev-sent-most", "ev-service-odd", "ev-defender-off", "ev-remote-in", "ev-transfer-setup",
                     "ev-download-tool", "ev-usb", "ev-startup-link", "ev-typed"):
            self.assertIn(rule, fired)
        sent = next(f["event"] for f in got["findings"] if f["rule"] == "ev-sent-most")
        self.assertTrue(sent["what"].startswith("Sent 7.1 GB"), sent["what"])  # the whole of it, not the last hour
        self.assertEqual(sent["who"], "j.example")  # an account's number is given its name
        # The server's own count of who used its shares is one finding, which names the newest account to appear.
        reached = [f["event"] for f in got["findings"] if f["rule"] == "ev-server-access"]
        self.assertEqual(len(reached), 1)
        self.assertEqual(reached[0]["what"], "4 accounts and addresses reached this server")
        self.assertTrue(reached[0]["detail"].startswith("The newest: FS01\\support. From 10.0.0.31"), reached[0]["detail"])
        self.assertNotIn("$", reached[0]["who"])  # a machine's own account is left out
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
        self.assertEqual({row["source"] for row in got["events"]["rows"]}, {"journal", "prefetch", "bin", "registry", "logs", "srum", "ual", "links", "tasks", "browser", "tools", "amcache"})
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
        # A file's own path is as the collection names it, so that is the one thing that differs.
        # An account that reached the shares from an internet address is a finding of its own.
        outside = [f["event"] for f in loose["findings"] if f["rule"] == "ev-server-outside"]
        self.assertEqual([(e["who"], e["src"]) for e in outside], [("FS01\\support", "ual")])
        self.assertIn("203.0.113.50", outside[0]["detail"])
        for got in (zipped, loose):
            for f in got["evidence"]["more"]["files"]:
                del f["path"]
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
        self.assertEqual({k: v["files"] for k, v in evidence["kinds"].items()},
                         {"index": 0, "journal": 1, "prefetch": 0, "bin": 3, "registry": 2, "srum": 1, "ual": 0, "logs": 1, "links": 0, "tasks": 0, "history": 0, "browser": 0, "tools": 0, "weblog": 0, "live": 0, "other": 0})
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

    def test_what_the_other_records_say(self):
        # Stand-in readers: each file is the reader's result. This tests what the worker makes of one.
        day = int(datetime(2026, 3, 13, tzinfo=timezone.utc).timestamp())
        hive = {"what": "SYSTEM registry hive", "records": 40, "notes": ["Made up."], "accounts": [{"sid": "S-1-5-21-1-2-3-1001", "name": "s.sample"}],
                "machine": [{"label": "Computer name", "value": "FS01", "from": "SYSTEM, ControlSet001"}],
                "events": [{"t": day + 60, "kind": "usb", "what": "USB drive plugged in", "detail": "SanDisk Ultra, serial 4C53", "from": "SYSTEM, USBSTOR"},
                           {"t": day + 90, "kind": "autostart", "what": "Set to start at sign-in", "path": '"C:\\Users\\Public\\upd.exe" /silent', "who": "s.sample", "detail": "Run key", "from": "NTUSER.DAT, Run"},
                           {"t": day + 95, "kind": "autostart", "what": "Set to start at sign-in", "path": "C:\\Program Files\\Vendor\\agent.exe", "detail": "Run key", "from": "SOFTWARE, Run"}],
                "programs": [{"path": "\\Device\\HarddiskVolume3\\ProgramData\\mimikatz.exe", "by": "bam", "who": "S-1-5-21-1-2-3-1001", "last": day + 300, "from": "SYSTEM, bam"},
                             {"path": "C:\\Users\\Public\\rubeus.exe", "by": "userassist", "who": "s.sample", "last": day + 400, "count": 3, "from": "NTUSER.DAT, UserAssist"}]}
        log = {"what": "Security event log", "records": 900, "from": day - 86400, "to": day + 9000,
               "events": [{"t": day + 1000 + i, "kind": "logon-failed", "what": "Sign-in failed", "who": "administrator", "detail": "over the network, from 203.0.113.7", "from": "Security.evtx, event 4625"} for i in range(25)]
               + [{"t": day + 2000, "kind": "logon", "what": "Signed in by Remote Desktop", "who": "administrator", "detail": "from 203.0.113.7", "from": "Security.evtx, event 4624"},
                  {"t": day + 2100, "kind": "logon", "what": "Signed in by Remote Desktop", "who": "s.sample", "detail": "from 10.0.0.12", "from": "Security.evtx, event 4624"},
                  {"t": day + 2200, "kind": "logon", "what": "Signed in over the network", "who": "s.sample", "detail": "from 10.0.0.12", "from": "Security.evtx, event 4624"},
                  {"t": day + 8000, "kind": "log-cleared", "what": "Security log cleared", "who": "administrator", "from": "Security.evtx, event 1102"}]}
        srum = {"what": "SRUM database", "records": 50,
                "events": [{"t": day + 3600 * h, "kind": "network-use", "what": "Sent 3 GB", "path": "\\Device\\HarddiskVolume3\\Users\\Public\\rclone.exe", "who": "S-1-5-21-1-2-3-1001", "sent": 3 * 1024 ** 3, "received": 1000, "from": "SRUDB.dat"} for h in (20, 21)]
                + [{"t": day + 3600, "kind": "network-use", "what": "Sent 2 MB", "path": "C:\\Program Files\\Browser\\browser.exe", "sent": 2 * 1024 ** 2, "from": "SRUDB.dat"}]}
        ual = {"what": "User Access Logging database", "records": 2,
               "events": [{"t": day + 500, "kind": "server-access", "what": "Reached this server: File Server", "who": "EXAMPLE\\s.sample", "host": "203.0.113.9",
                           "detail": "From 203.0.113.9, 41 times since 2026-03-01 09:00:00 UTC", "from": "Current.mdb, CLIENTS"},
                          {"t": day + 600, "kind": "server-access", "what": "Reached this server: File Server", "who": "EXAMPLE\\j.example", "host": "10.0.0.12",
                           "detail": "From 10.0.0.12, 900 times since 2025-06-01 09:00:00 UTC", "from": "Current.mdb, CLIENTS"}]}
        typed = {"what": "PowerShell history", "records": 3, "lists": [{"title": "PowerShell commands typed", "from": "ConsoleHost_history.txt",
                 "rows": [{"text": "rclone copy D:\\Finance remote:x", "note": "A known copying tool"}, "dir", "whoami"]}]}
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "files"
            self.run_worker("story:full", str(out))
            # Only the listing, the journal, Prefetch and the Recycle Bin of the story: the stand-ins are all the other evidence.
            plain = lambda rel: rel.count("/") < 2 or rel.endswith("$Extend/$J") or "/Windows/Prefetch/" in rel or "/$Recycle.Bin/" in rel
            args = ["files"] + [f"{p}={p.relative_to(out).as_posix()}" for p in sorted(out.rglob("*")) if p.is_file() and plain(p.relative_to(out).as_posix())]
            before = self.run_worker(*args)
            for i, (path, result) in enumerate({"C/Windows/System32/config/SYSTEM": hive, "C/Windows/System32/winevt/Logs/Security.evtx": log,
                                               "C/Windows/System32/winevt/Logs/Other.evtx": log, "C/Windows/System32/config/SECURITY": hive,
                                               "C/Windows/System32/sru/SRUDB.dat": srum, "C/Windows/System32/LogFiles/Sum/Current.mdb": ual, "C/Users/s.sample/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt": typed}.items()):
                (Path(tmp) / f"r{i}.json").write_text(json.dumps(result), encoding="utf-8")
                args.append(f"{Path(tmp) / f'r{i}.json'}={path}")
            got = self.run_worker(*args, readers="evidence_stub.js")
        self.assertFalse([r for r in before["rules"] if r.startswith("ev-")])  # a collection with none of these has no new rules
        evidence, by_rule = got["evidence"], {}
        for f in got["findings"]:
            by_rule.setdefault(f["rule"], []).append(f)
        # Only the logs Trawl looks in are read, and the SECURITY hive never is.
        self.assertEqual({k: (v["files"], v["read"]) for k, v in evidence["kinds"].items() if k in ("registry", "logs", "srum", "history")},
                         {"registry": (1, 1), "logs": (2, 1), "srum": (1, 1), "history": (1, 1)})
        self.assertEqual([f["what"] for f in evidence["more"]["files"]], ["SYSTEM registry hive", "Security event log", "SRUM database", "User Access Logging database", "PowerShell history"])
        self.assertEqual(evidence["more"]["machine"], [{"label": "Computer name", "value": "FS01", "from": "SYSTEM, ControlSet001"}])
        self.assertEqual(evidence["more"]["lists"][0]["who"], "s.sample")
        self.assertEqual(got["has"], {"journal": True, "prefetch": True, "bin": True, "paths": True, "registry": True, "logs": True, "srum": True, "links": False, "tasks": False, "history": True, "browser": False, "tools": False, "ual": True, "amcache": False, "weblog": False, "live": False})

        # What happened, as findings: the same thing many times is one finding.
        self.assertEqual([(f["event"]["who"], f["event"]["n"]) for f in by_rule["ev-rdp-outside"]], [("administrator", 1)])
        self.assertEqual([f["event"]["who"] for f in by_rule["ev-rdp-in"]], ["s.sample"])
        failed = by_rule["ev-logon-failed"]
        self.assertEqual((len(failed), failed[0]["event"]["n"], failed[0]["first"], failed[0]["when"]), (1, 25, "2026-03-13 00:16:40", "2026-03-13 00:17:04"))
        self.assertEqual(len(by_rule["ev-log-cleared"]), 1)
        # Windows Server's own count of who reached it: from an internet address it comes first.
        self.assertEqual([(f["event"]["who"], f["event"]["src"]) for f in by_rule["ev-server-outside"]], [("EXAMPLE\\s.sample", "ual")])
        self.assertEqual([f["event"]["who"] for f in by_rule["ev-server-access"]], ["EXAMPLE\\j.example"])
        self.assertEqual([f["event"]["detail"] for f in by_rule["ev-usb"]], ["SanDisk Ultra, serial 4C53"])
        # Starting by itself from Program Files is ordinary; from a shared folder it is a finding.
        self.assertEqual([(f["folder"], f["name"]) for f in by_rule["ev-autostart"]], [("Users\\Public", "upd.exe")])
        # 6 GB through one program over two hours is one finding, and the account's number is given its name.
        sent = by_rule["ev-sent-most"]
        self.assertEqual([(f["folder"], f["name"], f["event"]["sent"], f["event"]["n"], f["event"]["who"]) for f in sent], [("Users\\Public", "rclone.exe", 6 * 1024 ** 3, 2, "s.sample")])
        self.assertNotIn("ev-sent", by_rule)
        self.assertEqual([f["event"]["what"] for f in by_rule["ev-typed"]], ["1 of 3 commands are marked"])
        self.assertEqual(got["totals"]["ev-logon-failed"], 1)

        # A file the list has gains what the records say of it; one it has lost is a finding of its own.
        tool = [f for f in by_rule["tool-attack"] if f["name"] == "mimikatz.exe" and f["said"]]
        self.assertEqual([(f["folder"], f["source"]) for f in tool], [("ProgramData", "")])
        self.assertEqual([(x["by"], x["who"], x["t"]) for x in tool[0]["said"]], [("BAM", "s.sample", "2026-03-13 00:05:00")])
        gone = [f for f in by_rule["tool-attack"] if f["name"] == "rubeus.exe"]
        self.assertEqual([(f["folder"], f["source"], f["when"]) for f in gone], [("Users\\Public", "record", "2026-03-13 00:06:40")])
        self.assertIn("3 times", gone[0]["said"][0]["detail"])
        self.assertFalse(any(f["name"] == "rubeus.exe" for f in before["findings"]))

        # The time line has them in order, with a program's last run as an event.
        rows = [r for r in got["events"]["rows"] if r["source"] in ("registry", "logs", "srum")]
        self.assertEqual([r["t"] for r in rows], sorted(r["t"] for r in rows))
        self.assertEqual(len(rows), 3 + 2 + 29 + 3)
        self.assertEqual([(r["what"], r["name"], r["who"]) for r in rows if r["what"] == "Ran"], [("Ran", "mimikatz.exe", "s.sample")])
        line = next(x for x in got["timeline"] if "Security log cleared" in x)
        self.assertTrue(line.startswith("2026-03-13T02:13:20Z,Security log cleared,"))
        self.assertIn("An event log was cleared,Look at first", line)
        self.assertEqual(len(got["list"]), len(got["findings"]) + 1)

    def test_the_case_report(self):
        got = self.run_worker("story:full")
        page = got["report"]
        self.assertTrue(page.startswith("<!doctype html>"))
        self.assertIn("A &lt;made-up&gt; case", page)  # every name is escaped
        self.assertNotIn("<made-up>", page)
        self.assertNotIn("<script", page.lower())
        self.assertIn("default-src 'none'", page)
        for words in ("What was read", "Change journal", "Prefetch", "In the order it happened", "Cannot show", "Not found"):
            self.assertIn(words, page)
        # Every kind of finding is in it, under its question.
        self.assertEqual(page.count('<div class="rule">'), len({f["rule"] for f in got["findings"]}))
        self.assertIn("rclone.exe", page)
        self.assertIn('<a href="https://example.com/pecmd" rel="noopener noreferrer">PECmd</a>', page)  # the tools to check with
        self.assertNotIn("javascript:", page)

    def test_the_collector_scripts_layout(self):
        # Collect-Trawl.ps1 has no $MFT: its file list is Live\files.csv, among other tables.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "files.csv").write_text("Path,Size,Created,Modified,Accessed\r\n"
                                           "C:\\Users\\Public\\rclone.exe,58000000,2026-03-13T22:38:10Z,2026-03-13T22:38:10Z,2026-03-14T01:58:22Z\r\n"
                                           "C:\\Users\\j.example\\Documents\\payroll 2026.xlsx,52000,2026-01-05T09:00:00Z,2026-02-01T09:00:00Z,2026-02-01T09:00:00Z\r\n", encoding="utf-8")
            (out / "processes.csv").write_text("Name,ProcessId,Path\r\nexplorer.exe,4,C:\\Windows\\explorer.exe\r\n", encoding="utf-8")
            (out / "collection.json").write_text('{"tool": "Collect-Trawl.ps1"}', encoding="utf-8")
            got = self.run_worker("files", f"{out / 'files.csv'}=Live/files.csv", f"{out / 'processes.csv'}=Live/processes.csv",
                                  f"{out / 'collection.json'}=collection.json", f"{DATA / 'RCLONE.EXE-1A2B3C4D.pf'}=C/Windows/Prefetch/RCLONE.EXE-1A2B3C4D.pf")
        self.assertEqual(got["summary"]["files"], 2)
        self.assertEqual(got["evidence"]["kinds"]["prefetch"]["read"], 1)
        mine = [f for f in got["findings"] if f["name"] == "rclone.exe" and f.get("ran")]
        self.assertTrue(mine, got["findings"])

    def test_a_journal_cut_part_way_through_a_record(self):
        # Some collectors leave the first bytes off, and then no record starts on eight bytes.
        names = ["rclone.exe", "a.txt", "minutes of a meeting.docx"] * 40
        whole = b"".join(usn(200 + i, 77, f"2026-03-12 23:{i % 60:02}:00", 0x80000102, name) + (bytes(512) if i % 7 == 0 else b"") for i, name in enumerate(names))
        with tempfile.TemporaryDirectory() as tmp:
            read = lambda data: self.run_worker(*self.files({"C/$Extend/$J": data, "C/$Recycle.Bin/S-1-5-21-1/$IABCDEF.txt": recycled(2, "C:\\a.txt", "2026-03-13 02:00:00", 9)}, Path(tmp)))["evidence"]
            full = read(whole)
            self.assertEqual((full["journal"]["seen"], full["journal"].get("cut")), (120, None))
            for gone in (1, 2, 3, 5, 7):
                with self.subTest(gone=gone):
                    got = read(whole[gone:])
                    self.assertEqual((got["journal"]["seen"], got["journal"]["cut"]), (119, True))
                    self.assertEqual((got["kinds"]["journal"]["read"], got["failed"]), (1, []))
            # A piece missing in the middle: what follows is still found.
            middle = read(whole[:3001] + b"\x55" * 70001 + whole[3001:])
            self.assertGreater(middle["journal"]["seen"], 110)

    def test_a_journal_with_nothing_in_it_says_so(self):
        for data, why in ((bytes(70000), "It is empty: it holds nothing but zeros."), (b"\x55\x01" * 9000, "It has data in it, but no change records Trawl can read.")):
            with self.subTest(why), tempfile.TemporaryDirectory() as tmp:
                got = self.run_worker(*self.files({"C/$Extend/$J": data, "C/$Recycle.Bin/S-1-5-21-1/$IABCDEF.txt": recycled(2, "C:\\a.txt", "2026-03-13 02:00:00", 9)}, Path(tmp)))["evidence"]
                self.assertIsNone(got["journal"])
                self.assertEqual([x["why"] for x in got["failed"]], [why])
                self.assertEqual(got["kinds"]["journal"]["read"], 0)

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
