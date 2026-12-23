"""SRUM (SRUDB.dat): docs/evidence/srum.js and the databases docs/evidence/srum.make.js writes.

Everything in the databases is made up (tools/evidence/make_srum.py has the machine: an rclone.exe that
sends 14.2 GB over two evenings in March 2026, a browser, a backup and Windows' own services).
The reader and the maker are checked against Windows itself, through its database engine, esent.dll:

- databases the engine wrote are read, and every row of every table must be what the engine itself reads
  back (tests/data/srum/windows-written.zip holds two it wrote and what it read, so this runs anywhere);
- on Windows, the engine writes them afresh at 4, 8, 16 and 32 KB to a page: 12,000 rows each, a tree three
  levels deep, long values and packed values in this Windows' way and in the first Windows 10's, and
  "esentutl /g" must find nothing wrong with any of them; and one of 200,300 rows, for the most events kept;
- on Windows, the engine opens every database the maker writes and must read the rows that were asked
  for, and "esentutl /g" must find nothing wrong with it.

Not checked: a SRUDB.dat from a real machine (none is kept here, and a running Windows keeps its own locked).

`python tests/test_evidence_srum.py --write-fixtures` writes the zip again (Windows only). It stops if a
database holds the name of the machine or the account that made it.
"""
from __future__ import annotations

import getpass
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from functools import reduce
from operator import xor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "data" / "srum" / "windows-written.zip"
TOOL = ROOT / "tools" / "evidence" / "make_srum.py"
SYSTEM32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
WINDOWS = sys.platform == "win32" and (SYSTEM32 / "esent.dll").exists() and (SYSTEM32 / "esentutl.exe").exists()
# What --write-fixtures builds. SRUDB.dat is three days of the story and a few rows of every type, the way
# this Windows writes a file; older.dat is only the rows of every type, the way the first Windows 10 did.
KEPT = {"SRUDB.dat": ["--days", "3", "--wide", "12"], "older.dat": ["--only-wide", "--wide", "16", "--format", "8020"]}

NETWORK = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
APPS = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"
CONNECTED = "{DD6636C4-8929-4683-974E-22C046A43763}"
TIMELINE = "{5C8CF1C7-7257-4F13-B223-970EF5939312}"
IDS = "SruDbIdMapTable"
SRUM = (IDS, NETWORK, APPS, CONNECTED, TIMELINE)
PERSON = "S-1-5-21-1004336348-1177238915-682003330-1001"
DISK = "\\Device\\HarddiskVolume3\\"
RCLONE = DISK + "Users\\Public\\rclone.exe"
CHROME = DISK + "Program Files\\Google\\Chrome\\Application\\chrome.exe"
RCLONE_SENT = 14_216_834_901
HOURLY = "about once an hour"


def at(text: str) -> int:
    return int(datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp())


def node(*args):
    """Runs the harness. None when Node is older than 20."""
    done = subprocess.run(["node", str(ROOT / "tests" / "evidence_srum.js"), str(ROOT), *map(str, args)], capture_output=True, text=True, encoding="utf-8")
    if done.returncode == 3:
        return None
    if done.returncode:
        raise AssertionError(done.stderr[:2000])
    return json.loads(done.stdout)


def engine(*args) -> str:
    """Runs tools/evidence/make_srum.py, which asks esent.dll. One run for one size of page: the engine
    takes a page size once for the whole program."""
    done = subprocess.run([sys.executable, str(TOOL), *map(str, args)], capture_output=True, text=True, encoding="utf-8", timeout=600)
    if done.returncode:
        raise AssertionError((done.stderr or done.stdout)[:2000])
    return done.stdout


def engine_rows(path) -> dict:
    return json.loads(engine("--read", path))


def esentutl(how: str, path) -> str:
    """"esentutl /mh" prints a database's first page and "esentutl /g" checks every page and tree. Never
    give /g a database that was not closed: it stops to ask a question in a window."""
    done = subprocess.run([str(SYSTEM32 / "esentutl.exe"), how, Path(path).name], cwd=str(Path(path).parent), capture_output=True, stdin=subprocess.DEVNULL, timeout=300)
    return done.stdout.decode("mbcs" if sys.platform == "win32" else "latin-1", "replace")


def page_sum(page: bytes, number: int) -> bytes:
    """The eight bytes a 4 KB page starts with. Not from the reader or the maker: the test's own sum,
    which test_every_page_adds_up first holds against pages that Windows wrote."""
    words = struct.unpack(f"<{len(page) // 4}I", page)[2:]
    places = odd = 0
    for i, word in enumerate(words, 2):
        while word:
            low = word & -word
            places ^= i * 32 + low.bit_length() - 1
            odd ^= 1
            word ^= low
    return struct.pack("<IHH", reduce(xor, words, number), places, places ^ (len(page) * 8 - 1) if odd else places)


def first_page_sum(page: bytes) -> int:
    return reduce(xor, struct.unpack(f"<{len(page) // 4 - 1}I", page[4:]), 0x89ABCDEF)


def wrong_pages(data: bytes) -> list[int]:
    """The pages of a 4 KB database whose checksum is not what page_sum says. A page of nothing has none."""
    wrong = [n for n in (0, 1) if first_page_sum(data[n * 4096:n * 4096 + 4096]) != struct.unpack_from("<I", data, n * 4096)[0]]
    for number in range(1, len(data) // 4096 - 1):
        page = data[(number + 1) * 4096:(number + 2) * 4096]
        if any(page) and page[:8] != page_sum(page, number):
            wrong.append(number + 1)
    return wrong


def names_of_this_machine(data: bytes) -> list[str]:
    found = []
    for name in (socket.gethostname(), getpass.getuser()):
        for shape in {name, name.lower(), name.upper()}:
            if len(shape) > 2 and (shape.encode() in data or shape.encode("utf-16-le") in data):
                found.append(name)
    return found


def sid_text(raw: bytes) -> str:
    return "-".join(["S", str(raw[0]), str(int.from_bytes(raw[2:8], "big"))] + [str(n) for n in struct.unpack_from(f"<{raw[1]}I", raw, 8)])


def days(t: int) -> float:
    return t / 86400 + 25569


def spec() -> dict:
    """What the maker is asked for: a small made-up machine, the same every time."""
    usage, apps, links = [], [], []
    start = at("2026-03-10 00:00:00")
    for hour in range(1, 121):
        t = start + hour * 3600
        usage.append(dict(t=t, path=DISK + "Windows\\System32\\svchost.exe", sid="S-1-5-20", sent=40_000 + hour * 977, received=300_000 + hour * 4099))
        usage.append(dict(t=t, path="Dnscache", kind="service", sid="S-1-5-20", sent=900 + hour, received=2_000 + hour))
        links.append(dict(t=t, start=start + 420, wifi=hour > 60))
        if 9 <= hour % 24 < 17:
            usage.append(dict(t=t, path=CHROME, sid=PERSON, sent=1_200_000 + hour, received=48_000_000 + hour * 3))
            apps.append(dict(t=t, path=CHROME, sid=PERSON, foreground=1800 + hour, read=20_000_000 + hour, written=30_000_000 + hour))
        if hour % 24 == 12:
            apps.append(dict(t=t, path="Example.Notes_8wekyb3d8bbwe", kind="app", sid=PERSON, foreground=95, read=4096, written=512))
    for n, sent in enumerate([1_611_320_441, 2_105_332_190, 1_988_701_233, 1_760_114_902, 2_104_981_776, 2_001_556_018, 1_502_337_455, 1_142_490_886]):
        t = at("2026-03-12 21:00:00") + n * 3600 + (n // 4) * 21 * 3600      # two evenings
        usage.append(dict(t=t, path=RCLONE, sid=PERSON, sent=sent, received=2_000_000 + n))
        apps.append(dict(t=t, path=RCLONE, sid=PERSON, read=sent + 5_000_000, written=400_000 + n))
    # A time may be written out, a number may be past 32 bits and past 2 to the 53 is not asked of JavaScript.
    usage.append(dict(t="2026-03-14 23:00:00", path=DISK + "Program Files\\Example Backup\\backup.exe", sent=2**53 - 1, received=2**40 + 7))
    return dict(programs=[DISK + "Windows\\explorer.exe"], usage=usage, apps=apps, connections=links)


def full() -> dict:
    """As much as the maker has room for, with names as long as a name may be."""
    names = [DISK + f"p{i:03d}" + "x" * 231 for i in range(159)]
    return dict(usage=[dict(t=at("2026-03-10 00:00:00") + (i // 10) * 3600, path=names[i % 159], sid=PERSON, sent=2**40 + i, received=i) for i in range(4000)],
                apps=[dict(t=at("2026-03-10 00:00:00") + (i // 10) * 3600, path=names[i % 159], sid=PERSON, foreground=i % 3600, read=i * 1000, written=i * 7) for i in range(2000)],
                connections=[dict(t=at("2026-03-10 00:00:00") + i * 3600, start=at("2026-03-09 23:00:00"), wifi=bool(i % 2), profile=i) for i in range(400)])


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class SrumTests(unittest.TestCase):
    maxDiff = 2000

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="trawl-srum-")
        cls.work = Path(cls.folder)
        with zipfile.ZipFile(FIXTURES) as z:
            z.extractall(cls.folder)
        cls.kept = {name: json.loads((cls.work / (Path(name).stem + ".json")).read_text(encoding="utf-8")) for name in KEPT}
        cls.modern = node("rows", cls.work / "SRUDB.dat") is not None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.folder, ignore_errors=True)

    def setUp(self):
        if not self.modern:
            self.skipTest("Node is older than 20")

    # ---- helpers
    def same_rows(self, windows: dict, ours: dict, what: str):
        """Every table Windows read is there, with the same columns, and every row is the same."""
        self.assertEqual(windows["page"], ours["page"], what)
        self.assertEqual(ours["lost"], dict(pages=0, links=0, rows=0, longs=0, packed=0), what)
        for name, table in windows["tables"].items():
            self.assertIn(name, ours["tables"], what)
            got = ours["tables"][name]
            self.assertEqual(sorted(map(tuple, table["columns"])), sorted(map(tuple, got["columns"])), f"{what}: the columns of {name}")
            order = [[c[0] for c in got["columns"]].index(c[0]) for c in table["columns"]]
            rows = [[row[i] for i in order] for row in got["rows"]]
            self.assertEqual(len(table["rows"]), len(rows), f"{what}: how many rows {name} has")
            for n, (a, b) in enumerate(zip(table["rows"], rows)):
                if a != b:
                    column = next(c[0] for c, x, y in zip(table["columns"], a, b) if x != y)
                    self.fail(f"{what}: row {n} of {name} differs in {column}")
        self.assertEqual(set(windows["tables"]), set(ours["tables"]), what)

    def make(self, asked: dict, name: str) -> Path:
        (self.work / (name + ".json")).write_text(json.dumps(asked), encoding="utf-8")
        out = self.work / (name + ".dat")
        said = node("make", self.work / (name + ".json"), out)
        self.assertEqual(said["said"], "")
        self.assertEqual(said["size"], out.stat().st_size)
        return out

    def as_asked(self, asked: dict, tables: dict, what: str):
        """The rows of a database the maker wrote are the rows it was asked for. `tables` may be what
        Windows read or what the reader read: this works the expected rows out from `asked` alone."""
        column = lambda name, c: [x[0] for x in tables[name]["columns"]].index(c)
        ids = {}
        for row in tables[IDS]["rows"]:
            kind, raw = row[column(IDS, "IdType")], bytes.fromhex(row[column(IDS, "IdBlob")])
            ids[row[column(IDS, "IdIndex")]] = (kind, sid_text(raw) if kind == 3 else raw.decode("utf-16-le"))
        self.assertEqual(sorted(ids), list(range(1, len(ids) + 1)), what)
        kinds = {"service": 1, "app": 2}
        seconds = lambda t: t if isinstance(t, int) else at(t)
        who = lambda r: (ids[r["AppId"]], ids[r["UserId"]])
        asked_who = lambda r: ((kinds.get(r.get("kind"), 0), r["path"] + "\0"), (3, r.get("sid", "S-1-5-18")))
        named = lambda name: [dict(zip([c[0] for c in tables[name]["columns"]], row)) for row in tables[name]["rows"]]

        wanted = set()
        for r in asked.get("usage", []) + asked.get("apps", []):
            wanted.update(asked_who(r))
        wanted.update((0, p + "\0") for p in asked.get("programs", []))
        self.assertEqual(set(ids.values()), wanted, f"{what}: the programs and accounts")
        self.assertEqual(len(ids), len(wanted), f"{what}: a name is written once")

        got = named(NETWORK)
        self.assertEqual(len(got), len(asked.get("usage", [])), what)
        for n, (r, g) in enumerate(zip(asked.get("usage", []), got), 1):
            self.assertEqual((g["AutoIncId"], g["TimeStamp"], who(g), g["BytesSent"], g["BytesRecvd"], int(g["InterfaceLuid"]) >> 48),
                             (n, days(seconds(r["t"])), asked_who(r), str(r["sent"]), str(r["received"]), 71 if r.get("wifi") else 6), f"{what}: row {n} of network use")
        got = named(APPS)
        self.assertEqual(len(got), len(asked.get("apps", [])), what)
        for n, (r, g) in enumerate(zip(asked.get("apps", []), got), 1):
            front = r.get("foreground", 0)
            near, far = ("Foreground", "Background") if front else ("Background", "Foreground")
            self.assertEqual((g["AutoIncId"], g["TimeStamp"], who(g), g["FaceTime"], g[near + "BytesRead"], g[near + "BytesWritten"], g[far + "BytesRead"], g[far + "BytesWritten"]),
                             (n, days(seconds(r["t"])), asked_who(r), str(front * 10_000_000), str(r["read"]), str(r["written"]), "0", "0"), f"{what}: row {n} of what programs used")
        got = named(CONNECTED)
        self.assertEqual(len(got), len(asked.get("connections", [])), what)
        for n, (r, g) in enumerate(zip(asked.get("connections", []), got), 1):
            self.assertEqual((g["AutoIncId"], g["TimeStamp"], g["ConnectedTime"], g["ConnectStartTime"], int(g["InterfaceLuid"]) >> 48, g["L2ProfileId"]),
                             (n, days(r["t"]), r["t"] - r["start"], str((r["start"] + 11644473600) * 10_000_000), 71 if r.get("wifi") else 6, r.get("profile", 268435458)), f"{what}: row {n} of connections")
        self.assertEqual(tables[TIMELINE]["rows"], [], what)

    def story(self, got: dict, rows: dict, first: str):
        """What the page is given for a database of the story, held against the rows Windows read from it."""
        tables = rows["tables"]
        named = lambda name: [dict(zip([c[0] for c in tables[name]["columns"]], row)) for row in tables[name]["rows"]]
        self.assertEqual(got["what"], "SRUM database (what each program used, hour by hour)")
        self.assertEqual(got["records"], sum(len(tables[name]["rows"]) for name in SRUM))
        self.assertEqual((got["from"], got["to"]), (at(first), at("2026-03-15 00:00:00")))
        self.assertIn(HOURLY, got["notes"][0])
        self.assertEqual(len(got["notes"]), 1, got["notes"])

        # Programs: one for a program and an account, with what all its rows add up to.
        sent, received, written = {}, {}, {}
        for r in named(NETWORK):
            key = (r["AppId"], r["UserId"])
            sent[key] = sent.get(key, 0) + int(r["BytesSent"])
            received[key] = received.get(key, 0) + int(r["BytesRecvd"])
        for r in named(APPS):
            key = (r["AppId"], r["UserId"])
            written[key] = written.get(key, 0) + int(r["ForegroundBytesWritten"]) + int(r["BackgroundBytesWritten"])
        programs = got["programs"]
        self.assertEqual(len(programs), len(set(sent) | set(written)))
        self.assertEqual(len({(p["path"], p["who"]) for p in programs}), len(programs))
        self.assertEqual({p["by"] for p in programs}, {"srum"})
        self.assertEqual(sorted(p["sent"] for p in programs), sorted(sent.get(k, 0) for k in set(sent) | set(written)))
        self.assertEqual(sorted(p["received"] for p in programs), sorted(received.get(k, 0) for k in set(sent) | set(written)))
        self.assertEqual(sorted(p["written"] for p in programs), sorted(written.get(k, 0) for k in set(sent) | set(written)))
        for p in programs:
            self.assertLessEqual(len(p["facts"]), 8)
            self.assertTrue(all(isinstance(f["label"], str) and isinstance(f["value"], str) for f in p["facts"]))
            self.assertIn("rows with AppId", p["from"])

        self.assertEqual([p["sent"] for p in programs], sorted((p["sent"] for p in programs), reverse=True))   # the most sent first
        rclone = next(p for p in programs if p["path"] == RCLONE)
        facts = {f["label"]: f["value"] for f in rclone["facts"]}
        self.assertEqual((rclone["path"], rclone["who"], rclone["sent"]), (RCLONE, PERSON, RCLONE_SENT))
        self.assertEqual((rclone["first"], rclone["last"]), (at("2026-03-12 21:00:00"), at("2026-03-14 01:00:00")))
        self.assertEqual(facts["Sent over the network"], "14.2 GB")
        self.assertEqual(facts["Hourly records"], "16 records")
        self.assertIn("Received", facts)
        self.assertIn("Read from disk", facts)
        by_path = {}
        for p in programs:
            by_path.setdefault(p["path"], []).append({f["label"]: f["value"] for f in p["facts"]})
        self.assertRegex(by_path[CHROME][0]["In the foreground"], r"^\d+ (h|days) \d+ (min|h)$")
        self.assertIn("In focus, by the app timeline", by_path[CHROME][0])
        self.assertEqual(by_path["Dnscache"][0]["Kind"], "A Windows service")
        self.assertEqual(by_path["notepad.exe"][0]["As SRUM names it"], "!!notepad.exe!2025/11/02:09:14:07!2c1f9!")
        self.assertEqual(len(by_path[DISK + "Windows\\System32\\svchost.exe"]), 3)      # three accounts ran it

        # Events: a record of a megabyte or more each way, and each connection once.
        events = got["events"]
        self.assertEqual({e["kind"] for e in events}, {"network-use", "network"})
        self.assertEqual([e["t"] for e in events], sorted(e["t"] for e in events))
        use = [e for e in events if e["kind"] == "network-use"]
        big = [r for r in named(NETWORK) if int(r["BytesSent"]) >= 1_000_000 or int(r["BytesRecvd"]) >= 1_000_000]
        self.assertEqual(sorted((e["sent"], e["received"]) for e in use), sorted((int(r["BytesSent"]), int(r["BytesRecvd"])) for r in big))
        ours = [e for e in use if e["path"] == RCLONE]
        self.assertEqual((len(ours), sum(e["sent"] for e in ours), {e["who"] for e in ours}), (8, RCLONE_SENT, {PERSON}))
        self.assertEqual(ours[0]["t"], at("2026-03-12 21:00:00"))
        self.assertEqual(ours[0]["what"][:13], "Sent 1.6 GB, ")
        self.assertIn("hour before", ours[0]["detail"])
        self.assertRegex(ours[0]["from"], r"^SRUDB\.dat, table \{973F5D5C-.*row with AutoIncId \d+$")
        links = [e for e in events if e["kind"] == "network"]
        starts = {r["ConnectStartTime"] for r in named(CONNECTED)}
        self.assertEqual(len(links), len(starts))
        self.assertEqual({(e["start"] + 11644473600) * 10_000_000 for e in links}, {int(s) for s in starts})
        self.assertEqual(links[0]["what"], "Connected to a network")
        self.assertIn("By wire", links[0]["detail"])
        for e in events:
            self.assertEqual(set(e) & {"t", "kind", "what", "who", "path", "detail", "from"}, {"t", "kind", "what", "who", "path", "detail", "from"})

    # ---- the reader, on databases Windows wrote: these run anywhere
    def test_every_row_is_what_windows_read(self):
        for name in KEPT:
            ours = node("rows", self.work / name)
            self.same_rows(self.kept[name], ours, name)
            self.assertEqual(ours["state"], "clean shutdown")

    def test_the_kept_databases_have_every_way_of_storing_a_value(self):
        new, old = node("rows", self.work / "SRUDB.dat"), node("rows", self.work / "older.dat")
        self.assertEqual((new["revision"], old["revision"]), (300, 20))      # Windows 11's way, and the first Windows 10's
        # Seven bits a letter, the two ways of packing, long values numbered in 32 and in 64 bits and kept in
        # pieces, two values and several in one column, and a value that only the catalog has.
        for kind in ("sevenBit", "sevenBitWide", "lz4", "wideLongs", "pieces", "pairs", "several", "usual"):
            self.assertGreater(new["met"][kind], 0, kind)
        for kind in ("sevenBit", "sevenBitWide", "lz77", "longs", "pieces", "pairs", "several", "usual"):
            self.assertGreater(old["met"][kind], 0, kind)
        self.assertEqual((new["met"]["lz77"], new["met"]["longs"], old["met"]["lz4"], old["met"]["wideLongs"]), (0, 0, 0, 0))
        types = {c[1] for c in self.kept["older.dat"]["tables"]["MadeUpTypes"]["columns"]}
        self.assertEqual(types, set(range(1, 13)) | {14, 15, 16, 17})          # every type of column there is
        self.assertGreaterEqual(new["levels"][NETWORK], 2)

    def test_what_the_page_is_given(self):
        got = node("read", self.work / "SRUDB.dat")
        self.story(got, self.kept["SRUDB.dat"], "2026-03-12 01:00:00")
        self.assertEqual(got["programs"][0]["path"], RCLONE)        # in these three days nothing sent more

    def test_the_file_keeps_its_name(self):
        got = node("read", self.work / "SRUDB.dat", "copy of SRUDB.dat")
        self.assertTrue(all(e["from"].startswith("copy of SRUDB.dat, table ") for e in got["events"]))

    def test_a_database_that_was_not_closed(self):
        data = bytearray((self.work / "SRUDB.dat").read_bytes())
        for start in (0, 4096):
            struct.pack_into("<I", data, start + 52, 2)
            struct.pack_into("<I", data, start, first_page_sum(bytes(data[start:start + 4096])))
        (self.work / "open.dat").write_bytes(data)
        got = node("read", self.work / "open.dat")
        self.assertEqual(len(got["notes"]), 2)
        self.assertIn("dirty shutdown", got["notes"][1])
        self.assertIn("log files", got["notes"][1])
        self.assertEqual(got["records"], node("read", self.work / "SRUDB.dat")["records"])

    def test_only_the_newest_events_are_kept(self):
        """With a reader that keeps 20, not 200,000: the number is the only thing changed."""
        whole, few = node("read", self.work / "SRUDB.dat"), node("few", self.work / "SRUDB.dat", 20)
        self.assertGreater(len(whole["events"]), 40)
        self.assertEqual(few["events"], whole["events"][-20:])
        self.assertEqual(few["programs"], whole["programs"])
        self.assertIn(f"{len(whole['events']) - 20} older events left out: only the newest 20 are kept.", few["notes"])

    def test_a_file_that_is_not_one(self):
        self.assertIsNone(node("read", self.work / "older.dat"))        # an ESE database, but not SRUM's
        for name, data in (("empty", b""), ("text", b"SRUDB.dat\r\n" * 400), ("zeros", bytes(40960)), ("start", (self.work / "SRUDB.dat").read_bytes()[:600])):
            (self.work / name).write_bytes(data)
            self.assertIsNone(node("read", self.work / name), name)

    def test_a_damaged_file_never_hangs_or_crashes(self):
        """Cut short, filled with noise, bytes spoilt in its catalog, links and tags, pages copied over others."""
        for name in KEPT:
            for seed in (1, 2, 3):
                got = node("harm", self.work / name, seed)
                self.assertEqual(got["broke"], [], f"{name}, seed {seed}")
                self.assertGreater(got["tried"], 100)
                self.assertLess(got["slowest"], 5000)
        self.assertGreater(node("harm", self.work / "SRUDB.dat", 1)["read"], 20)   # most are still read in part

    def test_the_kept_databases_do_not_name_this_machine(self):
        for name in KEPT:
            data = (self.work / name).read_bytes()
            self.assertEqual(names_of_this_machine(data), [], name)
            self.assertEqual(data[216:232] + data[36:52], bytes(32), name)       # no version of Windows, no computer's name
            self.assertLess(FIXTURES.stat().st_size, 300_000)

    # ---- the maker: these run anywhere
    def test_the_reader_reads_what_the_maker_was_asked_for(self):
        asked = spec()
        out = self.make(asked, "made")
        ours = node("rows", out)
        self.assertEqual(ours["lost"], dict(pages=0, links=0, rows=0, longs=0, packed=0))
        self.assertEqual((ours["page"], ours["state"]), (4096, "clean shutdown"))
        self.as_asked(asked, ours["tables"], "made, by the reader")
        data = out.read_bytes()                 # the maker starts from a database Windows wrote: it names nobody either
        self.assertEqual(names_of_this_machine(data), [])
        self.assertEqual(data[216:232] + data[36:52], bytes(32))
        got = node("read", out)
        self.assertEqual(got["records"], len(asked["usage"]) + len(asked["apps"]) + len(asked["connections"]) + len(ours["tables"][IDS]["rows"]))
        self.assertEqual((got["from"], got["to"]), (at("2026-03-10 01:00:00"), at("2026-03-15 00:00:00")))
        backup, rclone = got["programs"][0], got["programs"][1]
        self.assertEqual((backup["sent"], backup["who"]), (2**53 - 1, "S-1-5-18"))
        self.assertEqual((rclone["path"], rclone["who"], rclone["sent"]), (RCLONE, PERSON, RCLONE_SENT))
        self.assertIn({"label": "Sent over the network", "value": "14.2 GB"}, rclone["facts"])
        self.assertEqual(len([e for e in got["events"] if e["kind"] == "network-use" and e["path"] == RCLONE]), 8)
        self.assertEqual([(e["start"], "Wi-Fi" in e["detail"]) for e in got["events"] if e["kind"] == "network"], [(at("2026-03-10 00:07:00"), False), (at("2026-03-10 00:07:00"), True)])
        notes = {p["path"]: {f["label"]: f["value"] for f in p["facts"]} for p in got["programs"]}
        self.assertEqual(notes["Example.Notes_8wekyb3d8bbwe"]["Kind"], "An app from the Store")
        self.assertEqual(notes["Dnscache"]["Kind"], "A Windows service")

    def test_full_and_empty(self):
        asked = full()
        ours = node("rows", self.make(asked, "full"))
        self.assertEqual({name: len(t["rows"]) for name, t in ours["tables"].items()}, {IDS: 160, NETWORK: 4000, APPS: 2000, CONNECTED: 400, TIMELINE: 0})
        self.as_asked(asked, ours["tables"], "full, by the reader")
        out = self.make({}, "none")
        self.assertEqual({len(t["rows"]) for t in node("rows", out)["tables"].values()}, {0})
        got = node("read", out)
        self.assertEqual((got["records"], got["events"], got["programs"]), (0, [], []))

    def test_every_page_adds_up(self):
        """The maker puts each page's checksum right. page_sum is held against pages Windows wrote first."""
        kept = (self.work / "SRUDB.dat").read_bytes()
        self.assertGreater(sum(1 for n in range(2, len(kept) // 4096) if any(kept[n * 4096:n * 4096 + 4096])), 50)
        self.assertEqual(wrong_pages(kept), [])
        spoilt = bytearray(kept)
        spoilt[5 * 4096 + 300] ^= 4
        self.assertEqual(wrong_pages(bytes(spoilt)), [5])
        for name, asked in (("sum-made", spec()), ("sum-none", {}), ("sum-open", dict(spec(), dirty=True))):
            self.assertEqual(wrong_pages(self.make(asked, name).read_bytes()), [], name)

    def test_the_maker_says_when_it_cannot(self):
        one = dict(t=at("2026-03-12 21:00:00"), path=RCLONE, sid=PERSON, sent=1, received=1)
        for asked, said in ((dict(usage=[one] * 4001), "There is room for 4,000 rows of network use; 4,001 were given."),
                            (dict(apps=[dict(one, read=1, written=1)] * 2001), "There is room for 2,000 rows of what programs used; 2,001 were given."),
                            (dict(connections=[dict(t=1, start=1)] * 401), "There is room for 400 rows of connections; 401 were given."),
                            (dict(programs=[f"program{i}.exe" for i in range(161)]), "There is room for 160 programs and accounts; 161 were given."),
                            (dict(usage=[dict(one, path="x" * 260)]), "A program's name must be 1 to 259 letters."),
                            (dict(usage=[dict(one, path="")]), "A program's name must be 1 to 259 letters."),
                            (dict(usage=[dict(one, sid="nobody")]), '"nobody" is not an account\'s SID.')):
            (self.work / "no.json").write_text(json.dumps(asked), encoding="utf-8")
            got = node("make", self.work / "no.json", self.work / "no.dat")
            self.assertEqual((got["said"], got["size"]), (said, 0))
            self.assertFalse((self.work / "no.dat").exists())
        self.assertEqual(got["room"], dict(names=160, usage=4000, apps=2000, connections=400))

    def test_the_maker_can_leave_it_open(self):
        got = node("read", self.make(dict(spec(), dirty=True), "made-open"))
        self.assertIn("dirty shutdown", got["notes"][-1])

    # ---- against Windows itself
    @unittest.skipUnless(WINDOWS, "Needs Windows: esent.dll and esentutl.exe")
    def test_windows_still_opens_the_kept_databases(self):
        for name in KEPT:
            self.assertEqual(engine_rows(self.work / name), self.kept[name], name)
            self.assertIn("Integrity check successful", esentutl("-g", self.work / name), name)
            self.assertIn("State: Clean Shutdown", esentutl("-mh", self.work / name), name)

    @unittest.skipUnless(WINDOWS, "Needs Windows: esent.dll and esentutl.exe")
    def test_databases_windows_writes_afresh(self):
        """At each size of page: the story (11,530 rows over 60 days) and rows of every type, with keys long
        enough for a tree three levels deep. Every row must be as Windows reads it back."""
        for page, wide, form in ((4096, 500, 0), (8192, 700, 0), (32768, 1200, 0), (16384, 700, 8020)):
            with self.subTest(page=page, format=form):
                out = self.work / f"fresh{page}.dat"
                engine(out, "--page", page, "--wide", wide, "--format", form, "--rows", self.work / "fresh.json")
                windows = json.loads((self.work / "fresh.json").read_text(encoding="utf-8"))
                ours = node("rows", out)
                self.same_rows(windows, ours, f"{page} to a page")
                self.assertEqual(len(windows["tables"]["MadeUpTypes"]["rows"]), wide)
                self.assertGreaterEqual(sum(len(windows["tables"][name]["rows"]) for name in SRUM), 5000)
                self.assertGreaterEqual(ours["levels"]["MadeUpTypes"], 3)
                met = ours["met"]
                packed, long = ("lz77", "longs") if form else ("lz4", "wideLongs")
                for kind in ("sevenBit", "sevenBitWide", packed, long, "several", "usual"):
                    self.assertGreater(met[kind], 50, kind)
                if page <= 8192:                        # Windows keeps two short values its own way only on small pages
                    self.assertGreater(met["pairs"], 10)
                else:
                    self.assertEqual(met["pairs"], 0)
                self.assertGreater(met["pieces"], 1000)
                self.assertEqual(ours["revision"], 20 if form else 300)
                said = esentutl("-mh", out)
                self.assertIn("State: Clean Shutdown", said)
                self.assertIn(f"cbDbPage: {page}", said)
                self.assertIn("Integrity check successful", esentutl("-g", out))
                if page == 4096:
                    self.story(node("read", out), windows, "2026-01-14 01:00:00")
                out.unlink()

    @unittest.skipUnless(WINDOWS, "Needs Windows: esent.dll and esentutl.exe")
    def test_windows_opens_what_the_maker_writes(self):
        for name, asked in (("w-made", spec()), ("w-full", full()), ("w-none", {})):
            with self.subTest(name=name):
                out = self.make(asked, name)
                before = hashlib.sha256(out.read_bytes()).hexdigest()
                windows = engine_rows(out)
                self.as_asked(asked, windows["tables"], f"{name}, by Windows")
                self.same_rows(windows, node("rows", out), name)
                self.assertIn("Integrity check successful", esentutl("-g", out))
                said = esentutl("-mh", out)
                self.assertIn("State: Clean Shutdown", said)
                self.assertNotIn("mismatch", said.lower())
                self.assertEqual(hashlib.sha256(out.read_bytes()).hexdigest(), before)      # Windows only read it
        said = esentutl("-mh", self.make(dict(spec(), dirty=True), "w-open"))
        self.assertIn("State: Dirty Shutdown", said)

    @unittest.skipUnless(WINDOWS, "Needs Windows: esent.dll and esentutl.exe")
    def test_a_database_from_a_list(self):
        """tools/evidence/make_srum.py --usage: Windows writes the rows of a JSON file."""
        rows = [dict(t="2026-03-12 21:00:00", path=RCLONE, sid=PERSON, sent=1_900_000_000, received=250_000),
                dict(t=at("2026-03-12 22:00:00"), path=RCLONE, sid=PERSON, sent=2_100_000_000, received=250_000),
                dict(t="2026-03-12 22:00:00", path="Dnscache", kind=1, sent=5, received=6)]
        (self.work / "usage.json").write_text(json.dumps(rows), encoding="utf-8")
        engine(self.work / "listed.dat", "--usage", self.work / "usage.json")
        got = node("read", self.work / "listed.dat")
        self.assertEqual((got["records"], got["from"], got["to"]), (7, at("2026-03-12 21:00:00"), at("2026-03-12 22:00:00")))   # three rows, four names
        self.assertEqual([(p["path"], p["who"], p["sent"]) for p in got["programs"]], [(RCLONE, PERSON, 4_000_000_000), ("Dnscache", "S-1-5-18", 5)])
        self.assertEqual([e["what"] for e in got["events"]], ["Sent 1.9 GB, received 250 KB", "Sent 2.1 GB, received 250 KB"])

    @unittest.skipUnless(WINDOWS, "Needs Windows: esent.dll and esentutl.exe")
    def test_more_events_than_are_kept(self):
        """200,300 rows of two megabytes and more: the newest 200,000 become events."""
        start = at("2026-01-01 00:00:00")
        rows = [dict(t=start + n * 60, path=f"{DISK}Tools\\tool{n % 40}.exe", sid=PERSON, sent=2_000_000 + n, received=n) for n in range(200_300)]
        (self.work / "many.json").write_text(json.dumps(rows), encoding="utf-8")
        engine(self.work / "many.dat", "--usage", self.work / "many.json")
        got = node("read", self.work / "many.dat")
        (self.work / "many.dat").unlink()
        self.assertEqual((got["records"], len(got["events"]), len(got["programs"])), (200_300 + 41, 200_000, 40))
        self.assertEqual((got["events"][0]["sent"], got["events"][-1]["sent"]), (2_000_300, 2_200_299))
        self.assertEqual(got["notes"][1], "300 older events left out: only the newest 200,000 are kept.")
        self.assertEqual(sum(p["sent"] for p in got["programs"]), sum(r["sent"] for r in rows))      # the programs still count every row


def write_fixtures():
    """Windows writes the databases in KEPT; the zip gets each with what Windows reads back from it."""
    if not WINDOWS:
        raise SystemExit("This needs Windows: esent.dll and esentutl.exe.")
    with tempfile.TemporaryDirectory() as folder:
        FIXTURES.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(FIXTURES, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for name, how in KEPT.items():
                out = Path(folder) / name
                engine(out, *how, "--blank")
                data = out.read_bytes()
                if names_of_this_machine(data):
                    raise SystemExit(f"{name} holds the name of this machine or this account; nothing was written.")
                rows = engine("--read", out)
                if "Integrity check successful" not in esentutl("-g", out) or out.read_bytes() != data:
                    raise SystemExit(f"{name} is not right; nothing was written.")
                for inside, content in ((name, data), (out.stem + ".json", rows.encode())):
                    z.writestr(zipfile.ZipInfo(inside, (2026, 3, 15, 0, 0, 0)), content, zipfile.ZIP_DEFLATED, 9)
                print(f"{name}: {len(data):,} bytes")
    print(f"{FIXTURES}: {FIXTURES.stat().st_size:,} bytes")


if __name__ == "__main__":
    if "--write-fixtures" in sys.argv:
        write_fixtures()
    else:
        unittest.main()
