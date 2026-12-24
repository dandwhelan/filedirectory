"""SRUM (SRUDB.dat) and User Access Logging (Current.mdb, SystemIdentity.mdb): docs/evidence/srum.js and
the databases docs/evidence/srum.make.js writes. Both are ESE databases, so one reader reads both.

Everything in the databases is made up (tools/evidence/make_srum.py has the machine: an rclone.exe that
sends 14.2 GB over two evenings in March 2026, a browser, a backup and Windows' own services; and a file
server, FS01, that a service account reaches from an outside address on three evenings).
The reader and the maker are checked against Windows itself, through its database engine, esent.dll:

- databases the engine wrote are read, and every row of every table must be what the engine itself reads
  back (tests/data/srum/windows-written.zip holds four it wrote and what it read, so this runs anywhere);
- on Windows, the engine writes them afresh at 4, 8, 16 and 32 KB to a page: 12,000 rows each, a tree three
  levels deep, long values and packed values in this Windows' way and in the first Windows 10's, and
  "esentutl /g" must find nothing wrong with any of them; and one of 200,300 rows, for the most events kept;
- on Windows, the engine opens every database the maker writes and must read the rows that were asked
  for, and "esentutl /g" must find nothing wrong with it.

Not checked: a SRUDB.dat from a real machine (none is kept here, and a running Windows keeps its own locked),
and a real database of User Access Logging (only a Windows Server has one). The tables and columns of the
made-up ones are as public write-ups give them; the engine that wrote them is Windows' own, but the choices a
real server makes (which columns are tagged, whether a table has an index, the size of a page) are not known
here. The reader does not depend on them: it reads the catalog.

`python tests/test_evidence_srum.py --write-fixtures` writes the zip again (Windows only). It stops if a
database holds the name of the machine or the account that made it.
"""
from __future__ import annotations

import getpass
import hashlib
import ipaddress
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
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
# Current.mdb is who reached the made-up server (the break-in and 60 of the staff) and SystemIdentity.mdb
# the names of its roles: the two databases of User Access Logging.
KEPT = {"SRUDB.dat": ["--days", "3", "--wide", "12"], "older.dat": ["--only-wide", "--wide", "16", "--format", "8020"],
        "Current.mdb": ["--ual", "60"], "SystemIdentity.mdb": ["--identity"]}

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
NOT_LOST = dict(pages=0, links=0, rows=0, longs=0, packed=0)

# User Access Logging: its tables, three of the roles Windows has (as the public write-ups list them) and a
# made-up role that no list has.
CLIENTS, DNS, ROLE_ACCESS, MACHINES = "CLIENTS", "DNS", "ROLE_ACCESS", "VIRTUALMACHINES"
ROLE_IDS, IDENTITY, CHAINED = "ROLE_IDS", "SYSTEM_IDENTITY", "CHAINED_DATABASES"
FILE_SERVER, WEB_SERVER, PRINTING = "10a9226f-50ee-49d8-a393-9a501d47ce04", "d6256cf7-98fb-4eb4-aa18-303f1da1f770", "7fb09bd3-7fe6-435e-8348-7d8aefb6cea3"
LEDGER = "0c5f9d8e-7a6b-4c3d-9e2f-1a0b9c8d7e6f"
ROLE_NAMES = {FILE_SERVER: "File Server", WEB_SERVER: "Web Server", PRINTING: "Print and Document Services"}
ROLE_GUIDS = {name.lower(): guid for guid, name in ROLE_NAMES.items()}
SERVICE, OUTSIDE = "EXAMPLE\\svc-backup", "203.0.113.7"
LIST = "Accounts and addresses that reached this server"
LOG, LOG_NAMES = "User Access Logging database", "User Access Logging database (role names)"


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


# ---- User Access Logging
def stamp(t: int) -> float:
    """A time as these tables hold it, a FILETIME, the way a DateTime column shows it: the same eight bytes as a float."""
    return struct.unpack("<d", struct.pack("<q", (t + 11644473600) * 10_000_000))[0]


def moment(value: float) -> int:
    return struct.unpack("<q", struct.pack("<d", value))[0] // 10_000_000 - 11644473600


def said(t: int) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def seconds(t) -> int:
    return t if isinstance(t, int) else at(t)


def day_of(when) -> int:
    """Which day of its year: "71", "2026-03-12" or a time."""
    if isinstance(when, str) and when.isdigit():
        return int(when)
    if isinstance(when, str) and len(when) == 10:
        when += " 00:00:00"
    return datetime.fromtimestamp(seconds(when), timezone.utc).timetuple().tm_yday


def named(tables: dict, name: str) -> list[dict]:
    return [dict(zip([c[0] for c in tables[name]["columns"]], row)) for row in tables[name]["rows"]]


def times(n: int) -> str:
    return f"{n:,} time{'' if n == 1 else 's'}"


def access(staff: int = 40) -> dict:
    """What the maker is asked for: who reached a made-up file server, the same every time."""
    clients = [
        dict(user=SERVICE, address=OUTSIDE, role="File Server", total=412, first="2026-03-11 22:41:07", last="2026-03-13 23:58:12",
             days={"2026-03-11": 37, "2026-03-12": 190, "2026-03-13": 185}),
        dict(user="EXAMPLE\\administrator", address=OUTSIDE, role="file server", first=at("2026-03-12 20:02:11"), last=at("2026-03-12 20:40:00"), days={"71": 9}),   # no total: the days' sum
        dict(address=OUTSIDE, role=FILE_SERVER, total=3, first="2026-03-11 22:40:51", last="2026-03-11 22:40:58"),   # no name, and no days: all on the one day
        dict(user="", address="198.51.100.23", role="Web Server", last="2026-02-02 03:14:15"),                  # a name of no letters, and once
        dict(user="EXAMPLE\\FS01$", address="::1", total=1728, first="2026-01-02 07:00:30", last="2026-03-14 23:50:02"),   # no days: one on the first, the rest on the last
        dict(user="EXAMPLE\\m.okafor", address="2001:db8:20:30::15", role="File Server", first="2026-01-05 08:31:00", last="2026-03-13 17:02:44",
             days={str(d): d * 3 for d in range(5, 73)}),
        dict(user="EXAMPLE\\m.okafor", address="FE80::1C2D:3E4F:5A6B:7C8D", role="{" + PRINTING.upper() + "}", total=3, first="2026-01-09 09:15:00", last="2026-02-27 16:20:09",
             days={"9": 2, "58": 1}),
        dict(user="EXAMPLE\\p.novak", address="10.20.30.41", role=LEDGER, client="WS041", total=140_000, first="2026-01-12 10:00:00", last="2026-03-12 15:45:30",
             days={"2026-01-12": 65_535, "2026-03-12": 74_465}),                                                # a day holds 65,535 at most
    ]
    for i in range(staff):
        first = at("2026-01-05 08:00:00") + i * 3607
        last = first + (i + 1) * 86_400 + 17
        one = dict(user=f"EXAMPLE\\staff{i:03d}", address=f"10.20.31.{i + 10}", role=("File Server", "Print and Document Services", "Web Server")[i % 3], first=first, last=last)
        clients.append(dict(one, total=20 + i) if i % 2 else dict(one, days={str(day_of(first)): 2 + i, str(day_of(last)): 5}))
    dns = [dict(address="10.20.30.41", host="ws041.example.test", last="2026-03-12 09:00:00"),
           dict(address="2001:db8:20:30::15", host="ws-okafor.example.test", last="2026-03-13 17:00:00"),
           dict(address="FE80::1C2D:3E4F:5A6B:7C8D", host="laptop-okafor.example.test"),      # no time: the last time that address reached the server
           dict(address="10.20.31.10", host="old-name.example.test", last="2026-01-01 00:00:00"),
           dict(address="10.20.31.10", host="ws010.example.test", last="2026-03-01 00:00:00"),  # the newer name is the one shown
           dict(address="10.20.30.250", last=at("2026-03-01 00:00:00"))]                        # an address with no name
    return dict(clients=clients, dns=dns)


# The rows of access() and identity() that the made-up server of tools/evidence/make_srum.py also has, so
# that the kept databases hold them as Windows wrote them: (the table's words, what only that row holds).
def wide(text: str) -> bytes:
    return text.encode("utf-16-le")


def filetime(text: str) -> bytes:
    return struct.pack("<q", (at(text) + 11644473600) * 10_000_000)


SAME_IN_CURRENT = [("svc-backup", [wide(SERVICE), filetime("2026-03-13 23:58:12")]), ("the administrator", [wide("EXAMPLE\\administrator"), filetime("2026-03-12 20:40:00")]),
                   ("no name", [filetime("2026-03-11 22:40:51"), filetime("2026-03-11 22:40:58")]), ("a name of no letters", [filetime("2026-02-02 03:14:15"), bytes([198, 51, 100, 23])]),
                   ("the longer kind of address", [ipaddress.ip_address("fe80::1c2d:3e4f:5a6b:7c8d").packed, filetime("2026-02-27 16:20:09")]),
                   ("a name in DNS", [wide("2001:db8:20:30::15"), wide("ws-okafor.example.test")]), ("no name in DNS", [wide("10.20.30.250"), filetime("2026-03-01 00:00:00")])]
SAME_IN_IDENTITY = [("File Server", [uuid.UUID(FILE_SERVER).bytes_le, wide("File Server")]), ("a role no list has", [uuid.UUID(LEDGER).bytes_le, wide("Example Ledger Service")]),
                    ("the server", [filetime("2024-06-03 09:30:12"), wide("NEWSERVER")]), ("a year", [struct.pack("<i", 2025), wide("{7D3E9A10-4C2B-4F8A-B6D5-0E1F2A3B4C5D}.mdb")])]


def records(data: bytes, size: int = 4096) -> set[bytes]:
    """Every row on every page of rows of a database with 4 KB pages, without its key, as the bytes it is.
    The test's own reading of a page: a tag at the end of a page says where each row is and whether it is deleted."""
    found = set()
    for start in range(2 * size, len(data) - size + 1, size):
        flags, count = struct.unpack_from("<I", data, start + 36)[0], struct.unpack_from("<H", data, start + 34)[0] & 0xFFF
        if not flags & 2 or flags & 0xA0:               # not a page of rows, or one of a map of free space or of long values
            continue
        for i in range(1, count):
            length, where = struct.unpack_from("<HH", data, start + size - 4 * (i + 1))
            if where & 0x4000:                          # deleted
                continue
            p, end = start + 40 + (where & 0x1FFF), start + 40 + (where & 0x1FFF) + (length & 0x1FFF)
            p += 2 if where & 0x8000 else 0             # how much of its key it shares with the page
            p += 2 + struct.unpack_from("<H", data, p)[0]
            if p <= end <= start + size:
                found.add(bytes(data[p:end]))
    return found


def access_full() -> dict:
    """As much as the maker has room for: every row of CLIENTS as long as a row may be."""
    clients = []
    for i in range(400):
        long = i % 2
        clients.append(dict(user=f"EXAMPLE\\u{i:03d}", address=f"2001:db8::{i + 1:x}" if long else f"10.{i // 250}.{i % 250}.7", role=WEB_SERVER if i % 5 == 0 else "File Server",
                            first=at("2026-01-01 00:00:00") + i, last=at("2026-05-28 12:00:00") + i * 60, days={str(d): (i * 7 + d) % 65_535 + 1 for d in range(1, 147 if long else 149)}))
    dns = [dict(address=f"fd00:{i:04x}:" + "0123:" * 5 + "abcde", host=f"h{i:03d}." + "x" * 109 + ".example.test", last=at("2026-05-01 00:00:00") + i) for i in range(120)]
    roles = [dict(role=f"{i + 1:08x}-0000-4000-8000-000000000000", first=at("2026-01-01 00:00:00") + i, last=at("2026-05-28 00:00:00") + i) for i in range(24)]
    return dict(clients=clients, dns=dns, roles=roles)


def access_rows(asked: dict) -> dict[str, list[dict]]:
    """The rows a database should hold for what the maker was asked. Worked out here, not by the maker."""
    role = lambda r: uuid.UUID(ROLE_GUIDS.get(str(r).lower(), str(r))).bytes_le.hex()
    clients, seen, newest = [], {}, {}
    for c in asked.get("clients", []):
        first, last = seconds(c.get("first", c.get("last"))), seconds(c.get("last", c.get("first")))
        if "days" in c:
            counts = {day_of(d): min(n, 65_535) for d, n in c["days"].items()}
        else:
            total = c.get("total", 1)
            counts = {day_of(first): 1, day_of(last): total - 1} if day_of(first) != day_of(last) and total > 1 else {day_of(last): total}
        guid = role(c.get("role", "File Server"))
        clients.append(dict(RoleGuid=guid, TenantId="00" * 16, TotalAccesses=c.get("total", sum(counts.values())), InsertDate=stamp(first), LastAccess=stamp(last),
                            Address=ipaddress.ip_address(c["address"]).packed.hex(), AuthenticatedUserName=c.get("user"), ClientName=c.get("client"),
                            **{f"Day{d}": n for d, n in counts.items()}))
        a, z = seen.get(guid, (first, last))
        seen[guid] = (min(a, first), max(z, last))
        newest[c["address"].lower()] = max(last, newest.get(c["address"].lower(), 0))
    dns = [dict(LastSeen=stamp(seconds(d["last"]) if "last" in d else newest[d["address"].lower()]), Address=d["address"], HostName=d.get("host")) for d in asked.get("dns", [])]
    if "roles" in asked:
        roles = [dict(RoleGuid=role(r["role"]), FirstSeen=stamp(seconds(r["first"])), LastSeen=stamp(seconds(r.get("last", r["first"])))) for r in asked["roles"]]
    else:
        roles = [dict(RoleGuid=guid, FirstSeen=stamp(a), LastSeen=stamp(z)) for guid, (a, z) in seen.items()]
    return {CLIENTS: clients, DNS: dns, ROLE_ACCESS: roles, MACHINES: []}


def identity() -> dict:
    return dict(roles=["File Server", "web server", dict(role=LEDGER, name="Example Ledger Service", product="Example Ledger 4")],
                system=[dict(t="2024-06-03 09:30:12", host="NEWSERVER", domain="example.test", processors=2, cores=8, logical=16, memory=2**36, uuid="11111111-2222-3333-4444-555555555555",
                             serial="EX-0001", osSerial="00000-00000-00000-AA000", country="44", booted="2024-06-03 09:28:00"),      # as tools/evidence/make_srum.py has it
                        dict(t=at("2026-02-01 06:15:40"), host="FS01", domain="example.test", build=26_100, major=10, minor=0, processors=2, cores=8, logical=16, memory=2**36,
                             manufacturer="Example Computers Ltd", product="Example Server 200", uuid="11111111-2222-3333-4444-555555555555", serial="EX-0001",
                             osSerial="00000-00000-00000-AA000", country="44", zone=-60, booted="2026-01-31 23:59:58")],
                years=[dict(year=2025, file="{7D3E9A10-4C2B-4F8A-B6D5-0E1F2A3B4C5D}.mdb"), dict(year=2026, file="{A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5E}.mdb")])


def identity_full() -> dict:
    """As much as the maker has room for, with every name as long as a name may be."""
    long = lambda letter, n=64: letter * n
    return dict(roles=[dict(role=f"{i + 1:08x}-1111-4111-8111-111111111111", name=long("n"), product=long("p")) for i in range(40)],
                system=[dict(t=at("2026-01-01 00:00:00") + i, host=long("h"), domain=long("d"), manufacturer=long("m"), product=long("s"), uuid=long("u"), serial=long("r"),
                             osSerial=long("o"), country=long("c"), memory=2**52, build=4_294_967_295) for i in range(4)],
                years=[dict(year=2019 + i, file=long("f", 50)) for i in range(8)])


def identity_rows(asked: dict) -> dict[str, list[dict]]:
    roles, system = [], []
    for r in asked.get("roles", []):
        r = dict(role=r) if isinstance(r, str) else r
        guid = ROLE_GUIDS.get(r["role"].lower(), r["role"])
        roles.append(dict(RoleGuid=uuid.UUID(guid).bytes_le.hex(), ProductName=r.get("product", "Windows Server 2022 Standard"), RoleName=r.get("name") or ROLE_NAMES[guid]))
    for m in asked.get("system", []):
        booted = datetime.fromtimestamp(seconds(m.get("booted", m["t"])), timezone.utc).strftime("%Y%m%d%H%M%S") + ".500000+000"
        system.append(dict(CreationTime=stamp(seconds(m["t"])), PhysicalProcessorCount=m.get("processors", 1), CoresPerPhysicalProcessor=m.get("cores", 4),
                           LogicalProcessorsPerPhysicalProcessor=m.get("logical", 8), MaximumMemory=str(m.get("memory", 2**34)), OSMajor=m.get("major", 10), OSMinor=m.get("minor", 0),
                           OSBuildNumber=m.get("build", 20_348), OSPlatformId=2, ServicePackMajor=0, ServicePackMinor=0, OSSuiteMask=272, OSProductType=3,
                           OSCurrentTimeZone=m.get("zone", 0), OSDaylightInEffect=False, SystemManufacturer=m.get("manufacturer", "Example Computers"),
                           SystemProductName=m.get("product", "Example Server 100"), SystemSMBIOSUUID=m.get("uuid"), SystemSerialNumber=m.get("serial"),
                           SystemDNSHostName=m.get("host"), SystemDomainName=m.get("domain"), OSSerialNumber=m.get("osSerial"), OSCountryCode=m.get("country"), OSLastBootUpTime=booted))
    return {ROLE_IDS: roles, IDENTITY: system, CHAINED: [dict(Year=y["year"], FileName=y["file"]) for y in asked.get("years", [])]}


def reached(tables: dict, name: str) -> tuple[list[dict], list[tuple]]:
    """From the rows of a database of User Access Logging, as Windows or the reader read them: the events the
    page should be given, and the rows of its list with the time of each. Worked out here, not by the reader:
    the address by Python's own ipaddress, the role's number by its uuid."""
    hosts = {}
    for r in named(tables, DNS):
        if r["HostName"] and moment(r["LastSeen"]) >= hosts.get(r["Address"].lower(), (0, ""))[0]:
            hosts[r["Address"].lower()] = (moment(r["LastSeen"]), r["HostName"])
    events, rows = [], []
    for r in named(tables, CLIENTS):
        address, guid = str(ipaddress.ip_address(bytes.fromhex(r["Address"]))), str(uuid.UUID(bytes_le=bytes.fromhex(r["RoleGuid"])))
        role, first, last, total, who = ROLE_NAMES.get(guid, ""), moment(r["InsertDate"]), moment(r["LastAccess"]), r["TotalAccesses"], r["AuthenticatedUserName"] or ""
        days = {int(k[3:]): v for k, v in r.items() if k.startswith("Day") and v}
        host = address + (f" ({hosts[address][1]})" if address in hosts else "")
        events.append({"t": last, "kind": "server-access", "what": "Reached this server" + (": " + role if role else ""), "who": who, "path": "", "host": address,
                       "detail": f"From {host}, {times(total)} since {said(first)}", "from": f"{name}, CLIENTS", "count": total, "first": first, "days": len(days), "role": role, "roleId": guid})
        year = datetime.fromtimestamp(first, timezone.utc).year
        date = lambda n: (datetime(year, 1, 1) + timedelta(days=n - 1)).strftime("%Y-%m-%d")
        text = f"{who or 'No account name'} from {host}: {times(total)}, first {said(first)}, last {said(last)}, {role or 'role ' + guid}"
        if not days:
            rows.append((last, text))
        elif len(days) <= 5:
            rows.append((last, {"text": text, "note": "Days: " + ", ".join(f"{date(n)} ({days[n]})" for n in sorted(days))}))
        else:
            most = max(sorted(days), key=lambda n: days[n])           # the first of the busiest
            rows.append((last, {"text": text, "note": f"On {len(days)} days, the busiest {date(most)} ({times(days[most])})"}))
    return events, rows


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

    def make(self, asked: dict, name: str, kind: str = "database") -> Path:
        """What the maker writes: SRUM's database, or one of User Access Logging's ("ual", "identity")."""
        (self.work / (name + ".json")).write_text(json.dumps(asked), encoding="utf-8")
        out = self.work / (name + (".dat" if kind == "database" else ".mdb"))
        told = node("make", self.work / (name + ".json"), out, kind)
        self.assertEqual(told["said"], "")
        self.assertEqual(told["size"], out.stat().st_size)
        return out

    def holds(self, wanted: dict, tables: dict, what: str):
        """Each table has the rows wanted, in order; a column that is not named is empty."""
        for name, rows in wanted.items():
            got = named(tables, name)
            self.assertEqual(len(got), len(rows), f"{what}: how many rows {name} has")
            for n, (w, g) in enumerate(zip(rows, got)):
                self.assertEqual({k: v for k, v in g.items() if v is not None}, {k: v for k, v in w.items() if v is not None}, f"{what}: row {n} of {name}")
        self.assertEqual(set(tables), set(wanted), what)

    def logged(self, got: dict, rows: dict, name: str):
        """What the page is given for Current.mdb, held against the rows Windows read from it."""
        tables = rows["tables"]
        events, listed = reached(tables, name)
        self.assertEqual((got["what"], got["programs"]), (LOG, []))
        self.assertEqual(got["records"], sum(len(t["rows"]) for t in tables.values()))
        key = lambda e: (e["t"], e["who"], e["host"], e["roleId"])
        self.assertEqual(sorted(got["events"], key=key), sorted(events, key=key))       # one for each row of CLIENTS, whole
        self.assertEqual([e["t"] for e in got["events"]], sorted(e["t"] for e in events))
        used = [(str(uuid.UUID(bytes_le=bytes.fromhex(r["RoleGuid"]))), moment(r["FirstSeen"]), moment(r["LastSeen"])) for r in named(tables, ROLE_ACCESS)]
        self.assertEqual(got["machine"], [{"label": "Server role in use", "value": f"{ROLE_NAMES.get(g, g)}, first seen {said(a)}, last seen {said(z)}", "from": f"{name}, ROLE_ACCESS"} for g, a, z in used])
        all_times = [e[k] for e in events for k in ("t", "first")] + [t for _, a, z in used for t in (a, z)]
        self.assertEqual((got["from"], got["to"]), (min(all_times), max(all_times)))
        self.assertIn("first or the last of many", got["notes"][0])
        self.assertIn("about once a day", got["notes"][1])
        self.assertEqual(len(got["notes"]), 2 + (len(listed) > 200), got["notes"])
        # The list: the 200 that reached the server last, newest first, each row whole.
        (one,) = got["lists"]
        self.assertEqual({k: v for k, v in one.items() if k != "rows"}, {"title": LIST, "who": "", "from": f"{name}, CLIENTS", "t": max(e["t"] for e in events)})
        text = lambda r: r["text"] if isinstance(r, dict) else r
        when, whole = {text(r): t for t, r in listed}, {text(r): r for _, r in listed}
        self.assertEqual(len(when), len(listed))
        self.assertEqual(len(one["rows"]), min(200, len(listed)))
        self.assertEqual(len({text(r) for r in one["rows"]}), len(one["rows"]))
        for r in one["rows"]:
            self.assertEqual(r, whole[text(r)])
            self.assertTrue(len(text(r)) <= 500 and (isinstance(r, str) or len(r["note"]) <= 120))     # the page keeps no more of a row
        shown = [when[text(r)] for r in one["rows"]]
        self.assertEqual(shown, sorted(shown, reverse=True))
        if len(listed) > 200:
            self.assertGreaterEqual(shown[-1], sorted((t for t, _ in listed), reverse=True)[199])
            self.assertEqual(got["notes"][2], f"The list has the 200 that reached the server last. Left out of it: {len(listed) - 200:,} earlier ones.")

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
        spoilt = node("harm", self.work / "SRUDB.dat", 1)
        self.assertGreater(spoilt["read"], 20)                       # most are still read in part
        self.assertGreater(spoilt["opened"], 20)                     # and opened in the viewer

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
        self.assertEqual(got["room"], dict(names=160, usage=4000, apps=2000, connections=400, ual=dict(clients=400, dns=120, roles=24), identity=dict(roles=40, system=4, years=8)))

    def test_the_maker_can_leave_it_open(self):
        got = node("read", self.make(dict(spec(), dirty=True), "made-open"))
        self.assertIn("dirty shutdown", got["notes"][-1])

    # ---- User Access Logging, on databases Windows wrote: these run anywhere
    def test_an_access_log_as_the_page_gets_it(self):
        got = node("read", self.work / "Current.mdb")
        self.logged(got, self.kept["Current.mdb"], "Current.mdb")
        events = got["events"]
        self.assertEqual((len(events), {e["kind"] for e in events}), (68, {"server-access"}))
        # The break-in: one outside address, first with no name, then an administrator, then the service account.
        outside = [e for e in events if e["host"] == OUTSIDE]
        self.assertEqual([e["who"] for e in outside], ["", "EXAMPLE\\administrator", SERVICE])
        self.assertEqual(outside[-1], {"t": at("2026-03-13 23:58:12"), "kind": "server-access", "what": "Reached this server: File Server", "who": SERVICE, "path": "",
                                       "host": OUTSIDE, "detail": "From 203.0.113.7, 412 times since 2026-03-11 22:41:07 UTC", "from": "Current.mdb, CLIENTS",
                                       "count": 412, "first": at("2026-03-11 22:41:07"), "days": 3, "role": "File Server", "roleId": FILE_SERVER})
        rows = got["lists"][0]["rows"]
        self.assertIn({"text": "EXAMPLE\\svc-backup from 203.0.113.7: 412 times, first 2026-03-11 22:41:07 UTC, last 2026-03-13 23:58:12 UTC, File Server",
                       "note": "Days: 2026-03-11 (37), 2026-03-12 (190), 2026-03-13 (185)"}, rows)
        self.assertIn({"text": "No account name from 203.0.113.7: 3 times, first 2026-03-11 22:40:51 UTC, last 2026-03-11 22:40:58 UTC, File Server", "note": "Days: 2026-03-11 (3)"}, rows)
        # A role no list has is given by its number, and is left out of the event's words.
        novak = next(e for e in events if e["who"] == "EXAMPLE\\p.novak")
        self.assertEqual((novak["what"], novak["role"], novak["roleId"]), ("Reached this server", "", LEDGER))
        self.assertTrue(next(r for r in rows if r["text"].startswith("EXAMPLE\\p.novak "))["text"].endswith(", role " + LEDGER))
        # Addresses of the longer kind are written the short way, and one the DNS table knows has its name.
        self.assertEqual({e["host"] for e in events if ":" in e["host"]}, {"::1", "2001:db8:20:30::15", "fe80::1c2d:3e4f:5a6b:7c8d"})
        self.assertTrue(next(e for e in events if e["host"] == "2001:db8:20:30::15")["detail"].startswith("From 2001:db8:20:30::15 (ws-okafor.example.test), "))
        self.assertEqual(sum(1 for e in events if e["who"] == ""), 2)            # a name that is not there, and one of no letters
        self.assertEqual(sum(1 for e in events if e["role"] == "Web Server"), sum(1 for r in named(self.kept["Current.mdb"]["tables"], CLIENTS) if r["RoleGuid"] == uuid.UUID(WEB_SERVER).bytes_le.hex()))

    def test_an_access_log_keeps_its_name(self):
        year = "{A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5E}.mdb"
        got = node("read", self.work / "Current.mdb", year)
        self.assertEqual({e["from"] for e in got["events"]}, {year + ", CLIENTS"})
        self.assertEqual((got["lists"][0]["from"], {f["from"] for f in got["machine"]}), (year + ", CLIENTS", {year + ", ROLE_ACCESS"}))

    def test_the_names_of_roles_as_the_page_gets_them(self):
        got = node("read", self.work / "SystemIdentity.mdb")
        tables = self.kept["SystemIdentity.mdb"]["tables"]
        self.assertEqual((got["what"], got["events"], got["lists"], got["programs"], got["from"], got["to"]), (LOG_NAMES, [], [], [], 0, 0))
        self.assertEqual(got["records"], sum(len(t["rows"]) for t in tables.values()))
        roles = [f for f in got["machine"] if f["label"] == "Server role"]
        self.assertEqual(roles, [{"label": "Server role", "value": f"{r['RoleName']} ({uuid.UUID(bytes_le=bytes.fromhex(r['RoleGuid']))})", "from": "SystemIdentity.mdb, ROLE_IDS"}
                                 for r in named(tables, ROLE_IDS)])
        self.assertEqual(len(roles), 15)
        self.assertIn(f"File Server ({FILE_SERVER})", [f["value"] for f in roles])
        self.assertIn(f"Example Ledger Service ({LEDGER})", [f["value"] for f in roles])          # a role no list has gets its name here
        rest = [(f["label"], f["value"], f["from"]) for f in got["machine"] if f["label"] != "Server role"]
        self.assertEqual(rest, [("Computer name", "FS01", "SystemIdentity.mdb, SYSTEM_IDENTITY"), ("Domain", "example.test", "SystemIdentity.mdb, SYSTEM_IDENTITY"),
                                ("Windows version", "10.0 build 20348", "SystemIdentity.mdb, SYSTEM_IDENTITY"),
                                ("Earlier computer name", "NEWSERVER, recorded 2024-06-03 09:30:12 UTC", "SystemIdentity.mdb, SYSTEM_IDENTITY")])
        self.assertEqual(len(got["notes"]), 2)
        self.assertIn("ROLE_ACCESS", got["notes"][0])
        for year in named(tables, CHAINED):
            self.assertIn(f"{year['Year']} in {year['FileName']}", got["notes"][1])

    def test_only_the_newest_accesses_become_events(self):
        whole, few = node("read", self.work / "Current.mdb"), node("few", self.work / "Current.mdb", 20)
        self.assertEqual(few["events"], whole["events"][-20:])
        self.assertEqual((few["machine"], few["records"]), (whole["machine"], whole["records"]))
        self.assertIn(f"{len(whole['events']) - 20} older events left out: only the newest 20 are kept.", few["notes"])
        # The reader holds no more than twice what it keeps, so with 400 rows it has thrown rows away many
        # times over by the end: what is left must still be the newest, in the same order.
        out = self.make(access_full(), "log-few", "ual")
        whole = node("read", out)
        for most in (1, 7, 199, 200, 399):
            few = node("few", out, most)
            self.assertEqual(few["events"], whole["events"][-most:], most)
            self.assertIn(f"{400 - most} older event{'' if most == 399 else 's'} left out: only the newest {most} are kept.", few["notes"])
            self.assertIn("The list has the 200 that reached the server last. Left out of it: 200 earlier ones.", few["notes"])

    # ---- the viewer, held against the rows Windows read
    def look(self, path, *asks):
        (self.work / "asks.json").write_text(json.dumps(asks), encoding="utf-8")
        return node("look", path, self.work / "asks.json")

    def ordered(self, view: dict, key, asked: dict | None = None):
        """The rows are in the order the view says they are."""
        column = [c["id"] for c in view["columns"]].index(view["sort"])
        values = [key(row["cells"][column]) for row in view["rows"]]
        self.assertEqual(values, sorted(values, reverse=view["desc"]), (asked, view["sort"]))

    def test_data_sent_in_the_viewer(self):
        tables = self.kept["SRUDB.dat"]["tables"]
        ids = {r["IdIndex"]: (r["IdType"], sid_text(bytes.fromhex(r["IdBlob"])) if r["IdType"] == 3 else bytes.fromhex(r["IdBlob"]).decode("utf-16-le").rstrip("\0")) for r in named(tables, IDS)}
        short = lambda n: ids[n][1].split("!")[2] if ids[n][1].startswith("!!") else ids[n][1]
        who = lambda n: {"S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE"}.get(ids[n][1], ids[n][1])
        hour = lambda r: round((r["TimeStamp"] - 25569) * 86400)
        net, apps = named(tables, NETWORK), named(tables, APPS)
        every = {"limit": 1000}
        views = self.look(self.work / "SRUDB.dat", {}, {"at": "sent", **every}, {"at": "hours", **every}, {"at": "hours", "filters": {"program": [RCLONE]}, **every}, {"at": "hours/" + RCLONE, **every}, {"at": "networks", **every}, {"at": "programs", **every},
                          {"at": "sent", "filters": {"account": [PERSON]}, **every}, {"at": "sent", "q": "RCLONE"}, {"at": "hours", "filters": {"from": [at("2026-03-13 00:00:00")], "to": [str(at("2026-03-13 23:59:59"))]}, **every}, {"at": "nowhere", "limit": "x", "offset": -4, "filters": None})
        top, sent, hours, one, same, networks, used, person, found, day, lost = views
        self.assertEqual([(b["at"], b["name"]) for b in top["branches"]], [("sent", "Data sent, by program"), ("hours", "Data sent, hour by hour"), ("networks", "Networks joined"), ("programs", "Programs that used the machine"), ("tables", "Tables")])
        self.assertEqual((top["rows"], top["total"], lost["rows"], lost["at"]), (sent["rows"][:200], sent["total"], top["rows"], ""))
        self.assertEqual([c["label"] for c in sent["columns"]], ["Program", "Account", "Sent", "Received", "Hours", "First", "Last"])

        total = {}
        for r in net:
            g = total.setdefault((short(r["AppId"]), who(r["UserId"])), [0, 0, set()])
            g[0] += int(r["BytesSent"]); g[1] += int(r["BytesRecvd"]); g[2].add(hour(r))
        wanted = {key: [a, b, len(t), min(t), max(t)] for key, (a, b, t) in total.items()}
        self.assertEqual({tuple(row["cells"][:2]): row["cells"][2:] for row in sent["rows"]}, wanted)
        self.assertEqual(sent["total"], len(wanted))
        self.ordered(sent, int)
        self.assertEqual((sent["rows"][0]["cells"][:3], sent["rows"][0]["at"]), ([RCLONE, PERSON, RCLONE_SENT], "hours/" + RCLONE))      # a click leads to its hours
        self.assertEqual({tuple(row["cells"][:2]) for row in person["rows"]}, {key for key in wanted if key[1] == PERSON})
        self.assertEqual([row["cells"][0] for row in found["rows"]], [RCLONE])

        row_of = lambda r: (hour(r), short(r["AppId"]), who(r["UserId"]), int(r["BytesSent"]), int(r["BytesRecvd"]))
        cells = lambda view: sorted(tuple(row["cells"][:5]) for row in view["rows"])
        self.assertEqual(hours["total"], len(net))
        pages = self.look(self.work / "SRUDB.dat", *[{"at": "hours", "offset": o, "limit": 100} for o in range(0, len(net) + 100, 100)])
        self.assertEqual(sorted(tuple(row["cells"][:5]) for v in pages for row in v["rows"]), sorted(map(row_of, net)))      # the pages add up to the whole
        self.assertEqual([row["cells"][0] for v in pages for row in v["rows"]], sorted(map(hour, net), reverse=True))
        ours = sorted(row_of(r) for r in net if short(r["AppId"]) == RCLONE)
        self.assertEqual((cells(one), cells(same)), (ours, ours))
        self.assertEqual([c["name"] for c in same["crumbs"]], ["SRUM database", "Data sent, hour by hour", "rclone.exe"])
        self.assertEqual([f["id"] for f in same["filters"]], ["account"])
        self.assertEqual(cells(day), sorted(row_of(r) for r in net if day_of(hour(r)) == day_of("2026-03-13"))[:1000])
        self.assertEqual({row["cells"][5] for row in hours["rows"]} - {"By wire", "Over Wi-Fi", "By Wi-Fi"}, set())

        # The filter lists programs by what they sent, the most first, and no more than sixty.
        options = next(f for f in sent["filters"] if f["id"] == "program")["options"]
        by_program = {}
        for (program, _), (a, *_rest) in wanted.items():
            by_program[program] = by_program.get(program, 0) + a
        self.assertEqual((options[0]["value"], options[0]["label"]), (RCLONE, "rclone.exe"))
        self.assertEqual([by_program[o["value"]] for o in options], sorted(by_program.values(), reverse=True)[:60])
        self.assertEqual(sum(o["n"] for o in next(f for f in hours["filters"] if f["id"] == "account")["options"]), len(net))

        work = {}
        for r in apps:
            g = work.setdefault((short(r["AppId"]), who(r["UserId"])), [0, 0, 0])
            for i, name in enumerate(("CycleTime", "BytesRead", "BytesWritten")):
                g[i] += int(r["Foreground" + name]) + int(r["Background" + name])
        self.assertEqual({tuple(row["cells"][:2]): (row["cells"][2], *row["cells"][3:5]) for row in used["rows"]}, {key: (int(c / 1e8 + .5) / 10, r, w) for key, (c, r, w) in work.items()})
        self.ordered(used, float)
        starts = {int(r["ConnectStartTime"]) // 10_000_000 - 11644473600 for r in named(tables, CONNECTED)}
        self.assertEqual({row["cells"][0] for row in networks["rows"]}, starts)

    def test_sorting_by_every_column(self):
        for name, ways in (("SRUDB.dat", ("sent", "hours", "networks", "programs", "tables/" + NETWORK)), ("Current.mdb", ("clients", "roles", "names", "tables/CLIENTS"))):
            plain = self.look(self.work / name, *[{"at": way, "limit": 1000} for way in ways])
            asks = [{"at": way, "sort": c["id"], "desc": desc, "limit": 1000} for way, view in zip(ways, plain) for c in view["columns"] for desc in (True, False)]
            for asked, view in zip(asks, self.look(self.work / name, *asks)):
                self.assertEqual((view["sort"], view["desc"]), (asked["sort"], asked["desc"]))
                column = next(c for c in view["columns"] if c["id"] == view["sort"])
                self.assertEqual(view["total"], next(v["total"] for way, v in zip(ways, plain) if way == asked["at"]))
                if column["type"] in ("time", "size", "number") and column["id"] != "start" and not any(row["cells"][view["columns"].index(column)] == "" for row in view["rows"]):
                    self.ordered(view, float, asked)

    def test_any_table_in_the_viewer(self):
        """Every table Windows read is there, with every row, in its order. Times, names and bytes are shown as words;
        a number is held against Windows' own."""
        for name in ("SRUDB.dat", "Current.mdb", "SystemIdentity.mdb"):
            tables = self.kept[name]["tables"]
            views = self.look(self.work / name, {"at": "tables"}, *[{"at": "tables/" + t, "offset": o, "limit": 1000} for t in tables for o in (0, 1000)])
            notes = {b["at"][7:]: b["note"] for b in views[0]["branches"]}
            for i, (t, table) in enumerate(tables.items()):
                with self.subTest(f"{name}, {t}"):
                    n = len(table["rows"])
                    self.assertEqual(notes[t], f"{n:,} row{'' if n == 1 else 's'}")
                    first, second = views[1 + i * 2:3 + i * 2]
                    rows = first["rows"] + second["rows"]
                    self.assertEqual((first["total"], len(rows)), (n, min(n, 2000)))
                    theirs = [c[0] for c in table["columns"]]
                    for k, c in enumerate(first["columns"]):
                        kind = table["columns"][theirs.index(c["id"])][1]
                        if c["type"] in ("number", "size") and kind in (2, 3, 4, 5, 14, 15, 17):
                            self.assertEqual([str(row["cells"][k]) for row in rows], ["" if r[theirs.index(c["id"])] is None else str(r[theirs.index(c["id"])]) for r in table["rows"][:2000]], c["id"])
        network = self.look(self.work / "SRUDB.dat", {"at": "tables/" + NETWORK, "q": "rclone.exe", "limit": 1000})[0]
        self.assertEqual({row["cells"][[c["id"] for c in network["columns"]].index("AppId")] for row in network["rows"]}, {RCLONE})      # its number, turned into its name
        more = {m["label"]: m["value"] for m in network["rows"][0]["more"]}
        self.assertTrue(more["AppId, as stored"].isdigit())
        self.assertEqual(more["UserId"], PERSON)

    def test_an_access_log_in_the_viewer(self):
        events, _ = reached(self.kept["Current.mdb"]["tables"], "Current.mdb")
        top, only, outside = self.look(self.work / "Current.mdb", {"limit": 1000}, {"filters": {"role": ["Web Server"]}, "limit": 1000}, {"q": OUTSIDE})
        self.assertEqual([b["name"] for b in top["branches"]], ["Accounts and addresses that reached this server", "Roles in use", "Names of addresses", "Tables"])
        row_of = lambda e: (e["t"], e["first"], e["who"] or "No account name", e["host"], e["role"] or e["roleId"], e["count"], e["days"])
        cells = lambda view: sorted((*row["cells"][:4], *row["cells"][5:]) for row in view["rows"])
        self.assertEqual(cells(top), sorted(map(row_of, events)))
        self.assertEqual(cells(only), sorted(row_of(e) for e in events if e["role"] == "Web Server"))
        self.assertEqual(cells(outside), sorted(row_of(e) for e in events if e["host"] == OUTSIDE))
        self.ordered(top, int)
        days = next(m["value"] for m in outside["rows"][0]["more"] if m["label"] == "On each day").split("\n")
        self.assertEqual(len(days), outside["rows"][0]["cells"][7])
        self.assertTrue(all(d.startswith("2026-03-") for d in days))
        roles = self.look(self.work / "SystemIdentity.mdb", {"limit": 1000})[0]
        wanted = [(r["RoleName"], str(uuid.UUID(bytes_le=bytes.fromhex(r["RoleGuid"])))) for r in named(self.kept["SystemIdentity.mdb"]["tables"], ROLE_IDS)]
        self.assertEqual([tuple(row["cells"]) for row in roles["rows"]], wanted)                      # only the roles this file names

    def test_the_viewer_opens_only_what_it_knows(self):
        self.assertIsNone(self.look(self.work / "older.dat", {}))
        (self.work / "nothing").write_bytes(b"")
        self.assertIsNone(self.look(self.work / "nothing", {}))
        empty = self.look(self.make({}, "empty-look"), {}, {"at": "sent"}, {"at": "tables"})
        self.assertEqual((empty[0]["total"], empty[0]["rows"], empty[1]["total"]), (0, [], 0))
        self.assertGreater(len(empty[2]["branches"]), 4)

    # ---- User Access Logging, the maker: these run anywhere
    def test_the_reader_reads_the_access_log_the_maker_was_asked_for(self):
        asked = access()
        out = self.make(asked, "log-made", "ual")
        ours = node("rows", out)
        self.assertEqual((ours["lost"], ours["page"], ours["state"]), (NOT_LOST, 4096, "clean shutdown"))
        self.holds(access_rows(asked), ours["tables"], "log-made, by the reader")
        data = out.read_bytes()                 # the maker starts from a database Windows wrote: it names nobody either
        self.assertEqual(names_of_this_machine(data), [])
        self.assertEqual(data[216:232] + data[36:52], bytes(32))
        got = node("read", out)
        self.logged(got, ours, "log-made.mdb")
        events = {(e["who"], e["host"]): e for e in got["events"]}
        self.assertEqual(len(events), len(asked["clients"]))
        self.assertEqual(events[SERVICE, OUTSIDE], {"t": at("2026-03-13 23:58:12"), "kind": "server-access", "what": "Reached this server: File Server", "who": SERVICE, "path": "",
                                                   "host": OUTSIDE, "detail": "From 203.0.113.7, 412 times since 2026-03-11 22:41:07 UTC", "from": "log-made.mdb, CLIENTS",
                                                   "count": 412, "first": at("2026-03-11 22:41:07"), "days": 3, "role": "File Server", "roleId": FILE_SERVER})
        self.assertEqual(events["", OUTSIDE]["detail"], "From 203.0.113.7, 3 times since 2026-03-11 22:40:51 UTC")
        self.assertEqual(events["", "198.51.100.23"]["detail"], "From 198.51.100.23, 1 time since 2026-02-02 03:14:15 UTC")
        self.assertEqual((events["EXAMPLE\\FS01$", "::1"]["count"], events["EXAMPLE\\FS01$", "::1"]["days"]), (1728, 2))
        self.assertEqual(events["EXAMPLE\\m.okafor", "fe80::1c2d:3e4f:5a6b:7c8d"]["what"], "Reached this server: Print and Document Services")
        self.assertTrue(events["EXAMPLE\\m.okafor", "2001:db8:20:30::15"]["detail"].startswith("From 2001:db8:20:30::15 (ws-okafor.example.test), 7,854 times since "))
        self.assertTrue(events["EXAMPLE\\m.okafor", "fe80::1c2d:3e4f:5a6b:7c8d"]["detail"].startswith("From fe80::1c2d:3e4f:5a6b:7c8d (laptop-okafor.example.test), 3 times since "))
        self.assertTrue(events["EXAMPLE\\staff000", "10.20.31.10"]["detail"].startswith("From 10.20.31.10 (ws010.example.test), "))
        self.assertTrue(events["EXAMPLE\\staff001", "10.20.31.11"]["detail"].startswith("From 10.20.31.11, 21 times since "))
        self.assertEqual((events["EXAMPLE\\p.novak", "10.20.30.41"]["what"], events["EXAMPLE\\p.novak", "10.20.30.41"]["count"]), ("Reached this server", 140_000))

    def test_the_maker_writes_a_row_as_windows_does(self):
        """Byte for byte. The kept databases hold some of the rows that access() and identity() ask for, written by
        Windows: a name, no name and a name of no letters, both kinds of address, a DNS row with and without a name."""
        for kept, kind, asked, same in (("Current.mdb", "ual", access(), SAME_IN_CURRENT), ("SystemIdentity.mdb", "identity", identity(), SAME_IN_IDENTITY)):
            windows, ours = records((self.work / kept).read_bytes()), records(self.make(asked, "same-" + kind, kind).read_bytes())
            for what, marks in same:
                theirs = [r for r in windows if all(mark in r for mark in marks)]
                self.assertEqual(len(theirs), 1, what)
                self.assertIn(theirs[0], ours, f"{kept}: {what}, {theirs[0].hex()}")

    def test_the_maker_and_the_reader_know_the_same_roles(self):
        """Each has the list of roles Windows has, typed out twice. With no roles asked for, the maker names them all."""
        (self.work / "roles.json").write_text("{}", encoding="utf-8")
        told = node("make", self.work / "roles.json", self.work / "roles.mdb", "identity")
        names = told["roles"]
        self.assertEqual((len(names), len(set(names)), names[0]), (21, 21, "File Server"))
        asked = dict(clients=[dict(user=f"EXAMPLE\\u{i}", address=f"10.0.0.{i + 1}", role=name, first=at("2026-03-01 00:00:00") + i) for i, name in enumerate(names)])
        events = node("read", self.make(asked, "log-roles", "ual"))["events"]
        self.assertEqual([e["what"] for e in events], ["Reached this server: " + name for name in names])
        self.assertEqual(len({e["roleId"] for e in events}), 21)
        for guid, name in ROLE_NAMES.items():
            self.assertEqual(events[names.index(name)]["roleId"], guid)
        facts = node("read", self.work / "roles.mdb")["machine"]
        self.assertEqual(facts, [{"label": "Server role", "value": f"{name} ({e['roleId']})", "from": "roles.mdb, ROLE_IDS"} for name, e in zip(names, events)])

    def test_the_reader_reads_the_role_names_the_maker_was_asked_for(self):
        asked = identity()
        out = self.make(asked, "names-made", "identity")
        ours = node("rows", out)
        self.assertEqual((ours["lost"], ours["page"], ours["state"]), (NOT_LOST, 4096, "clean shutdown"))
        self.holds(identity_rows(asked), ours["tables"], "names-made, by the reader")
        self.assertEqual(names_of_this_machine(out.read_bytes()), [])
        got = node("read", out)
        self.assertEqual((got["what"], got["records"], got["events"], got["lists"]), (LOG_NAMES, 7, [], []))
        self.assertEqual([(f["label"], f["value"]) for f in got["machine"]],
                         [("Server role", f"File Server ({FILE_SERVER})"), ("Server role", f"Web Server ({WEB_SERVER})"), ("Server role", f"Example Ledger Service ({LEDGER})"),
                          ("Computer name", "FS01"), ("Domain", "example.test"), ("Windows version", "10.0 build 26100"), ("Earlier computer name", "NEWSERVER, recorded 2024-06-03 09:30:12 UTC")])
        self.assertIn("2025 in {7D3E9A10-4C2B-4F8A-B6D5-0E1F2A3B4C5D}.mdb, 2026 in {A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5E}.mdb", got["notes"][1])

    def test_full_and_empty_access_logs(self):
        asked = access_full()
        out = self.make(asked, "log-full", "ual")
        ours = node("rows", out)
        self.assertEqual({name: len(t["rows"]) for name, t in ours["tables"].items()}, {CLIENTS: 400, DNS: 120, ROLE_ACCESS: 24, MACHINES: 0})
        self.holds(access_rows(asked), ours["tables"], "log-full, by the reader")
        got = node("read", out)
        self.logged(got, ours, "log-full.mdb")
        self.assertEqual((len(got["events"]), len(got["lists"][0]["rows"]), len(got["machine"])), (400, 200, 24))
        self.assertEqual(got["notes"][2], "The list has the 200 that reached the server last. Left out of it: 200 earlier ones.")
        self.assertEqual([e["who"] for e in got["events"]], [f"EXAMPLE\\u{i:03d}" for i in range(400)])
        self.assertEqual(got["lists"][0]["rows"][0]["text"][:22], "EXAMPLE\\u399 from 2001")

        asked = identity_full()
        ours = node("rows", self.make(asked, "names-full", "identity"))
        self.assertEqual({name: len(t["rows"]) for name, t in ours["tables"].items()}, {ROLE_IDS: 40, IDENTITY: 4, CHAINED: 8})
        self.holds(identity_rows(asked), ours["tables"], "names-full, by the reader")

        out = self.make({}, "log-none", "ual")
        self.assertEqual({len(t["rows"]) for t in node("rows", out)["tables"].values()}, {0})
        got = node("read", out)
        self.assertEqual((got["what"], got["records"], got["events"], got["lists"], got["machine"], got["from"], got["to"]), (LOG, 0, [], [], [], 0, 0))
        out = self.make(dict(roles=[]), "names-none", "identity")
        self.assertEqual({len(t["rows"]) for t in node("rows", out)["tables"].values()}, {0})
        got = node("read", out)
        self.assertEqual((got["what"], got["records"], got["events"], got["machine"]), (LOG_NAMES, 0, [], []))

    def test_every_page_of_an_access_log_adds_up(self):
        for name, kind, asked in (("sum-log", "ual", access()), ("sum-log-full", "ual", access_full()), ("sum-log-none", "ual", {}), ("sum-log-open", "ual", dict(access(), dirty=True)),
                                  ("sum-names", "identity", identity()), ("sum-names-full", "identity", identity_full()), ("sum-names-none", "identity", dict(roles=[]))):
            self.assertEqual(wrong_pages(self.make(asked, name, kind).read_bytes()), [], name)
        got = node("read", self.work / "sum-log-open.mdb")
        self.assertIn("dirty shutdown", got["notes"][2])
        self.assertEqual(len(got["events"]), len(access()["clients"]))

    def test_the_maker_says_when_an_access_log_cannot_be_written(self):
        one = dict(user="EXAMPLE\\u000", address="10.0.0.1", first=at("2026-03-12 21:00:00"))
        who = "EXAMPLE\\u000 from 10.0.0.1"
        for kind, asked, sentence in (
                ("ual", dict(clients=[one] * 401), "There is room for 400 rows of clients; 401 were given."),
                ("ual", dict(dns=[dict(address="10.0.0.1", host="a.example.test", last=1)] * 121), "There is room for 120 rows of DNS names; 121 were given."),
                ("ual", dict(roles=[dict(role="File Server", first=1)] * 25), "There is room for 24 roles in use; 25 were given."),
                ("ual", dict(clients=[dict(one, address="300.1.1.1")]), '"300.1.1.1" is not an address.'),
                ("ual", dict(clients=[dict(one, address="fe80::1::2")]), '"fe80::1::2" is not an address.'),
                ("ual", dict(clients=[dict(one, address="1:2:3:4:5:6:7")]), '"1:2:3:4:5:6:7" is not an address.'),
                ("ual", dict(clients=[dict(one, address="ws041.example.test")]), '"ws041.example.test" is not an address.'),
                ("ual", dict(clients=[dict(one, role="Nonsense")]), '"Nonsense" is not a role this knows by name, and not a GUID.'),
                ("ual", dict(clients=[dict(user="EXAMPLE\\u000", address="10.0.0.1")]), f"A time is missing: when {who} first reached the server."),
                ("ual", dict(clients=[dict(one, last="soon")]), f'"soon" is not a time: when {who} last did.'),
                ("ual", dict(clients=[dict(one, days={"400": 1})]), f"400 is not a day of the year: a day of {who}."),
                ("ual", dict(clients=[dict(one, days={str(d): 1 for d in range(1, 150)})]), f"The row of {who}, with 149 days, is 6 bytes too long for its row."),
                ("ual", dict(dns=[dict(address="10.0.0.1", host="a.example.test")]), "A time is missing: when 10.0.0.1 was last seen with its name."),
                ("ual", dict(dns=[dict(address="1" * 41, host="a.example.test", last=1)]), f'"{"1" * 41}" is not an address the DNS table can hold: 1 to 40 letters fit.'),
                ("ual", dict(dns=[dict(address="10.0.0.1", host="h" * 128, last=1)]), "The name of 10.0.0.1 is too long for the DNS table: 127 letters fit."),
                ("ual", dict(roles=[dict(role="File Server")]), "A time is missing: when a role was first used."),
                ("identity", dict(roles=[dict(role=LEDGER)]), f"The role {LEDGER} needs a name."),
                ("identity", dict(roles=["File Server"] * 41), "There is room for 40 roles with names; 41 were given."),
                ("identity", dict(roles=[dict(role=LEDGER, name="n" * 65)]), "A role's name is too long: 64 letters fit."),
                ("identity", dict(system=[dict(t=1, host="FS01")] * 5), "There is room for 4 rows about the server; 5 were given."),
                ("identity", dict(system=[dict(t=1, host="h" * 65)]), "The server's name is too long: 64 letters fit."),
                ("identity", dict(system=[dict(host="FS01")]), "A time is missing: when the server started."),
                ("identity", dict(years=[dict(year=2025, file="f" * 51)]), "A year's file name is too long: 50 letters fit."),
                ("identity", dict(years=[dict(year=2025, file="f.mdb")] * 9), "There is room for 8 years; 9 were given.")):
            (self.work / "no.json").write_text(json.dumps(asked), encoding="utf-8")
            got = node("make", self.work / "no.json", self.work / "no.mdb", kind)
            self.assertEqual((got["said"], got["size"]), (sentence, 0))
            self.assertFalse((self.work / "no.mdb").exists())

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

    @unittest.skipUnless(WINDOWS, "Needs Windows: esent.dll and esentutl.exe")
    def test_access_logs_windows_writes_afresh(self):
        """At each size of page: 1,508 accounts and addresses, each with a count for many days, so a tree of
        two levels and rows of many sizes. Every row must be as Windows reads it back."""
        for page, form in ((4096, 0), (8192, 0), (32768, 0), (16384, 8020)):
            with self.subTest(page=page, format=form):
                out = self.work / f"fresh{page}.mdb"
                engine(out, "--ual", 1500, "--page", page, "--format", form, "--rows", self.work / "fresh.json")
                windows = json.loads((self.work / "fresh.json").read_text(encoding="utf-8"))
                ours = node("rows", out)
                self.same_rows(windows, ours, f"access log, {page} to a page")
                self.assertEqual((len(windows["tables"][CLIENTS]["rows"]), len(windows["tables"][CLIENTS]["columns"])), (1508, 374))
                self.assertGreaterEqual(ours["levels"][CLIENTS], 2)
                self.assertEqual(ours["revision"], 20 if form else 300)
                told = esentutl("-mh", out)
                self.assertIn("State: Clean Shutdown", told)
                self.assertIn(f"cbDbPage: {page}", told)
                self.assertIn("Integrity check successful", esentutl("-g", out))
                if page == 4096:
                    whole = node("read", out)
                    self.logged(whole, windows, out.name)
                    self.assertEqual(node("few", out, 300)["events"], whole["events"][-300:])
                out.unlink()
        out = self.work / "fresh-names.mdb"
        engine(out, "--identity", "--page", 32768, "--rows", self.work / "fresh.json")
        windows = json.loads((self.work / "fresh.json").read_text(encoding="utf-8"))
        self.same_rows(windows, node("rows", out), "role names, 32768 to a page")
        self.assertEqual(len(windows["tables"][ROLE_IDS]["rows"]), 15)
        self.assertIn("Integrity check successful", esentutl("-g", out))

    @unittest.skipUnless(WINDOWS, "Needs Windows: esent.dll and esentutl.exe")
    def test_windows_opens_the_access_logs_the_maker_writes(self):
        for name, kind, asked, wanted in (("w-log", "ual", access(), access_rows), ("w-log-full", "ual", access_full(), access_rows), ("w-log-none", "ual", {}, access_rows),
                                          ("w-names", "identity", identity(), identity_rows), ("w-names-full", "identity", identity_full(), identity_rows),
                                          ("w-names-none", "identity", dict(roles=[]), identity_rows)):
            with self.subTest(name=name):
                out = self.make(asked, name, kind)
                before = hashlib.sha256(out.read_bytes()).hexdigest()
                windows = engine_rows(out)
                self.holds(wanted(asked), windows["tables"], f"{name}, by Windows")
                self.same_rows(windows, node("rows", out), name)
                self.assertIn("Integrity check successful", esentutl("-g", out))
                told = esentutl("-mh", out)
                self.assertIn("State: Clean Shutdown", told)
                self.assertNotIn("mismatch", told.lower())
                self.assertEqual(hashlib.sha256(out.read_bytes()).hexdigest(), before)      # Windows only read it
        for name, kind, asked in (("w-log-open", "ual", dict(access(), dirty=True)), ("w-names-open", "identity", dict(identity(), dirty=True))):
            self.assertIn("State: Dirty Shutdown", esentutl("-mh", self.make(asked, name, kind)))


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
