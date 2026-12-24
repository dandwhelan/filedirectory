"""Writes a made-up SRUDB.dat with Windows' own database engine, to test docs/evidence/srum.js.

SRUDB.dat is an ESE database (the same kind as Windows Search and Active Directory use), and esent.dll is
the engine every Windows has. This script asks it, through ctypes, to make a database with the real SRUM
table and column names, fills it with made-up programs, and can read any such database back the way
Windows reads it. Windows only; nothing to install. Every name and number in it is made up.

It writes the two databases of User Access Logging the same way (a Windows Server keeps them in
C:\\Windows\\System32\\LogFiles\\Sum): Current.mdb, who reached the server, and SystemIdentity.mdb, the
names of its roles.

    python tools/evidence/make_srum.py out.dat                       the story: 60 days, about 11,500 rows
    python tools/evidence/make_srum.py out.dat --page 32768 --wide 1200 --rows rows.json
    python tools/evidence/make_srum.py small.dat --days 3 --blank    small enough to keep
    python tools/evidence/make_srum.py out.dat --usage usage.json    your own rows, see below
    python tools/evidence/make_srum.py Current.mdb --ual 2000        a made-up server's User Access Logging
    python tools/evidence/make_srum.py SystemIdentity.mdb --identity the names of its roles
    python tools/evidence/make_srum.py --read some.dat               print its rows as Windows reads them
    python tools/evidence/make_srum.py --skeleton                    what docs/evidence/srum.make.js writes over

--page   4096, 8192, 16384 or 32768 bytes to a page.
--wide   also adds a table that is not in a real SRUDB.dat, "MadeUpTypes", with a column of every type,
         long and packed values, several values in one column, and keys long enough that its tree is
         several levels deep. It is there to test the reader, not to look like SRUM.
--only-wide  nothing but that table: an ESE database that is not a SRUDB.dat.
--rows   writes every row of every table, as Windows itself reads them back, to a JSON file:
         { "page": 4096, "tables": { name: { "columns": [[name, type], ...], "rows": [[...], ...] } } }.
         A 64-bit whole number is a string, bytes are hex, a column that can hold several values is a list.
--usage  a JSON list of network use to write instead of the story, one row per program and hour:
         [{ "t": "2026-03-12 21:00:00", "path": "\\Device\\HarddiskVolume3\\Users\\Public\\rclone.exe",
            "sid": "S-1-5-21-1004336348-1177238915-682003330-1001", "sent": 1900000000, "received": 250000 }]
         "t" is UTC, or Unix seconds; "kind" is 1 for a service's name and 2 for a Store app's.
--ual    Current.mdb: the made-up break-in and this many more rows of ordinary staff. --page, --rows,
         --format and --blank work as for SRUM.
--identity  SystemIdentity.mdb: the server's roles by name, the machine, and which file holds which year.
--format the engine's number for the Windows whose way of writing a file to use: 8020 is the first
         Windows 10, which packs long values with LZ77 and numbers them in 32 bits. Left out, it is
         this Windows' own; Windows 11 packs with LZ4 and numbers in 64 bits.
--blank  The first page of an ESE file has room for the name of the computer that made it, and holds
         its version of Windows. This writes zeros over both, puts the page's checksum right, and then
         looks through the whole file for this computer's name and this account's name, as ASCII and
         as UTF-16. It stops if either is there. Check the result with
         esentutl /mh out.dat  and  esentutl /g out.dat
--skeleton  A browser cannot run esent.dll, so srum.make.js carries three small databases made here
         (SRUDB.dat, Current.mdb, SystemIdentity.mdb): every table, with rows of nothing in them. It
         writes its rows over those. This makes the databases, takes out what the page can work out
         again (each page's checksum, and for SRUM each row's number), packs each as an LZ4 block and
         puts them in srum.make.js between the two "skeleton" lines.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import ipaddress
import json
import os
import random
import struct
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ---- the column types of the engine (JET_coltyp)
BIT, UBYTE, SHORT, LONG, CURRENCY, SINGLE, DOUBLE, DATETIME, BINARY, TEXT, LONGBINARY, LONGTEXT = range(1, 13)
ULONG, LONGLONG, GUID, USHORT = 14, 15, 16, 17
PACK = {UBYTE: "<B", SHORT: "<h", LONG: "<i", CURRENCY: "<q", SINGLE: "<f", DOUBLE: "<d", DATETIME: "<d",
        ULONG: "<I", LONGLONG: "<q", USHORT: "<H"}
FIXED, TAGGED, NOT_NULL, AUTO, MANY, PACKED = 0x1, 0x2, 0x4, 0x10, 0x400, 0x80000  # JET_bitColumn...
UNICODE, ANSI = 1200, 1252

NETWORK = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
APPS = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"
CONNECTED = "{DD6636C4-8929-4683-974E-22C046A43763}"
TIMELINE = "{5C8CF1C7-7257-4F13-B223-970EF5939312}"
IDS = "SruDbIdMapTable"
TYPES = "MadeUpTypes"

_ROW = [("AutoIncId", LONG, AUTO), ("TimeStamp", DATETIME, 0), ("AppId", LONG, 0), ("UserId", LONG, 0)]
# The tables a real SRUDB.dat has, with their real column names. The types are the ones the public tools
# report; the indexes are ours (a real one has more of them, and the reader does not use them).
TABLES = {
    IDS: [("IdType", UBYTE, 0), ("IdIndex", LONG, AUTO), ("IdBlob", LONGBINARY, 0)],
    NETWORK: _ROW + [("InterfaceLuid", LONGLONG, 0), ("L2ProfileId", ULONG, 0), ("L2ProfileFlags", ULONG, 0),
                     ("BytesSent", LONGLONG, 0), ("BytesRecvd", LONGLONG, 0)],
    APPS: _ROW + [("ForegroundCycleTime", LONGLONG, 0), ("BackgroundCycleTime", LONGLONG, 0), ("FaceTime", LONGLONG, 0),
                  ("ForegroundContextSwitches", ULONG, 0), ("BackgroundContextSwitches", ULONG, 0),
                  ("ForegroundBytesRead", LONGLONG, 0), ("ForegroundBytesWritten", LONGLONG, 0),
                  ("ForegroundNumReadOperations", ULONG, 0), ("ForegroundNumWriteOperations", ULONG, 0),
                  ("ForegroundNumberOfFlushes", ULONG, 0),
                  ("BackgroundBytesRead", LONGLONG, 0), ("BackgroundBytesWritten", LONGLONG, 0),
                  ("BackgroundNumReadOperations", ULONG, 0), ("BackgroundNumWriteOperations", ULONG, 0),
                  ("BackgroundNumberOfFlushes", ULONG, 0)],
    CONNECTED: _ROW + [("InterfaceLuid", LONGLONG, 0), ("L2ProfileId", ULONG, 0), ("ConnectedTime", ULONG, 0),
                       ("ConnectStartTime", LONGLONG, 0), ("L2ProfileFlags", ULONG, 0)],
    TIMELINE: _ROW + [("Flags", LONG, 0), ("EndTime", LONGLONG, 0), ("DurationMS", LONG, 0), ("SpanMS", LONG, 0),
                      ("TimelineEnd", LONG, 0), ("InFocusTimeline", LONGLONG, 0), ("UserInputTimeline", LONGLONG, 0),
                      ("CompRenderedTimeline", LONGLONG, 0), ("AudioInTimeline", LONGLONG, 0), ("AudioOutTimeline", LONGLONG, 0),
                      ("CpuTimeline", LONGLONG, 0), ("DiskTimeline", LONGLONG, 0), ("NetworkTimeline", LONGLONG, 0),
                      ("InFocusS", LONG, 0), ("PSMForegroundS", LONG, 0), ("UserInputS", LONG, 0), ("CompRenderedS", LONG, 0),
                      ("AudioInS", LONG, 0), ("AudioOutS", LONG, 0), ("Cycles", LONGLONG, 0), ("DiskRaw", LONGLONG, 0),
                      ("NetworkBytesRaw", LONGLONG, 0), ("KeyboardInputS", LONG, 0), ("MouseInputS", LONG, 0)],
}
# User Access Logging. The table and column names are the real ones. The types are what the public tools
# say where they say: a DateTime column holds a FILETIME (not days, as in SRUM), an address in CLIENTS is
# 4 or 16 bytes, an account's name is long text, a day's count is 16 bits. The rest are ours. A table can
# have 127 columns of a fixed size at most, so the 366 days cannot be among them: they are tagged, which
# also means a row holds only the days it has a count for.
CLIENTS, DNS, ROLE_ACCESS, MACHINES = "CLIENTS", "DNS", "ROLE_ACCESS", "VIRTUALMACHINES"
ROLE_IDS, IDENTITY, CHAINED = "ROLE_IDS", "SYSTEM_IDENTITY", "CHAINED_DATABASES"
_NAME = lambda name, most=255: (name, TEXT, 0, most, UNICODE, None)
UAL_TABLES = {
    CLIENTS: [("RoleGuid", GUID, 0), ("TenantId", GUID, 0), ("TotalAccesses", ULONG, 0), ("InsertDate", DATETIME, 0),
              ("LastAccess", DATETIME, 0), ("Address", BINARY, 0, 16, 0, None),
              ("AuthenticatedUserName", LONGTEXT, 0, 0, UNICODE, None), ("ClientName", LONGTEXT, 0, 0, UNICODE, None)]
             + [(f"Day{n}", USHORT, TAGGED) for n in range(1, 367)],
    DNS: [("LastSeen", DATETIME, 0), _NAME("Address", 80), _NAME("HostName")],
    ROLE_ACCESS: [("RoleGuid", GUID, 0), ("FirstSeen", DATETIME, 0), ("LastSeen", DATETIME, 0)],
    MACHINES: [("VmGuid", GUID, 0), ("BIOSGuid", GUID, 0), ("CreationTime", DATETIME, 0), ("LastSeenActive", DATETIME, 0), _NAME("SerialNumber")],
}
IDENTITY_TABLES = {
    ROLE_IDS: [("RoleGuid", GUID, 0), _NAME("ProductName"), _NAME("RoleName")],
    IDENTITY: [("CreationTime", DATETIME, 0), ("PhysicalProcessorCount", ULONG, 0), ("CoresPerPhysicalProcessor", ULONG, 0),
               ("LogicalProcessorsPerPhysicalProcessor", ULONG, 0), ("MaximumMemory", LONGLONG, 0), ("OSMajor", ULONG, 0),
               ("OSMinor", ULONG, 0), ("OSBuildNumber", ULONG, 0), ("OSPlatformId", ULONG, 0), ("ServicePackMajor", ULONG, 0),
               ("ServicePackMinor", ULONG, 0), ("OSSuiteMask", ULONG, 0), ("OSProductType", ULONG, 0), ("OSCurrentTimeZone", LONG, 0),
               ("OSDaylightInEffect", BIT, 0), _NAME("SystemManufacturer", 128), _NAME("SystemProductName", 128),
               _NAME("SystemSMBIOSUUID", 128), _NAME("SystemSerialNumber", 128), _NAME("SystemDNSHostName", 128),
               _NAME("SystemDomainName", 128), _NAME("OSSerialNumber", 128), _NAME("OSCountryCode", 128), _NAME("OSLastBootUpTime", 128)],
    CHAINED: [("Year", LONG, 0), _NAME("FileName")],
}
# The roles a server can have, as the public tools list them (KStrike, and CrowdStrike's write-up).
ROLES = {
    "10a9226f-50ee-49d8-a393-9a501d47ce04": "File Server", "4116a14d-3840-4f42-a67f-f2f9ff46eb4c": "Windows Deployment Services",
    "48eed6b2-9cdc-4358-b5a5-8dea3b2f3f6a": "DHCP Server", "7cc4b071-292c-4732-97a1-cf9a7301195d": "FAX Server",
    "7fb09bd3-7fe6-435e-8348-7d8aefb6cea3": "Print and Document Services", "910cbaf9-b612-4782-a21f-f7c75105434a": "BranchCache",
    "952285d9-edb7-4b6b-9d85-0c09e3da0bbd": "Remote Access", "b4cdd739-089c-417e-878d-855f90081be7": "Active Directory Rights Management Service",
    "bbd85b29-9dcc-4fd9-865d-3846dcba75c7": "Network Policy and Access Services", "c23f1c6a-30a8-41b6-bbf7-f266563dfcd6": "FTP Server",
    "c50fcc83-bc8d-4df5-8a3d-89d7f80f074b": "Active Directory Certificate Services", "d6256cf7-98fb-4eb4-aa18-303f1da1f770": "Web Server",
    "d8dc1c8e-ea13-49ce-9a68-c9dca8db8b33": "Windows Server Update Services", "ad495fc3-0eaa-413d-ba7d-8b13fa7ec598": "Active Directory Domain Services",
    "bd7f7c0d-7c36-4721-afa8-0ba700e26d9e": "SQL Server Database Engine", "dde30b98-449e-4b93-84a6-ea86af0b19fe": "MSMQ",
    "1479a8c1-9808-411e-9739-2d3c5923e86a": "Remote Desktop Gateway", "90e64afa-70db-4fef-878b-7eb8c868f091": "Remote Desktop Services",
    "2414bc1b-1572-4cd9-9ca5-65166d8def3d": "SQL Server Analysis Services", "8cc0ac85-40f7-4886-9dab-021519800418": "Reporting Services",
    "4ad13311-ec3b-447e-9056-14ede9fa7052": "Active Directory Lightweight Directory Services",
}
# (name, type, flags, most bytes, code page, value a row has when it sets none)
MADE_UP = [("Key", TEXT, 0, 220, ANSI, None), ("Flag", BIT, 0, 0, 0, None), ("Tiny", UBYTE, 0, 0, 0, None),
           ("Small", SHORT, 0, 0, 0, None), ("USmall", USHORT, 0, 0, 0, None), ("Whole", LONG, 0, 0, 0, None),
           ("UWhole", ULONG, 0, 0, 0, None), ("Big", LONGLONG, 0, 0, 0, None), ("Money", CURRENCY, 0, 0, 0, None),
           ("Single", SINGLE, 0, 0, 0, None), ("Double", DOUBLE, 0, 0, 0, None), ("When", DATETIME, 0, 0, 0, None),
           ("Guid", GUID, 0, 0, 0, None), ("FixedBytes", BINARY, FIXED, 12, 0, None),
           ("Usual", LONG, 0, 0, 0, struct.pack("<i", 4242)),
           ("Name", TEXT, 0, 120, UNICODE, None), ("Bytes", BINARY, 0, 200, 0, None),
           ("UsualName", TEXT, 0, 40, ANSI, b"not said"),
           ("Note", LONGTEXT, PACKED, 0, UNICODE, None), ("Plain", LONGTEXT, PACKED, 0, ANSI, None),
           ("Data", LONGBINARY, PACKED, 0, 0, None), ("Raw", LONGBINARY, 0, 0, 0, None),
           ("Words", LONGTEXT, TAGGED | MANY, 0, UNICODE, None), ("Numbers", LONG, TAGGED | MANY, 0, 0, None),
           ("PackedWords", LONGTEXT, TAGGED | MANY | PACKED, 0, UNICODE, None),
           ("Rare", LONG, TAGGED, 0, 0, None),
           # A row that sets nothing here has no bytes for these two: the value is only in the catalog.
           ("UsualRare", LONG, TAGGED, 0, 0, struct.pack("<i", -77)),
           ("UsualWords", LONGTEXT, TAGGED, 0, UNICODE, "nothing said".encode("utf-16-le"))] + [(f"Pad{n}", LONGBINARY, 0, 0, 0, None) for n in range(1, 9)]


# ---- esent.dll
class ColumnDef(ctypes.Structure):
    _fields_ = [("cbStruct", ctypes.c_ulong), ("columnid", ctypes.c_ulong), ("coltyp", ctypes.c_ulong),
                ("wCountry", ctypes.c_ushort), ("langid", ctypes.c_ushort), ("cp", ctypes.c_ushort),
                ("wCollate", ctypes.c_ushort), ("cbMax", ctypes.c_ulong), ("grbit", ctypes.c_ulong)]


class Info(ctypes.Structure):  # JET_SETINFO, and JET_RETINFO which has one more field
    _fields_ = [("cbStruct", ctypes.c_ulong), ("ibLongValue", ctypes.c_ulong), ("itagSequence", ctypes.c_ulong),
                ("columnidNextTagged", ctypes.c_ulong)]


_P, _UL, _VP, _W, _A = ctypes.c_size_t, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_char_p
_PP, _PUL = ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_ulong)
CALLS = {
    "JetCreateInstanceW": [_PP, _W], "JetSetSystemParameterW": [_PP, _P, _UL, _P, _W], "JetInit": [_PP],
    "JetBeginSessionW": [_P, _PP, _W, _W], "JetCreateDatabaseW": [_P, _W, _W, _PUL, _UL],
    "JetAttachDatabaseW": [_P, _W, _UL], "JetOpenDatabaseW": [_P, _W, _W, _PUL, _UL],
    "JetCreateTableA": [_P, _UL, _A, _UL, _UL, _PP], "JetOpenTableA": [_P, _UL, _A, _VP, _UL, _UL, _PP],
    "JetAddColumnA": [_P, _P, _A, ctypes.POINTER(ColumnDef), _VP, _UL, _PUL],
    "JetCreateIndexA": [_P, _P, _A, _UL, _A, _UL, _UL], "JetBeginTransaction": [_P], "JetCommitTransaction": [_P, _UL],
    "JetPrepareUpdate": [_P, _P, _UL], "JetSetColumn": [_P, _P, _UL, _VP, _UL, _UL, ctypes.POINTER(Info)],
    "JetUpdate": [_P, _P, _VP, _UL, _PUL], "JetRetrieveColumn": [_P, _P, _UL, _VP, _UL, _PUL, _UL, ctypes.POINTER(Info)],
    "JetMove": [_P, _P, ctypes.c_long, _UL], "JetGetTableColumnInfoA": [_P, _P, _A, _VP, _UL, _UL],
    "JetCloseTable": [_P, _P], "JetCloseDatabase": [_P, _UL, _UL], "JetDetachDatabaseW": [_P, _W],
    "JetEndSession": [_P, _UL], "JetTerm2": [_P, _UL],
}
NO_ROW, NO_COLUMN, NO_TABLE, IS_NULL, CUT_SHORT = -1603, -1507, -1305, 1004, 1006


class Engine:
    """One session with the engine, with its working files in a folder of their own."""

    def __init__(self, page: int, work: str, extend: int = 0, version: int = 0):
        self.dll = ctypes.WinDLL("esent.dll")
        for name, args in CALLS.items():
            call = getattr(self.dll, name)
            call.argtypes, call.restype = args, ctypes.c_long
        self.instance, self.session = ctypes.c_size_t(0), ctypes.c_size_t(0)
        self.setting(64, page, must=True)              # the page size, which is for the whole process
        self.call("JetCreateInstanceW", ctypes.byref(self.instance), "trawl" + str(os.getpid()))
        folder = work.rstrip("\\/") + "\\"
        for number in (0, 1, 2):                       # where its own files go: system, temporary, log
            self.setting(number, 0, folder, must=True)
        self.setting(34, 0, "Off", must=True)          # no log files: this is made in one go or not at all
        self.setting(10, 0)                            # no temporary database
        self.setting(50, 1)                            # nothing in the event log
        self.setting(193, 0)                           # no .jfm file beside the database
        if extend:
            self.setting(18, extend)                   # how many pages the file grows by
        if version:
            self.setting(194, version, must=True)      # write the file as an older Windows would
        self.call("JetInit", ctypes.byref(self.instance))
        self.call("JetBeginSessionW", self.instance, ctypes.byref(self.session), None, None)

    def call(self, name: str, *args, allow: tuple[int, ...] = ()) -> int:
        err = getattr(self.dll, name)(*args)
        if err < 0 and err not in allow:
            raise OSError(f"{name} failed with error {err}")
        return err

    def setting(self, number: int, value: int, text: str | None = None, must: bool = False):
        err = self.dll.JetSetSystemParameterW(ctypes.byref(self.instance), 0, number, value, text)
        if err < 0 and must:
            raise OSError(f"JetSetSystemParameter {number} failed with error {err}")

    def close(self):
        self.call("JetEndSession", self.session, 0)
        self.call("JetTerm2", self.instance, 1)        # JET_bitTermComplete

    # -- writing
    def create(self, path: str) -> int:
        db = ctypes.c_ulong(0)
        self.call("JetCreateDatabaseW", self.session, path, None, ctypes.byref(db), 0)
        return db.value

    def table(self, db: int, name: str, columns: list, key: str | None, also: dict[str, str] | None = None):
        """Makes a table. Returns its handle and each column's id. With no key, rows stay in the order they were written."""
        table = ctypes.c_size_t(0)
        self.call("JetCreateTableA", self.session, db, name.encode(), 0, 100, ctypes.byref(table))
        ids = {}
        for column in columns:
            col_name, kind, flags = column[:3]
            most, page, usual = column[3:6] if len(column) > 3 else (0, 0, None)
            define = ColumnDef(ctypes.sizeof(ColumnDef), 0, kind, 0, 0, page, 0, most, flags)
            got = ctypes.c_ulong(0)
            self.call("JetAddColumnA", self.session, table, col_name.encode(), ctypes.byref(define), usual, len(usual or b""), ctypes.byref(got))
            ids[col_name] = got.value
        if key:
            spec = ("+" + key).encode() + b"\0\0"
            self.call("JetCreateIndexA", self.session, table, b"ByKey", 0x2 | 0x1, spec, len(spec), 100)  # primary, unique
        for index, column in (also or {}).items():
            spec = ("+" + column).encode() + b"\0\0"
            self.call("JetCreateIndexA", self.session, table, index.encode(), 0, spec, len(spec), 100)
        return table, ids

    def insert(self, table, values: list[tuple[int, bytes | None, int, int]], auto: int = 0) -> int:
        """One row. values are (column id, bytes, JetSetColumn flags, which value). Returns the number the engine gave it."""
        self.call("JetPrepareUpdate", self.session, table, 0)
        for column, data, flags, sequence in values:
            info = Info(12, 0, sequence, 0)
            self.call("JetSetColumn", self.session, table, column, data, len(data or b""), flags, ctypes.byref(info))
        number = ctypes.c_long(0)
        if auto:
            self.call("JetRetrieveColumn", self.session, table, auto, ctypes.byref(number), 4, None, 1, None)  # the copy being written
        self.call("JetUpdate", self.session, table, None, 0, None)
        return number.value

    # -- reading
    def open(self, path: str) -> int:
        db = ctypes.c_ulong(0)
        self.call("JetAttachDatabaseW", self.session, path, 1)   # read only
        self.call("JetOpenDatabaseW", self.session, path, None, ctypes.byref(db), 1)
        return db.value

    def rows(self, db: int, name: str, columns: list) -> list[list] | None:
        """Every row of a table in the order of its key, or None when the database has no such table."""
        table = ctypes.c_size_t(0)
        if self.call("JetOpenTableA", self.session, db, name.encode(), None, 0, 0x4, ctypes.byref(table), allow=(NO_TABLE,)) < 0:
            return None
        ids = []
        for column in columns:
            define = ColumnDef(ctypes.sizeof(ColumnDef))
            self.call("JetGetTableColumnInfoA", self.session, table, column[0].encode(), ctypes.byref(define), ctypes.sizeof(ColumnDef), 0)
            ids.append((define.columnid, define.coltyp, define.cp, bool(define.grbit & MANY)))
        out, size = [], 1 << 16
        buffer = ctypes.create_string_buffer(size)
        err = self.call("JetMove", self.session, table, -0x80000000, 0, allow=(NO_ROW,))
        while err >= 0:
            row = []
            for column, kind, page, many in ids:
                found, sequence = [], 1
                while True:
                    got, info = ctypes.c_ulong(0), Info(16, 0, sequence, 0)
                    err = self.call("JetRetrieveColumn", self.session, table, column, buffer, size, ctypes.byref(got), 0, ctypes.byref(info))
                    if err == CUT_SHORT:
                        size = got.value + 16
                        buffer = ctypes.create_string_buffer(size)
                        continue
                    if err == IS_NULL:
                        break
                    found.append(shown(buffer.raw[:got.value], kind, page))
                    sequence += 1
                    if not many:
                        break
                row.append(found if many else found[0] if found else None)
            out.append(row)
            err = self.call("JetMove", self.session, table, 1, 0, allow=(NO_ROW,))
        self.call("JetCloseTable", self.session, table)
        return out


def shown(raw: bytes, kind: int, page: int):
    """A value as the JSON has it."""
    if kind in (LONGLONG, CURRENCY):
        return str(struct.unpack("<q", raw)[0])
    if kind == BIT:
        return raw != b"\0"
    if kind in PACK:
        return struct.unpack(PACK[kind], raw)[0]
    if kind in (TEXT, LONGTEXT):
        return raw.decode("utf-16-le" if page == UNICODE else "cp1252")
    return raw.hex()


# ---- the made-up machine
SYSTEM, LOCAL_SERVICE, NETWORK_SERVICE = "S-1-5-18", "S-1-5-19", "S-1-5-20"
PERSON = "S-1-5-21-1004336348-1177238915-682003330-1001"
OTHER = "S-1-5-21-1004336348-1177238915-682003330-1004"
DISK = "\\Device\\HarddiskVolume3\\"
CHROME = DISK + "Program Files\\Google\\Chrome\\Application\\chrome.exe"
SVCHOST = DISK + "Windows\\System32\\svchost.exe"
BACKUP = DISK + "Program Files\\Example Backup\\backup.exe"
RCLONE = DISK + "Users\\Public\\rclone.exe"
EXPLORER = DISK + "Windows\\explorer.exe"
OUTLOOK = DISK + "Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE"
NOTEPAD = "!!notepad.exe!2025/11/02:09:14:07!2c1f9!"    # how SRUM names a program it only has the name of
NOTES = "Example.Notes_8wekyb3d8bbwe"                  # an app from the Store
WIRED, WIFI = 0x0006008000000000, 0x0047008000000000   # an interface number says what kind it is: 6 is wired, 71 is Wi-Fi
END = datetime(2026, 3, 15, tzinfo=timezone.utc)
EVENINGS = [(datetime(2026, 3, 12, 20, tzinfo=timezone.utc), [1_611_320_441, 2_105_332_190, 1_988_701_233, 1_760_114_902]),
            (datetime(2026, 3, 13, 21, tzinfo=timezone.utc), [2_104_981_776, 2_001_556_018, 1_502_337_455, 1_142_490_886])]
RCLONE_SENT = sum(sum(sent) for _, sent in EVENINGS)   # 14,216,834,901 bytes: 14.2 GB


def ole(when: datetime | float) -> float:
    """A time the way a DateTime column holds it: days since 30 December 1899."""
    seconds = when.timestamp() if isinstance(when, datetime) else when
    return seconds / 86400 + 25569


def filetime(when: datetime) -> int:
    return (int(when.timestamp()) + 11644473600) * 10_000_000


def sid_bytes(text: str) -> bytes:
    parts = text.split("-")
    subs = [int(p) for p in parts[3:]]
    return bytes([1, len(subs)]) + int(parts[2]).to_bytes(6, "big") + b"".join(struct.pack("<I", s) for s in subs)


def story(days: int) -> dict[str, list[dict]]:
    """What the made-up machine did, as the rows of each table. The same every time."""
    rnd = random.Random(20260312)
    net, apps, links, timeline = [], [], [], []
    start = END - timedelta(days=days)
    linked = start + timedelta(minutes=7)
    for hour in range(days * 24):
        at = start + timedelta(hours=hour + 1)        # written at the end of the hour it is about
        began = at - timedelta(hours=1)
        working = began.weekday() < 5 and 8 <= began.hour < 18
        for sid in (SYSTEM, NETWORK_SERVICE, LOCAL_SERVICE):
            net.append(dict(t=at, path=SVCHOST, sid=sid, sent=rnd.randrange(8_000, 240_000), received=rnd.randrange(20_000, 900_000)))
        net.append(dict(t=at, path="Dnscache", kind=1, sid=NETWORK_SERVICE, sent=rnd.randrange(2_000, 40_000), received=rnd.randrange(4_000, 90_000)))
        apps.append(dict(t=at, path=SVCHOST, sid=SYSTEM, face=0, read=rnd.randrange(100_000, 9_000_000), written=rnd.randrange(50_000, 4_000_000), back=True))
        if began.hour == 1:
            net.append(dict(t=at, path=BACKUP, sid=SYSTEM, sent=rnd.randrange(310_000_000, 620_000_000), received=rnd.randrange(900_000, 2_500_000)))
            apps.append(dict(t=at, path=BACKUP, sid=SYSTEM, face=0, read=rnd.randrange(400_000_000, 700_000_000), written=rnd.randrange(2_000_000, 9_000_000), back=True))
        if working:
            minutes = rnd.randrange(5, 56)
            net.append(dict(t=at, path=CHROME, sid=PERSON, sent=rnd.randrange(150_000, 3_200_000), received=rnd.randrange(4_000_000, 90_000_000)))
            apps.append(dict(t=at, path=CHROME, sid=PERSON, face=minutes * 60, read=rnd.randrange(1_000_000, 60_000_000), written=rnd.randrange(1_000_000, 120_000_000)))
            timeline.append(dict(t=at, path=CHROME, sid=PERSON, focus=minutes * 60, typing=rnd.randrange(30, minutes * 30)))
            net.append(dict(t=at, path=OUTLOOK, sid=PERSON, sent=rnd.randrange(20_000, 2_400_000), received=rnd.randrange(60_000, 6_000_000)))
            apps.append(dict(t=at, path=OUTLOOK, sid=PERSON, face=rnd.randrange(0, 900), read=rnd.randrange(200_000, 9_000_000), written=rnd.randrange(200_000, 9_000_000)))
            apps.append(dict(t=at, path=EXPLORER, sid=PERSON, face=rnd.randrange(10, 400), read=rnd.randrange(10_000, 900_000), written=rnd.randrange(1_000, 90_000)))
            if rnd.random() < 0.2:
                apps.append(dict(t=at, path=NOTEPAD, sid=PERSON, face=rnd.randrange(20, 600), read=rnd.randrange(1_000, 40_000), written=rnd.randrange(0, 20_000)))
            if rnd.random() < 0.1:
                net.append(dict(t=at, path=NOTES, kind=2, sid=OTHER, sent=rnd.randrange(1_000, 90_000), received=rnd.randrange(1_000, 400_000)))
                apps.append(dict(t=at, path=NOTES, kind=2, sid=OTHER, face=rnd.randrange(20, 900), read=rnd.randrange(1_000, 400_000), written=rnd.randrange(0, 200_000)))
        for evening, sent in EVENINGS:
            n = (began - evening) // timedelta(hours=1)
            if 0 <= n < len(sent) and began >= evening:
                net.append(dict(t=at, path=RCLONE, sid=PERSON, sent=sent[n], received=rnd.randrange(900_000, 4_000_000)))
                apps.append(dict(t=at, path=RCLONE, sid=PERSON, face=0, read=sent[n] + rnd.randrange(0, 50_000_000), written=rnd.randrange(10_000, 900_000), back=True))
        # The wire stays in; it is counted again each hour. Now and then it drops and starts over.
        if rnd.random() < 0.01:
            linked = began + timedelta(minutes=rnd.randrange(1, 59))
        links.append(dict(t=at, luid=WIRED, profile=268435458, seconds=int((at - linked).total_seconds()), start=linked))
    return {"net": net, "apps": apps, "links": links, "timeline": timeline}


def from_usage(rows: list[dict]) -> dict[str, list[dict]]:
    """The rows of a --usage file, with its times turned into times."""
    net = []
    for row in rows:
        t = row["t"]
        when = datetime.fromtimestamp(t, timezone.utc) if isinstance(t, (int, float)) else datetime.strptime(t, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        net.append(dict(t=when, path=row["path"], sid=row.get("sid") or SYSTEM, kind=int(row.get("kind", 0)),
                        sent=int(row.get("sent", 0)), received=int(row.get("received", 0))))
    return {"net": net, "apps": [], "links": [], "timeline": []}


def filler(rnd: random.Random, size: int) -> bytes:
    """Bytes that are different all the way along, so that pieces put together in the wrong order would
    show, and that still pack well when a database is kept in a zip."""
    start = rnd.randrange(10**9)
    return b"".join(b"piece %012d of a long value\n" % (start + n) for n in range(size // 32 + 1))[:size]


def wide_rows(count: int, page: int) -> list[dict]:
    """Rows for the table of every type. Keys come in runs that start alike, so the tree above them cannot
    be kept short, and a row has enough padding for the page size that only a few fit on a page."""
    rnd = random.Random(7)
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    words = ["rclone", "sync", "αρχείο", "файл", "naïve", "契約書", "copy", "remote:backup", "x" * 40, ""]
    rows, run = [], ""
    for i in range(count):
        if i % 24 == 0:
            run = "".join(rnd.choice(letters) for _ in range(190))
        row = {"Key": f"{run}{i % 24:04d}"}

        def maybe(name, make, chance=0.9):
            if rnd.random() < chance:
                row[name] = make()
        maybe("Flag", lambda: rnd.random() < 0.5)
        maybe("Tiny", lambda: rnd.randrange(256))
        maybe("Small", lambda: rnd.randrange(-32768, 32768))
        maybe("USmall", lambda: rnd.randrange(65536))
        maybe("Whole", lambda: rnd.randrange(-2**31, 2**31))
        maybe("UWhole", lambda: rnd.randrange(2**32))
        maybe("Big", lambda: rnd.randrange(-2**63, 2**63))
        maybe("Money", lambda: rnd.randrange(-2**63, 2**63))
        maybe("Single", lambda: struct.unpack("<f", struct.pack("<f", rnd.uniform(-1e6, 1e6)))[0])
        maybe("Double", lambda: rnd.uniform(-1e12, 1e12))
        maybe("When", lambda: ole(END - timedelta(seconds=rnd.randrange(10**8))))
        maybe("Guid", lambda: rnd.randbytes(16))
        maybe("FixedBytes", lambda: rnd.randbytes(12))
        maybe("Usual", lambda: rnd.randrange(-2**31, 2**31), 0.5)
        maybe("Name", lambda: rnd.choice(words) + str(rnd.randrange(1000)))
        maybe("Bytes", lambda: rnd.randbytes(rnd.randrange(0, 200)))
        maybe("UsualName", lambda: "said " + str(i), 0.5)
        # Long values: short ones stay in the row, long ones go to the table's own tree in pieces. A column
        # that may be packed is: seven bits a letter when it is all plain letters, LZ77 when that is smaller.
        shape = i % 11
        if shape < 3:
            row["Note"] = " ".join(rnd.choice(words[:2] + words[6:8]) for _ in range(rnd.randrange(1, 60)))       # plain letters
        elif shape < 5:
            row["Note"] = " ".join(rnd.choice(words) for _ in range(rnd.randrange(1, 80)))                        # other alphabets
        elif shape == 5:
            row["Note"] = ("The quick brown fox. " * rnd.randrange(60, 900)) + rnd.choice(words)                  # long, repeats
        elif shape == 6:
            row["Note"] = ""
        if i % 3 == 0:                                  # every second one is short and all plain letters: seven bits each
            plain = ["upload", "transfer", "remote", "bucket"] + (["café"] if i % 6 else [])
            row["Plain"] = " ".join(rnd.choice(plain) for _ in range(rnd.randrange(1, 3000 if i % 9 == 0 else 400 if i % 6 else 30)))
        size = [0, 5, 300, 1500, 5000, 70000, 140000][i % 7] if i % 5 == 0 else None
        if size is not None:
            row["Data"] = (bytes(rnd.randrange(256) for _ in range(40)) * (size // 40 + 1))[:size] if i % 2 else rnd.randbytes(size)
        if i % 13 == 0:
            row["Raw"] = filler(rnd, rnd.choice([1, 900, 1024, 1025, 9000, 66000]))
        if i % 4 == 0:
            row["Words"] = [rnd.choice(words) * rnd.randrange(1, 4) for _ in range(rnd.randrange(1, 6))]
        if i % 6 == 0:                                  # exactly two short values are stored in a way of their own
            row["Numbers"] = [rnd.randrange(-2**31, 2**31) for _ in range(2 if i % 12 else rnd.randrange(1, 9))]
        if i % 10 == 0:
            row["PackedWords"] = [" ".join(rnd.choice(words[:2] + words[6:8]) for _ in range(rnd.randrange(1, 12 if i % 20 else 900))) for _ in range(rnd.randrange(1, 4))]
        maybe("Rare", lambda: rnd.randrange(1000), 0.1)
        maybe("UsualRare", lambda: rnd.randrange(1000), 0.5)
        maybe("UsualWords", lambda: "said " + rnd.choice(words), 0.5)
        if i % 5:
            for n in range(1, max(2, page // 4096) + 1):
                row[f"Pad{n}"] = filler(rnd, rnd.randrange(600, 1000))
        rows.append(row)
    return rows


def packed(value, kind: int, page: int) -> bytes:
    if isinstance(value, bytes):
        return value
    if kind == BIT:
        return b"\xff" if value else b"\0"
    if kind in PACK:
        return struct.pack(PACK[kind], value)
    if kind in (TEXT, LONGTEXT):
        return value.encode("utf-16-le" if page == UNICODE else "cp1252")
    return value


def fill(engine: Engine, table, ids: dict, columns: list, rows: list[dict], auto: str) -> list[int]:
    """Writes the rows. Returns the number the engine gave each, when the table has a column that counts."""
    kinds = {c[0]: (c[1], c[4] if len(c) > 4 else 0, c[2] if len(c) > 2 else 0) for c in columns}
    numbers = []
    for i, row in enumerate(rows):
        if i % 500 == 0:
            engine.call("JetBeginTransaction", engine.session)
        values = []
        for name, value in row.items():
            kind, code, flags = kinds[name]
            if flags & MANY:
                values += [(ids[name], packed(v, kind, code), 0x20 if v in ("", b"") else 0, 0) for v in value]   # 0: one more value
            else:
                data = packed(value, kind, code)
                values.append((ids[name], data, 0x20 if data == b"" else 0, 1))                                   # 0x20: empty, not missing
        numbers.append(engine.insert(table, values, ids[auto] if auto else 0))
        if i % 500 == 499 or i == len(rows) - 1:
            engine.call("JetCommitTransaction", engine.session, 0)
    return numbers


def build(path: str, page: int, days: int, wide: int, usage: list[dict] | None, work: str, extend: int, version: int = 0, srum: bool = True):
    made = from_usage(usage) if usage is not None else story(days)
    engine = Engine(page, work, extend, version)
    db = engine.create(path)
    session = engine.session
    if not srum:                                        # an ESE database that is not a SRUDB.dat
        table, ids = engine.table(db, TYPES, MADE_UP, "Key", {"ByWhole": "Whole"})
        fill(engine, table, ids, MADE_UP, wide_rows(wide, page), "")
        engine.call("JetCloseTable", session, table)
        engine.call("JetCloseDatabase", session, db, 0)
        engine.close()
        return

    # The programs and accounts, each with the number the other tables know it by.
    table, ids = engine.table(db, IDS, TABLES[IDS], "IdIndex")
    known: dict[tuple[int, str], int] = {}
    wanted: list[tuple[int, str]] = []
    for rows in made.values():
        for row in rows:
            for key in ((row.get("kind", 0), row["path"]), (3, row["sid"])) if "path" in row else ():
                if key not in known:
                    known[key] = 0
                    wanted.append(key)
    blobs = [{"IdType": kind, "IdBlob": sid_bytes(text) if kind == 3 else (text + "\0").encode("utf-16-le")} for kind, text in wanted]
    for key, number in zip(wanted, fill(engine, table, ids, TABLES[IDS], blobs, "IdIndex")):
        known[key] = number
    engine.call("JetCloseTable", session, table)

    def who(row):
        return {"TimeStamp": ole(row["t"]), "AppId": known[(row.get("kind", 0), row["path"])], "UserId": known[(3, row["sid"])]}

    system = known.get((3, SYSTEM), 0)
    sets = {
        NETWORK: [dict(who(r), InterfaceLuid=WIRED, L2ProfileId=268435458, L2ProfileFlags=0, BytesSent=r["sent"], BytesRecvd=r["received"]) for r in made["net"]],
        APPS: [dict(who(r), ForegroundCycleTime=0 if r.get("back") else r["read"] * 3, BackgroundCycleTime=r["read"] * 2, FaceTime=r["face"] * 10_000_000,
                    ForegroundContextSwitches=r["face"] * 7, BackgroundContextSwitches=r["read"] % 9973,
                    ForegroundBytesRead=0 if r.get("back") else r["read"], ForegroundBytesWritten=0 if r.get("back") else r["written"],
                    ForegroundNumReadOperations=0 if r.get("back") else r["read"] // 4096, ForegroundNumWriteOperations=0 if r.get("back") else r["written"] // 4096,
                    ForegroundNumberOfFlushes=r["face"] % 7,
                    BackgroundBytesRead=r["read"] if r.get("back") else r["read"] // 50, BackgroundBytesWritten=r["written"] if r.get("back") else r["written"] // 50,
                    BackgroundNumReadOperations=r["read"] // 65536, BackgroundNumWriteOperations=r["written"] // 65536, BackgroundNumberOfFlushes=r["written"] % 5)
               for r in made["apps"]],
        CONNECTED: [dict(TimeStamp=ole(r["t"]), AppId=system, UserId=system, InterfaceLuid=r["luid"], L2ProfileId=r["profile"],
                         ConnectedTime=r["seconds"], ConnectStartTime=filetime(r["start"]), L2ProfileFlags=0) for r in made["links"]],
        TIMELINE: [dict(who(r), Flags=0, EndTime=filetime(r["t"]), DurationMS=3_600_000, SpanMS=3_600_000, TimelineEnd=60,
                        InFocusTimeline=(1 << (r["focus"] // 60)) - 1, UserInputTimeline=(1 << (r["typing"] // 60)) - 1, CompRenderedTimeline=0,
                        AudioInTimeline=0, AudioOutTimeline=0, CpuTimeline=1, DiskTimeline=1, NetworkTimeline=1,
                        InFocusS=r["focus"], PSMForegroundS=r["focus"], UserInputS=r["typing"], CompRenderedS=r["focus"] // 2,
                        AudioInS=0, AudioOutS=0, Cycles=r["focus"] * 2_000_000, DiskRaw=r["focus"] * 512, NetworkBytesRaw=r["focus"] * 900,
                        KeyboardInputS=r["typing"] // 2, MouseInputS=r["typing"] - r["typing"] // 2) for r in made["timeline"]],
    }
    for name, rows in sets.items():
        table, ids = engine.table(db, name, TABLES[name], "AutoIncId", {"ByTime": "TimeStamp"})
        fill(engine, table, ids, TABLES[name], rows, "AutoIncId")
        engine.call("JetCloseTable", session, table)
    if wide:
        table, ids = engine.table(db, TYPES, MADE_UP, "Key", {"ByWhole": "Whole"})
        fill(engine, table, ids, MADE_UP, wide_rows(wide, page), "")
        engine.call("JetCloseTable", session, table)
    engine.call("JetCloseDatabase", session, db, 0)
    engine.close()


def read(path: str, work: str) -> dict:
    """Every row of the tables this script knows, as Windows reads them."""
    with open(path, "rb") as f:
        page = struct.unpack("<I", f.read(240)[236:240])[0]
    engine = Engine(page, work)
    db = engine.open(path)
    tables = {}
    for name, columns in list(TABLES.items()) + [(TYPES, MADE_UP)] + list(UAL_TABLES.items()) + list(IDENTITY_TABLES.items()):
        rows = engine.rows(db, name, columns)
        if rows is not None:
            tables[name] = {"columns": [[c[0], c[1]] for c in columns], "rows": rows}
    engine.call("JetCloseDatabase", engine.session, db, 0)
    engine.call("JetDetachDatabaseW", engine.session, path)
    engine.close()
    return {"page": page, "tables": tables}


# ---- User Access Logging: the made-up server
SERVER, DOMAIN = "FS01", "example.test"
INTRUDER = "203.0.113.7"                               # an address kept for examples, as every outside address here is
LINE_OF_BUSINESS = "0c5f9d8e-7a6b-4c3d-9e2f-1a0b9c8d7e6f"  # a role of our own, which only SystemIdentity.mdb names
_ROLE = {name: guid for guid, name in ROLES.items()}


def _at(month: int, day: int, hour: int = 0, minute: int = 0, second: int = 0) -> datetime:
    return datetime(2026, month, day, hour, minute, second, tzinfo=timezone.utc)


def stamp(when: datetime | None) -> bytes | None:
    """A time the way these databases hold it: a FILETIME, in a column whose type says date and time."""
    return None if when is None else struct.pack("<q", filetime(when))


def guid_bytes(role: str) -> bytes:
    return uuid.UUID(_ROLE.get(role, role)).bytes_le


def ual_story(staff: int) -> dict[str, list[dict]]:
    """Who reached the made-up file server FS01 in 2026. The same every time. A row is an account, an
    address and a role: its first and last time, and how many times on each day of the year."""
    rnd = random.Random(20260311)
    clients, names = [], {}

    def add(user, address, role, first, last, days, client=None):
        clients.append(dict(user=user, address=address, role=role, first=first, last=last, days=days, total=sum(days.values()), client=client))

    def some_days(first: datetime, last: datetime, most: int) -> dict[int, int]:
        a, b = first.timetuple().tm_yday, last.timetuple().tm_yday
        chosen = {a, b} | {d for d in range(a, b + 1) if rnd.random() < 0.6}
        return {d: rnd.randrange(1, most) for d in sorted(chosen)}

    # The break-in: one outside address, a service account's password, three evenings.
    add("EXAMPLE\\svc-backup", INTRUDER, "File Server", _at(3, 11, 22, 41, 7), _at(3, 13, 23, 58, 12), {70: 37, 71: 190, 72: 185})
    add("EXAMPLE\\administrator", INTRUDER, "File Server", _at(3, 12, 20, 2, 11), _at(3, 12, 20, 40, 0), {71: 9})
    add(None, INTRUDER, "File Server", _at(3, 11, 22, 40, 51), _at(3, 11, 22, 40, 58), {70: 3})          # before it had a name to give
    add("", "198.51.100.23", "Web Server", _at(2, 2, 3, 14, 15), _at(2, 2, 3, 14, 15), {33: 1})             # a name of no letters
    # The server itself, and addresses of the longer kind.
    add(f"EXAMPLE\\{SERVER}$", "::1", "File Server", _at(1, 2, 7, 0, 30), _at(3, 14, 23, 50, 2), {d: 24 for d in range(2, 74)})
    add("EXAMPLE\\m.okafor", "2001:db8:20:30::15", "File Server", _at(1, 5, 8, 31, 0), _at(3, 13, 17, 2, 44), some_days(_at(1, 5), _at(3, 13), 60))
    add("EXAMPLE\\m.okafor", "fe80::1c2d:3e4f:5a6b:7c8d", "Print and Document Services", _at(1, 9, 9, 15, 0), _at(2, 27, 16, 20, 9), {9: 2, 58: 1})
    add("EXAMPLE\\p.novak", "10.20.30.41", LINE_OF_BUSINESS, _at(1, 12, 10, 0, 0), _at(3, 12, 15, 45, 30), some_days(_at(1, 12), _at(3, 12), 9), client="WS041")
    for i in range(staff):
        user = f"EXAMPLE\\staff{i:04d}" if i % 9 else f"EXAMPLE\\WS{i:04d}$"      # every ninth is a computer's own account
        address = f"10.20.{30 + i // 200}.{10 + i % 200}"
        names[address] = f"ws{i:04d}.{DOMAIN}"
        first = _at(1, 2, 7) + timedelta(seconds=rnd.randrange(60 * 86400))
        last = min(first + timedelta(seconds=rnd.randrange(1, 40 * 86400)), _at(3, 14, 23, 59, 59))
        role = "Print and Document Services" if i % 7 == 3 else "Web Server" if i % 31 == 5 else "File Server"
        add(user, address, role, first, last, some_days(first, last, 300))
    roles = {}
    for c in clients:
        seen = roles.setdefault(c["role"], [c["first"], c["last"]])
        seen[0], seen[1] = min(seen[0], c["first"]), max(seen[1], c["last"])
    dns = [dict(address=a, host=h, last=_at(3, 14, 6, 0, 0) - timedelta(minutes=n)) for n, (a, h) in enumerate(names.items()) if n % 2 == 0]
    dns.append(dict(address="2001:db8:20:30::15", host=f"ws-okafor.{DOMAIN}", last=_at(3, 13, 17, 0, 0)))
    dns.append(dict(address="10.20.30.250", host=None, last=_at(3, 1, 0, 0, 0)))                         # an address with no name
    return {"clients": clients, "dns": dns, "roles": [dict(role=r, first=a, last=b) for r, (a, b) in roles.items()]}


def build_ual(path: str, page: int, staff: int, work: str, extend: int, version: int = 0):
    made = ual_story(staff)
    engine = Engine(page, work, extend, version)
    db = engine.create(path)
    text = lambda t: None if t is None else t.encode("utf-16-le")
    sets = {
        CLIENTS: [dict({"RoleGuid": guid_bytes(c["role"]), "TenantId": bytes(16), "TotalAccesses": c["total"], "InsertDate": stamp(c["first"]),
                        "LastAccess": stamp(c["last"]), "Address": ipaddress.ip_address(c["address"]).packed,
                        "AuthenticatedUserName": text(c["user"]), "ClientName": text(c["client"])},
                       **{f"Day{d}": n for d, n in c["days"].items()}) for c in made["clients"]],
        DNS: [dict(LastSeen=stamp(d["last"]), Address=d["address"], HostName=d["host"]) for d in made["dns"]],     # a name of None is left out below
        ROLE_ACCESS: [dict(RoleGuid=guid_bytes(r["role"]), FirstSeen=stamp(r["first"]), LastSeen=stamp(r["last"])) for r in made["roles"]],
        MACHINES: [],
    }
    for name, rows in sets.items():
        table, ids = engine.table(db, name, UAL_TABLES[name], None)
        fill(engine, table, ids, UAL_TABLES[name], [{k: v for k, v in row.items() if v is not None} for row in rows], "")
        engine.call("JetCloseTable", engine.session, table)
    engine.call("JetCloseDatabase", engine.session, db, 0)
    engine.close()


def identity_story() -> dict[str, list[dict]]:
    """What SystemIdentity.mdb says of the made-up server: its roles by name, itself, and its files by year."""
    product = "Windows Server 2022 Standard"
    roles = [dict(RoleGuid=uuid.UUID(g).bytes_le, ProductName=product, RoleName=n) for g, n in list(ROLES.items())[:14]]
    roles.append(dict(RoleGuid=uuid.UUID(LINE_OF_BUSINESS).bytes_le, ProductName="Example Ledger 4", RoleName="Example Ledger Service"))
    machine = dict(PhysicalProcessorCount=2, CoresPerPhysicalProcessor=8, LogicalProcessorsPerPhysicalProcessor=16, MaximumMemory=68_719_476_736,
                   OSMajor=10, OSMinor=0, OSBuildNumber=20348, OSPlatformId=2, ServicePackMajor=0, ServicePackMinor=0, OSSuiteMask=272,
                   OSProductType=3, OSCurrentTimeZone=0, OSDaylightInEffect=False, SystemManufacturer="Example Computers",
                   SystemProductName="Example Server 100", SystemSMBIOSUUID="11111111-2222-3333-4444-555555555555",
                   SystemSerialNumber="EX-0001", SystemDomainName=DOMAIN, OSSerialNumber="00000-00000-00000-AA000", OSCountryCode="44")
    # A row is added when something about the machine changes: it had another name until February.
    machines = [dict(machine, CreationTime=stamp(datetime(2024, 6, 3, 9, 30, 12, tzinfo=timezone.utc)), SystemDNSHostName="NEWSERVER", OSLastBootUpTime="20240603092800.500000+000"),
                dict(machine, CreationTime=stamp(_at(2, 1, 6, 15, 40)), SystemDNSHostName=SERVER, OSLastBootUpTime="20260301061500.500000+000")]
    years = [dict(Year=2024, FileName="{2B5F4E71-6A9C-4D1E-8F30-9C1A2B3D4E5F}.mdb"), dict(Year=2025, FileName="{7D3E9A10-4C2B-4F8A-B6D5-0E1F2A3B4C5D}.mdb"),
             dict(Year=2026, FileName="{A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5E}.mdb")]
    return {ROLE_IDS: roles, IDENTITY: machines, CHAINED: years}


def build_identity(path: str, page: int, work: str, extend: int, version: int = 0):
    engine = Engine(page, work, extend, version)
    db = engine.create(path)
    for name, rows in identity_story().items():
        table, ids = engine.table(db, name, IDENTITY_TABLES[name], None)
        fill(engine, table, ids, IDENTITY_TABLES[name], rows, "")
        engine.call("JetCloseTable", engine.session, table)
    engine.call("JetCloseDatabase", engine.session, db, 0)
    engine.close()


# ---- the computer's name
def checksum(header: bytes) -> int:
    """The first page's checksum: every four bytes after the first four, XORed together, starting from 0x89abcdef."""
    total = 0x89ABCDEF
    for (word,) in struct.iter_unpack("<I", header[4:]):
        total ^= word
    return total


def blanked(data: bytes) -> bytes:
    """The file with zeros over the computer's name and its version of Windows, in both copies of the first page."""
    data = bytearray(data)
    page = struct.unpack_from("<I", data, 236)[0]
    for start in (0, page):
        header = data[start:start + page]
        if struct.unpack_from("<I", header, 4)[0] != 0x89ABCDEF or checksum(bytes(header)) != struct.unpack_from("<I", header, 0)[0]:
            raise SystemExit(f"The first page at byte {start} is not as expected; nothing was changed.")
        # A signature is a random number, the time it was made and 16 bytes for the computer's name. There
        # are four: the database's, the log's and two from the last time the header was written. Windows 11
        # leaves the name empty; older ones filled it in.
        for signature in (24, 108, 0x248, 0x264):
            header[signature + 12:signature + 28] = bytes(16)
        header[216:232] = bytes(16)                     # the version, build and service pack of Windows
        struct.pack_into("<I", header, 0, checksum(bytes(header)))
        data[start:start + page] = header
    for what, name in (("computer", os.environ.get("COMPUTERNAME", "")), ("account", os.environ.get("USERNAME", ""))):
        for shape in (name, name.lower(), name.upper()):
            if len(shape) > 2 and (shape.encode() in data or shape.encode("utf-16-le") in data):
                raise SystemExit(f"This {what}'s name is still in the file; it was not written.")
    return bytes(data)


def blank(path: str):
    Path(path).write_bytes(blanked(Path(path).read_bytes()))


# ---- the skeleton that docs/evidence/srum.make.js writes over
ROOM = {"ids": 160, "net": 4000, "apps": 2000, "links": 400}   # how many rows each table has room for
BLOB = 520                                                      # the bytes a name may take: 259 letters and the zero after them
SHORT_NAMES = {"ids": IDS, "net": NETWORK, "apps": APPS, "links": CONNECTED}
MAKER = Path(__file__).resolve().parents[2] / "docs" / "evidence" / "srum.make.js"
MARKS = ("    // ---- the skeleton: written by tools/evidence/make_srum.py --skeleton, not by hand", "    // ---- end of the skeleton")


def tree_rows(data, root: int, size: int = 4096):
    """Where each row of a tree is, in key order: (page, start of its key, start of the row, its end, the whole key).
    For pages of 8 KB or less. The leaves are a chain, and a tag at the end of a page says where each row is."""
    def tag(pgno, i):
        length, at = struct.unpack_from("<HH", data, (pgno + 2) * size - 4 * (i + 1))
        return (pgno + 1) * size + 40 + (at & 0x1FFF), length & 0x1FFF, at >> 13

    pgno = first_leaf(data, root, size)
    while pgno:
        shared = tag(pgno, 0)[0]
        for i in range(1, struct.unpack_from("<H", data, (pgno + 1) * size + 34)[0] & 0xFFF):
            p, length, flags = tag(pgno, i)
            end, common = p + length, 0
            if flags & 4:                               # the key leaves out the start that the whole page shares
                common = struct.unpack_from("<H", data, p)[0]
                p += 2
            local = struct.unpack_from("<H", data, p)[0]
            yield pgno, p + 2, p + 2 + local, end, bytes(data[shared:shared + common]) + bytes(data[p + 2:p + 2 + local])
        pgno = struct.unpack_from("<I", data, (pgno + 1) * size + 20)[0]


def first_leaf(data, root: int, size: int = 4096) -> int:
    pgno = root
    while not struct.unpack_from("<I", data, (pgno + 1) * size + 36)[0] & 2:      # down the left side
        length, at = struct.unpack_from("<HH", data, (pgno + 2) * size - 8)
        pgno = struct.unpack_from("<I", data, (pgno + 1) * size + 40 + (at & 0x1FFF) + (length & 0x1FFF) - 4)[0]
    return pgno


def catalog(data, whole: bool = False):
    """From the catalog, the tree at page 4: each table's first page, and where in a row each of its columns is.
    With `whole`, each column is (its number, its type, where it is) and not only where it is."""
    names, roots, places = {}, {}, {}
    for _, _, p, end, _ in tree_rows(data, 4):
        table, kind, number, a = struct.unpack_from("<iHii", data, p + 4)
        variable = p + struct.unpack_from("<H", data, p + 2)[0]
        count = max(0, data[p + 1] - 127)
        name = bytes(data[variable + 2 * count:variable + 2 * count + (struct.unpack_from("<H", data, variable)[0] & 0x7FFF)]).decode("ascii")
        if kind == 1:
            names[table], roots[name] = name, a
        elif kind == 2:
            at = struct.unpack_from("<H", data, p + 31)[0]
            places.setdefault(table, {})[name] = (number, a, at) if whole else at
    return roots, {names[t]: c for t, c in places.items() if t in names}


def lz4_block(data: bytes) -> bytes:
    """An LZ4 block, found the simple way: the last place the same four bytes were seen."""
    out, seen, n, i, start = bytearray(), {}, len(data), 0, 0

    def more(count):
        while count >= 255:
            out.append(255)
            count -= 255
        out.append(count)

    def put(upto, match, back):
        plain = upto - start
        out.append((min(plain, 15) << 4) | (min(match - 4, 15) if match else 0))
        if plain >= 15:
            more(plain - 15)
        out.extend(data[start:upto])
        if match:
            out.extend(struct.pack("<H", back))
            if match >= 19:
                more(match - 19)

    while i < n - 12:                                   # a block ends with at least five bytes as they are
        four = data[i:i + 4]
        was = seen.get(four)
        seen[four] = i
        if was is None or i - was > 65535:
            i += 1
            continue
        match = 4
        while i + match < n - 5 and data[was + match] == data[i + match]:
            match += 1
        put(i, match, i - was)
        i += match
        start = i
    put(n, 0, 0)
    return bytes(out)


def skeleton(work: str) -> bytes:
    """A database with every SRUM table and rows of nothing, 4 KB to a page, as esent.dll writes it."""
    path = os.path.join(work, "skeleton.dat")
    engine = Engine(4096, work, 8)
    db = engine.create(path)
    for short, name in list(SHORT_NAMES.items()) + [("", TIMELINE)]:
        # No index but the row's number: the page will write values over these, and an index is sorted by its values.
        table, ids = engine.table(db, name, TABLES[name], "IdIndex" if short == "ids" else "AutoIncId")
        nothing = {"IdType": 0, "IdBlob": bytes(BLOB)} if short == "ids" else {c[0]: 0.0 if c[1] == DATETIME else 0 for c in TABLES[name][1:]}
        fill(engine, table, ids, TABLES[name], [nothing] * ROOM.get(short, 0), "")
        engine.call("JetCloseTable", engine.session, table)
    engine.call("JetCloseDatabase", engine.session, db, 0)
    engine.close()
    return Path(path).read_bytes()


def stripped(data: bytes) -> tuple[bytes, dict[str, int]]:
    """The skeleton without what srum.make.js works out again: each row's number, in its key and in the row,
    and the checksum of each page of rows. Also each table's first page of rows. Everything the page
    takes for granted about where things are is checked here."""
    data = bytearray(blanked(data))
    roots, places = catalog(data)
    first = {}
    for short, name in SHORT_NAMES.items():
        columns = [c[0] for c in TABLES[name] if c[1] not in (LONGBINARY, LONGTEXT)]
        where, at = {}, 4
        for column_name, kind, _ in (c for c in TABLES[name] if c[0] in columns):
            where[column_name], at = at, at + struct.calcsize(PACK[kind])
        if {c: places[name][c] for c in columns} != where:
            raise SystemExit(f"The columns of {name} are not where srum.make.js expects them.")
        number_at = where["IdIndex" if short == "ids" else "AutoIncId"]
        count, pages = 0, set()
        for pgno, key_at, row, end, key in tree_rows(data, roots[name]):
            count += 1
            head = bytes(data[row:row + 4])
            right = key == b"\x7f" + struct.pack(">I", count ^ 0x80000000) and struct.unpack_from("<i", data, row + number_at)[0] == count
            if short == "ids":   # two fixed columns, a byte of bits, then one tagged column: its number, where it starts, a byte of flags
                right = right and head == b"\x02\x7f\x0a\x00" and bytes(data[row + 10:row + 15]) == b"\x00\x01\x04\x40\x01" and end - row == 15 + BLOB
            else:
                right = right and head == bytes([len(columns), 0x7F]) + struct.pack("<H", end - row) and end - row == at + (len(columns) + 7) // 8
            if not right:
                raise SystemExit(f"Row {count} of {name} is not laid out as srum.make.js expects.")
            data[key_at:row] = bytes(row - key_at)
            data[row + number_at:row + number_at + 4] = bytes(4)
            pages.add(pgno)
        if count != ROOM[short]:
            raise SystemExit(f"{name} has {count} rows, not {ROOM[short]}.")
        for pgno in pages:
            data[(pgno + 1) * 4096:(pgno + 1) * 4096 + 8] = bytes(8)
        first[short] = first_leaf(data, roots[name])
    return bytes(data), first


# The two databases of User Access Logging are simpler to write over: their tables have no key of their
# own, so the engine numbers the rows as they come, and the page writes each row afresh, shorter than the
# row of nothing it takes the place of. Here: how many rows each table has room for, and a row of
# nothing as long as a row may be.
UAL_ROOM = {CLIENTS: 400, DNS: 120, ROLE_ACCESS: 24}
IDENTITY_ROOM = {ROLE_IDS: 40, IDENTITY: 4, CHAINED: 8}
_SIZES = {BIT: 1, UBYTE: 1, SHORT: 2, LONG: 4, CURRENCY: 8, SINGLE: 4, DOUBLE: 8, DATETIME: 8, ULONG: 4, LONGLONG: 8, GUID: 16, USHORT: 2}
NOTHING = {
    CLIENTS: {"RoleGuid": bytes(16), "TenantId": bytes(16), "TotalAccesses": 0, "InsertDate": bytes(8), "LastAccess": bytes(8),
              "Address": bytes(16), "AuthenticatedUserName": bytes(900)},
    DNS: {"LastSeen": bytes(8), "Address": bytes(80), "HostName": bytes(254)},
    ROLE_ACCESS: {"RoleGuid": bytes(16), "FirstSeen": bytes(8), "LastSeen": bytes(8)},
    ROLE_IDS: {"RoleGuid": bytes(16), "ProductName": bytes(128), "RoleName": bytes(128)},
    IDENTITY: {c[0]: bytes(128 if c[1] == TEXT else _SIZES[c[1]]) for c in IDENTITY_TABLES[IDENTITY]},
    CHAINED: {"Year": 0, "FileName": bytes(100)},
}


def plain_skeleton(work: str, tables: dict, room: dict) -> bytes:
    """A database with these tables and rows of nothing, 4 KB to a page, as esent.dll writes it."""
    path = os.path.join(work, "plain.dat")
    if os.path.exists(path):
        os.remove(path)
    engine = Engine(4096, work, 8)
    db = engine.create(path)
    for name, columns in tables.items():
        table, ids = engine.table(db, name, columns, None)
        fill(engine, table, ids, columns, [NOTHING[name]] * room[name] if name in room else [], "")
        engine.call("JetCloseTable", engine.session, table)
    engine.call("JetCloseDatabase", engine.session, db, 0)
    engine.close()
    return Path(path).read_bytes()


def plain_stripped(data: bytes, room: dict) -> tuple[bytes, dict]:
    """That database without the checksums of its pages of rows, and what srum.make.js needs to know of each
    table to write a row: its first page of rows, how many rows and how long one may be, where each
    column of a fixed size is, and the numbers of the others. What the page takes for granted is checked here."""
    data = bytearray(blanked(data))
    roots, places = catalog(data, whole=True)
    layout = {}
    for name, most in room.items():
        columns = sorted(((number, kind, at, column) for column, (number, kind, at) in places[name].items()))
        fixed = [[column, at, _SIZES[kind]] for number, kind, at, column in columns if number <= 127]
        some = [column for number, kind, at, column in columns if 128 <= number <= 255]
        tagged = {column: number for number, kind, at, column in columns if number > 255}
        if [n for n, *_ in columns if n <= 127] != list(range(1, len(fixed) + 1)) or [n for n, *_ in columns if 128 <= n <= 255] != list(range(128, 128 + len(some))):
            raise SystemExit(f"The columns of {name} are not numbered as srum.make.js expects.")
        end = max(at + size for _, at, size in fixed)
        if fixed[0][1] != 4 or any(a[1] + a[2] != b[1] for a, b in zip(fixed, fixed[1:])):
            raise SystemExit(f"The columns of {name} are not where srum.make.js expects them.")
        days = [tagged.pop(f"Day{n}") for n in range(1, 367)] if "Day1" in tagged else []
        if days:
            if days != list(range(days[0], days[0] + 366)):
                raise SystemExit("The days are not numbered one after another.")
            tagged["Day1"] = days[0]
        count, sizes, pages = 0, set(), set()
        for pgno, key_at, row, end_at, key in tree_rows(data, roots[name]):
            count += 1
            sizes.add(end_at - row)
            pages.add(pgno)
            if key != struct.pack(">I", count) or data[row] != len(fixed) or struct.unpack_from("<H", data, row + 2)[0] != end + (len(fixed) + 7) // 8:
                raise SystemExit(f"Row {count} of {name} is not laid out as srum.make.js expects.")
        if count != most or len(sizes) != 1:
            raise SystemExit(f"{name} has {count} rows of {sorted(sizes)} bytes, not {most} all alike.")
        for pgno in pages:
            data[(pgno + 1) * 4096:(pgno + 1) * 4096 + 8] = bytes(8)
        layout[name] = {"first": first_leaf(data, roots[name]), "room": most, "size": sizes.pop(), "end": end, "fixed": fixed, "some": some, "tagged": tagged}
    return bytes(data), layout


def write_skeleton(work: str, keep: str | None):
    def letters(data: bytes) -> list[str]:
        small = lz4_block(data)
        text = base64.b64encode(small + bytes(-len(small) % 3)).decode()
        print(f"  {len(data):,} bytes, {len(small):,} packed, {len(text):,} letters")
        return [f'      "{text[i:i + 160]}",' for i in range(0, len(text), 160)]

    data, first = stripped(skeleton(work))
    if keep:
        Path(keep).write_bytes(data)
    said = lambda d: "{ " + ", ".join(f"{k}: {v}" for k, v in d.items()) + " }"
    block = [MARKS[0], f"    const SKELETON = {{ size: {len(data)}, blob: {BLOB}, room: {said(ROOM)}, first: {said(first)}, packed: ["] + letters(data) + ["    ] };"]
    for const, tables, room in (("UAL", UAL_TABLES, UAL_ROOM), ("IDENTITY", IDENTITY_TABLES, IDENTITY_ROOM)):
        data, layout = plain_stripped(plain_skeleton(work, tables, room), room)
        if keep:
            Path(keep + "." + const.lower()).write_bytes(data)
        block += [f"    const {const} = {{ size: {len(data)}, tables: {{"]
        block += [f"      {name}: {json.dumps(table)}," for name, table in layout.items()]
        block += ["    }, packed: ["] + letters(data) + ["    ] };"]
    js = MAKER.read_text(encoding="utf-8")
    MAKER.write_text(js[:js.index(MARKS[0])] + "\n".join(block + [""]) + js[js.index(MARKS[1]):], encoding="utf-8", newline="\n")
    print(f"{MAKER.name} is {MAKER.stat().st_size:,} bytes.")


def main():
    parser = argparse.ArgumentParser(description="Writes a made-up SRUDB.dat with Windows' own database engine.")
    parser.add_argument("out", nargs="?")
    parser.add_argument("--page", type=int, default=4096)
    parser.add_argument("--days", type=int, default=60)
    parser.add_argument("--wide", type=int, default=0)
    parser.add_argument("--usage")
    parser.add_argument("--rows")
    parser.add_argument("--extend", type=int, default=0)
    parser.add_argument("--format", type=int, default=0)
    parser.add_argument("--blank", action="store_true")
    parser.add_argument("--read")
    parser.add_argument("--skeleton", action="store_true")
    parser.add_argument("--only-wide", action="store_true")
    parser.add_argument("--ual", type=int, default=None)
    parser.add_argument("--identity", action="store_true")
    args = parser.parse_args()
    if sys.platform != "win32":
        raise SystemExit("This needs Windows: it uses esent.dll.")
    with tempfile.TemporaryDirectory() as work:
        if args.read:
            json.dump(read(os.path.abspath(args.read), work), sys.stdout)
            return
        if args.skeleton:
            write_skeleton(work, args.out)
            return
        if not args.out:
            parser.error("say where to write the database")
        out = os.path.abspath(args.out)
        if os.path.exists(out):
            os.remove(out)
        usage = json.loads(Path(args.usage).read_text(encoding="utf-8")) if args.usage else None
        extend = args.extend or (2 if args.blank else 0)
        if args.ual is not None:
            build_ual(out, args.page, args.ual, work, extend, args.format)
        elif args.identity:
            build_identity(out, args.page, work, extend, args.format)
        else:
            build(out, args.page, args.days, args.wide, usage, work, extend, args.format, not args.only_wide)
        if args.blank:
            blank(out)
        if args.rows:
            Path(args.rows).write_text(json.dumps(read(out, work)), encoding="utf-8")


if __name__ == "__main__":
    main()
