"""Registry hives: docs/evidence/registry.js and the hives docs/evidence/registry.make.js writes.

Everything in the hives is made up (tests/evidence_registry.js has the machine FS01 and its accounts).
The reader and the maker are checked against Windows itself, mostly through its offline registry library, offreg.dll:

- hives that library wrote are read, and every key, time and value must be what the library itself lists
  (tests/data/registry/windows-written.zip holds six it wrote, so this runs on any machine);
- where the library is there, it writes them afresh, with a key of 1,200 subkeys and a value of 70,000 bytes;
- where the library is there, it opens every hive the maker writes and must list what was asked for;
- on Windows, the loader Windows uses for its own hives loads every hive the maker writes, and lists the same;
- where the library is there, it puts back the changes in the .LOG files the maker writes, whole, damaged and out of
  order, and must come to the same keys as the reader, or refuse the hive where the reader says changes are missing.

`python tests/test_evidence_registry.py --write-fixtures` writes the zip again (Windows only). It stops if
a hive holds the name of the machine or the account that made it.
"""
from __future__ import annotations

import ctypes
import getpass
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
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "data" / "registry" / "windows-written.zip"
KEPT = ("SYSTEM", "SOFTWARE", "NTUSER.DAT", "SAM", "UsrClass.dat", "Amcache.hve")
# What reading a made-up hive has to say about it. The others are read without a word.
NOTES = {"Amcache.hve": ["Amcache gives no folder for 1 program file, because this version of Windows does not record it."]}
SID = "S-1-5-21-1111111111-2222222222-3333333333"
EPOCH = 11644473600


def at(text: str) -> int:
    return int(datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp())


def node(*args: str):
    """Runs the harness. None when Node is older than 20."""
    done = subprocess.run(["node", str(ROOT / "tests" / "evidence_registry.js"), str(ROOT), *args], capture_output=True, text=True, encoding="utf-8")
    if done.returncode == 3:
        return None
    if done.returncode:
        raise AssertionError(done.stderr[:2000])
    return json.loads(done.stdout)


class Offreg:
    """Windows' offline registry library: it writes and reads hive files without loading them into the registry."""

    def __init__(self, dll):
        handle, dword, text, to = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.POINTER
        self.dll, self.handle, self.dword = dll, handle, dword
        for name, args in {
            "ORCreateHive": [to(handle)], "OROpenHive": [text, to(handle)], "ORCloseHive": [handle], "ORSaveHive": [handle, text, dword, dword],
            "ORCreateKey": [handle, text, text, dword, ctypes.c_void_p, to(handle), to(dword)], "OROpenKey": [handle, text, to(handle)], "ORCloseKey": [handle],
            "ORSetValue": [handle, text, dword, ctypes.c_char_p, dword],
            "OREnumKey": [handle, dword, text, to(dword), text, to(dword), ctypes.c_void_p],
            "OREnumValue": [handle, dword, text, to(dword), to(dword), ctypes.c_void_p, to(dword)],
            "ORQueryInfoKey": [handle, text, to(dword)] + [to(dword)] * 7 + [to(ctypes.c_uint64)],
        }.items():
            getattr(dll, name).argtypes = args
            getattr(dll, name).restype = dword

    @classmethod
    def load(cls):
        path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "offreg.dll"
        if sys.platform != "win32" or not path.exists():
            return None
        try:
            return cls(ctypes.WinDLL(str(path)))
        except OSError:
            return None

    def call(self, name: str, *args):
        code = getattr(self.dll, name)(*args)
        if code:
            raise OSError(f"{name} failed with error {code}")

    def write(self, keys: dict, path: Path) -> None:
        """Writes a hive with these keys: {path: {"values": [[name, type, data in hex]]}}."""
        hive, made = self.handle(), {}
        self.call("ORCreateHive", ctypes.byref(hive))
        try:
            for key, wanted in keys.items():
                parent, so_far = hive, ""
                for part in key.split("\\"):
                    so_far = so_far + "\\" + part if so_far else part
                    if so_far.upper() not in made:
                        made[so_far.upper()] = self.handle()
                        self.call("ORCreateKey", parent, part, None, 0, None, ctypes.byref(made[so_far.upper()]), None)
                    parent = made[so_far.upper()]
                for name, kind, data in wanted["values"]:
                    raw = bytes.fromhex(data)
                    self.call("ORSetValue", parent, name, kind, raw, len(raw))
            if path.exists():
                path.unlink()
            self.call("ORSaveHive", hive, str(path), 10, 0)
        finally:
            for key in made.values():
                self.dll.ORCloseKey(key)
            self.dll.ORCloseHive(hive)

    def tree(self, path: Path) -> dict:
        """Every key of a hive as Windows lists it: {path: [last write as a FILETIME, {value name: [type, data in hex]}]}."""
        hive, out = self.handle(), {}
        self.call("OROpenHive", str(path), ctypes.byref(hive))

        def walk(key, where: str, depth: int) -> None:
            subkeys, values, longest_key, longest_name, longest_data = (self.dword() for _ in range(5))
            written = ctypes.c_uint64()
            self.call("ORQueryInfoKey", key, None, None, ctypes.byref(subkeys), ctypes.byref(longest_key), None, ctypes.byref(values),
                      ctypes.byref(longest_name), ctypes.byref(longest_data), None, ctypes.byref(written))
            found = {}
            for i in range(values.value):
                name, size = ctypes.create_unicode_buffer(longest_name.value + 2), self.dword(longest_name.value + 2)
                data, held, kind = ctypes.create_string_buffer(longest_data.value + 2), self.dword(longest_data.value + 2), self.dword()
                self.call("OREnumValue", key, i, name, ctypes.byref(size), ctypes.byref(kind), data, ctypes.byref(held))
                found[name[:size.value]] = [kind.value, data.raw[:held.value].hex()]
            out[where] = [written.value, found]
            for i in range(subkeys.value if depth < 40 else 0):
                name, size, kid = ctypes.create_unicode_buffer(longest_key.value + 2), self.dword(longest_key.value + 2), self.handle()
                self.call("OREnumKey", key, i, name, ctypes.byref(size), None, None, None)
                self.call("OROpenKey", key, name.value, ctypes.byref(kid))
                try:
                    walk(kid, where + "\\" + name.value if where else name.value, depth + 1)
                finally:
                    self.dll.ORCloseKey(kid)

        try:
            walk(hive, "", 0)
        finally:
            self.dll.ORCloseHive(hive)
        return out


def kernel_tree(path: Path):
    """Every key of a hive as Windows itself lists it once the hive is loaded, in the shape `Offreg.tree` gives.

    The hive is loaded as an application hive (RegLoadAppKey), which needs no administrator and is seen by this
    process only. Windows writes to a hive it loads, so give it a copy. None where that cannot be done here.
    """
    if sys.platform != "win32":
        return None
    api, handle, dword, to = ctypes.WinDLL("advapi32"), ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER
    for name, args in {
        "RegLoadAppKeyW": [ctypes.c_wchar_p, to(handle), dword, dword, dword], "RegOpenKeyExW": [handle, ctypes.c_wchar_p, dword, dword, to(handle)], "RegCloseKey": [handle],
        "RegQueryInfoKeyW": [handle, ctypes.c_wchar_p, to(dword), to(dword)] + [to(dword)] * 7 + [to(ctypes.c_uint64)],
        "RegEnumKeyExW": [handle, dword, ctypes.c_wchar_p, to(dword), to(dword), ctypes.c_wchar_p, to(dword), ctypes.c_void_p],
        "RegEnumValueW": [handle, dword, ctypes.c_wchar_p, to(dword), to(dword), to(dword), ctypes.c_void_p, to(dword)],
    }.items():
        getattr(api, name).argtypes = args
        getattr(api, name).restype = dword
    hive, out, read = handle(), {}, 0x20019
    code = api.RegLoadAppKeyW(str(path), ctypes.byref(hive), read, 0, 0)
    if code in (5, 1314):  # not allowed here
        return None
    if code:
        raise OSError(f"Windows would not load {path.name}: error {code}")

    def walk(key, where: str, depth: int) -> None:
        subkeys, longest_key, values, longest_name, longest_data = (dword() for _ in range(5))
        written = ctypes.c_uint64()
        if api.RegQueryInfoKeyW(key, None, None, None, ctypes.byref(subkeys), ctypes.byref(longest_key), None, ctypes.byref(values), ctypes.byref(longest_name), ctypes.byref(longest_data), None, ctypes.byref(written)):
            raise OSError("RegQueryInfoKey failed")
        found = {}
        for i in range(values.value):
            name, size = ctypes.create_unicode_buffer(longest_name.value + 2), dword(longest_name.value + 2)
            data, held, kind = ctypes.create_string_buffer(longest_data.value + 2), dword(longest_data.value + 2), dword()
            if api.RegEnumValueW(key, i, name, ctypes.byref(size), None, ctypes.byref(kind), data, ctypes.byref(held)):
                raise OSError("RegEnumValue failed")
            found[name[:size.value]] = [kind.value, data.raw[:held.value].hex()]
        out[where] = [written.value, found]
        for i in range(subkeys.value if depth < 40 else 0):
            name, size, kid = ctypes.create_unicode_buffer(longest_key.value + 2), dword(longest_key.value + 2), handle()
            if api.RegEnumKeyExW(key, i, name, ctypes.byref(size), None, None, None, None) or api.RegOpenKeyExW(key, name.value, 0, read, ctypes.byref(kid)):
                raise OSError("A subkey could not be opened")
            try:
                walk(kid, where + "\\" + name.value if where else name.value, depth + 1)
            finally:
                api.RegCloseKey(kid)

    try:
        walk(hive, "", 0)
    finally:
        api.RegCloseKey(hive)
    return out


def cells(hive: bytes) -> dict:
    """How many cells of each kind a hive file has in use, counted bin by bin."""
    found, start = {}, 4096
    while start + 32 <= len(hive) and hive[start:start + 4] == b"hbin":
        size = struct.unpack_from("<I", hive, start + 8)[0]
        at_ = start + 32
        while at_ + 8 <= start + size:
            length = struct.unpack_from("<i", hive, at_)[0]
            if length < 0 and hive[at_ + 4:at_ + 6] in (b"nk", b"vk", b"lf", b"lh", b"li", b"ri", b"sk", b"db"):
                found[hive[at_ + 4:at_ + 6].decode()] = found.get(hive[at_ + 4:at_ + 6].decode(), 0) + 1
            if not length:
                break
            at_ += abs(length)
        start += size
    return found


def seconds(filetime: int) -> int:
    return filetime // 10_000_000 - EPOCH


def names_in(hive: bytes) -> bool:
    """Whether a file holds the name of this machine or of the account running this, as ASCII or UTF-16."""
    for name in (socket.gethostname(), getpass.getuser()):
        for form in {name, name.upper(), name.lower()}:
            if len(form) > 1 and (form.encode("ascii", "ignore") in hive or form.encode("utf-16le") in hive):
                return True
    return False


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class RegistryTests(unittest.TestCase):
    made, kept = None, {}

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.made = node("make", str(Path(cls.folder.name) / "made"))
        cls.offreg = Offreg.load()

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def setUp(self):
        if self.made is None:
            self.skipTest("Node is older than 20")

    def read(self, name: str) -> dict:
        got = self.made["hives"][name]["read"]
        self.assertEqual(got.get("notes", []), NOTES.get(name, []), name)
        self.assertEqual(got["records"], len(self.made["hives"][name]["tree"]))  # every key is counted
        return got

    def events(self, got: dict, kind: str) -> list:
        return [e for e in got["events"] if e["kind"] == kind]

    # ---- what is read from each hive
    def test_system(self):
        got = self.read("SYSTEM")
        self.assertEqual(got["what"], "SYSTEM registry hive")
        self.assertEqual({f["label"]: f["value"] for f in got["machine"]}, {
            "Current control set": "ControlSet001", "Computer name": "FS01",
            "Time zone": "GMT Standard Time, UTC+00:00; UTC+01:00 with daylight saving, in use when the machine last ran",
            "Last shut down": "2026-03-13 01:10:00 UTC", "Remote Desktop": "On, port 3390 (the usual is 3389)",
            "Windows Firewall": "Domain: on, Private: on, Public: off"})
        self.assertEqual(next(f["from"] for f in got["machine"] if f["label"] == "Computer name"), "SYSTEM, ControlSet001\\Control\\ComputerName\\ComputerName, ComputerName")
        self.assertEqual({e["kind"] for e in got["events"]}, {"service", "usb"})
        self.assertTrue(all(e["t"] > 0 and e["what"][0].isupper() and not e["what"].endswith(".") for e in got["events"]))

        # A service is an event at its key's last write. One with no ImagePath is left out.
        services = {e["from"].rsplit("\\", 1)[1]: e for e in self.events(got, "service")}
        self.assertEqual(set(services), {"PSEXESVC", "ExampleBackup", "exdrv", "ExNet", "bam"})
        self.assertEqual(services["PSEXESVC"], {"t": at("2026-03-12 23:35:10"), "kind": "service", "what": "Service set up or changed", "who": "LocalSystem",
                                                "path": "%SystemRoot%\\PSEXESVC.exe", "detail": "PSEXESVC: starts when it is asked for, runs as LocalSystem. The time is when its key last changed",
                                                "from": "SYSTEM, ControlSet001\\Services\\PSEXESVC"})
        backup = services["ExampleBackup"]
        self.assertEqual((backup["path"], backup["command"], backup["who"]), ("C:\\Program Files\\Example Backup\\agent.exe", '"C:\\Program Files\\Example Backup\\agent.exe" --service', ".\\svc_backup"))
        self.assertIn("ExampleBackup (Example Backup Agent): starts by itself when Windows starts", backup["detail"])
        self.assertEqual(services["exdrv"]["what"], "Driver set up or changed")
        self.assertEqual(services["ExNet"]["path"], "%SystemRoot%\\System32\\svchost.exe")
        self.assertIn("loads %SystemRoot%\\System32\\exnet.dll", services["ExNet"]["detail"])

        # A USB drive with its three times, and one with none, which gets its key's.
        usb = [(e["what"], e["t"], e["serial"]) for e in self.events(got, "usb")]
        self.assertEqual(usb, [("USB drive first plugged in", at("2026-02-01 12:00:00"), "AA00112233445566"), ("USB drive last plugged in", at("2026-03-12 23:44:00"), "AA00112233445566"),
                               ("USB drive last unplugged", at("2026-03-12 23:59:00"), "AA00112233445566"), ("USB drive's record last changed", at("2025-12-24 16:00:00"), "6&1a2b3c4d&0&_")])
        first = self.events(got, "usb")[0]
        self.assertEqual((first["vendor"], first["product"], first["detail"]), ("Example", "Flash Drive", "Example Flash Drive, version 1.00, serial number AA00112233445566"))
        self.assertTrue(first["from"].endswith("\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\0064"))
        self.assertIn("made up by Windows", self.events(got, "usb")[3]["detail"])

        # BAM: the newer place and the older one. Its Version and SequenceNumber values are not programs.
        bam = [(p["path"], p["who"], p["last"], p["first"], p["count"]) for p in got["programs"] if p["by"] == "bam"]
        self.assertEqual(bam, [("\\Device\\HarddiskVolume3\\Users\\Public\\rclone.exe", SID + "-1001", at("2026-03-12 23:41:00"), 0, 0),
                               ("\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe", SID + "-1001", at("2026-03-12 23:30:00"), 0, 0),
                               ("Microsoft.Example_8wekyb3d8bbwe", SID + "-1001", at("2026-03-10 09:00:00"), 0, 0),
                               ("\\Device\\HarddiskVolume3\\ProgramData\\mimikatz.exe", SID + "-500", at("2026-03-12 23:22:00"), 0, 0)])

        # ShimCache: 174 entries in a value too large for one cell. It never says a program ran.
        blob = next(v for path, _, values in self.made["hives"]["SYSTEM"]["tree"] if path.endswith("AppCompatCache") for v in values)
        self.assertGreater(len(blob[2]) // 2, 16344)
        shim = [p for p in got["programs"] if p["by"] == "shimcache"]
        self.assertEqual(len(shim), 173)  # the Store app among them is not a file
        self.assertTrue(all(p["first"] == 0 and p["last"] == 0 and p["count"] == 0 for p in shim))
        self.assertEqual(shim[0], {"path": "C:\\Users\\Public\\rclone.exe", "by": "shimcache", "who": "", "first": 0, "last": 0, "count": 0, "modified": at("2026-03-12 23:38:00"),
                                   "facts": [{"label": "File last changed", "value": "2026-03-12 23:38:00 UTC"}, {"label": "Place in the list", "value": "1 of 174, newest first"}],
                                   "from": "SYSTEM, ControlSet001\\Control\\Session Manager\\AppCompatCache, AppCompatCache"})
        self.assertEqual(shim[1]["path"], "C:\\ProgramData\\mimikatz.exe")
        self.assertEqual(shim[2]["facts"][1]["value"], "4 of 174, newest first")
        self.assertEqual(shim[-1]["modified"], at("2025-11-02 09:00:00") + 169)

    def test_software(self):
        got = self.read("SOFTWARE")
        self.assertEqual(got["what"], "SOFTWARE registry hive")
        facts = [(f["label"], f["value"]) for f in got["machine"]]
        self.assertEqual(facts, [
            ("Windows", 'Windows 11 Pro (the hive says "Windows 10 Pro", as Windows 11 does)'), ("Windows version", "23H2"), ("Windows build", "22631.3155"),
            ("Windows installed", "2025-11-02 09:14:07 UTC"), ("Registered owner", "Example Ltd"),
            ("Account", f"j.example: {SID}-1001, folder C:\\Users\\j.example"), ("Account", f"svc_backup: {SID}-1002, folder C:\\Users\\svc_backup")])
        self.assertEqual(got["accounts"], [{"sid": SID + "-1001", "name": "", "folder": "j.example"}, {"sid": SID + "-1002", "name": "", "folder": "svc_backup"}])

        starts = [(e["from"].split(", ", 1)[1], e["t"], e["what"], e["path"], e.get("command", "")) for e in self.events(got, "autostart")]
        run, cv = "Microsoft\\Windows\\CurrentVersion\\", "Microsoft\\Windows NT\\CurrentVersion\\"
        self.assertEqual(starts, [
            (run + "Run, SecurityHealth", at("2026-03-12 23:52:00"), "Set to start at every sign-in", "%windir%\\system32\\SecurityHealthSystray.exe", ""),
            (run + "Run, Updater", at("2026-03-12 23:52:00"), "Set to start at every sign-in", "C:\\ProgramData\\upd\\updater.exe", '"C:\\ProgramData\\upd\\updater.exe" /background'),
            ("WOW6432Node\\" + run + "Run, Example32", at("2025-11-02 11:00:00"), "Set to start at every sign-in", "C:\\Program Files (x86)\\Example Suite\\tray.exe", "C:\\Program Files (x86)\\Example Suite\\tray.exe -min"),
            (run + "RunOnce, Cleanup", at("2026-03-12 23:53:00"), "Set to start once, at the next sign-in", "cmd.exe", "cmd.exe /c del C:\\Users\\Public\\stage.bat"),
            # Shell is the usual explorer.exe, so only Userinit is reported, and the path is the part that is not usual.
            (cv + "Winlogon, Userinit", at("2026-03-12 23:54:00"), "Sign-in program changed from the usual", "C:\\ProgramData\\upd\\logon.exe", "C:\\Windows\\system32\\userinit.exe,C:\\ProgramData\\upd\\logon.exe"),
            (cv + "Image File Execution Options\\sethc.exe, Debugger", at("2026-03-12 23:55:00"), "Set to start in place of another program", "C:\\Windows\\System32\\cmd.exe", "")])
        shared = [e["detail"] for e in self.events(got, "autostart")]
        self.assertTrue(all("The time is when the" in d and "key last changed" in d for d in shared))
        self.assertIn("shared by every entry in it", shared[0])
        self.assertIn("Starts whenever sethc.exe is started", shared[5])

        installed = [(e["t"], e["path"], e["detail"]) for e in self.events(got, "installed")]
        self.assertEqual(installed, [
            (at("2026-03-01 09:15:00"), "C:\\Program Files\\Example Archiver\\", "Example Archiver 2.1 (x64), by Example Software Ltd, install date 2026-03-01. The time is when its uninstall key last changed"),
            (at("2026-03-12 23:36:00"), "", "Example Remote Support 7.4.1, by Example Remote GmbH. The time is when its uninstall key last changed")])

        left_out = [(e["t"], e["what"], e["path"], e["detail"].split(". ")[0]) for e in self.events(got, "defender-exclusion")]
        self.assertEqual(left_out, [(at("2026-03-12 23:33:00"), "File or folder left out of virus scans", "C:\\Users\\Public", "C:\\Users\\Public"),
                                    (at("2026-03-12 23:33:05"), "File type left out of virus scans", "", "7z"), (at("2026-03-12 23:33:10"), "Program left out of virus scans", "rclone.exe", "rclone.exe")])
        off = [(e["t"], e["what"], e["from"].rsplit(", ", 1)[1]) for e in self.events(got, "defender-off")]
        self.assertEqual(off, [(at("2026-03-12 23:32:00"), "Windows Defender turned off", "DisableAntiSpyware"),
                               (at("2026-03-12 23:32:30"), "Defender's real-time protection turned off", "DisableRealtimeMonitoring")])  # the one set to 0 is not reported

        # A network's two dates are the machine's clock time, and say so.
        nets = [(e["what"], e["t"], e["local"], e["detail"]) for e in self.events(got, "network")]
        said = "Example-Office (wireless, private), router 00-00-5E-00-53-01. The time is the machine's own clock time, not UTC"
        self.assertEqual(nets, [("Network first joined", at("2025-11-02 09:30:00"), True, said), ("Network last joined", at("2026-03-12 08:05:00"), True, said)])
        self.assertEqual(len(got["events"]), 6 + 2 + 3 + 2 + 2)

    def test_an_accounts_own_hive(self):
        got = self.read("NTUSER.DAT")
        self.assertEqual(got["what"], "NTUSER.DAT registry hive")
        self.assertTrue(all(e["who"] == "j.example" for e in got["events"]))
        soft = "NTUSER.DAT, Software\\Microsoft\\"
        by_kind = {kind: [(e["t"], e["what"], e["path"], e["from"]) for e in self.events(got, kind)] for kind in ("autostart", "installed", "rdp-out", "share")}
        by_kind["opened"] = [(e["t"], e["what"], e["path"], e["from"]) for e in self.events(got, "opened") if e["what"].startswith("Opened in")]
        self.assertEqual(by_kind["autostart"], [
            (at("2026-03-12 23:56:00"), "Set to start at every sign-in", "C:\\Users\\j.example\\AppData\\Local\\od\\sync.exe", soft + "Windows\\CurrentVersion\\Run, Sync"),
            (at("2026-03-12 23:57:00"), "Windows shell changed from the usual", "C:\\Users\\j.example\\AppData\\Roaming\\shell.exe", soft + "Windows NT\\CurrentVersion\\Winlogon, Shell")])
        self.assertEqual(by_kind["installed"], [(at("2026-01-15 14:00:00"), "Program installed or updated", "", soft + "Windows\\CurrentVersion\\Uninstall\\ExampleChat")])
        self.assertEqual(by_kind["rdp-out"], [(at("2026-03-12 23:47:00"), "Connected out by Remote Desktop", "", soft + "Terminal Server Client\\Servers\\fs02.example.org")])
        out = self.events(got, "rdp-out")[0]
        self.assertEqual((out["host"], out["detail"]), ("fs02.example.org", "To fs02.example.org, signing in as EXAMPLE\\administrator. The time is when this computer's entry last changed"))
        self.assertEqual(by_kind["share"], [(at("2026-03-12 23:48:00"), "Network share used", "\\\\fs02.example.org\\finance", soft + "Windows\\CurrentVersion\\Explorer\\MountPoints2\\##fs02.example.org#finance")])
        # Each Office document has a time of its own.
        self.assertEqual(by_kind["opened"], [
            (at("2026-03-12 23:51:00"), "Opened in Excel", "\\\\fs02.example.org\\finance\\payroll 2026.xlsx", soft + "Office\\16.0\\Excel\\User MRU\\ADAL_0123456789ABCDEF\\File MRU, Item 1"),
            (at("2026-03-10 11:00:00"), "Opened in Excel", "https://example.org/sites/finance/budget.xlsx", soft + "Office\\16.0\\Excel\\User MRU\\ADAL_0123456789ABCDEF\\File MRU, Item 2"),
            (at("2026-03-12 16:20:00"), "Opened in Word", "C:\\Users\\j.example\\Documents\\board minutes.docx", soft + "Office\\16.0\\Word\\File MRU, Item 1")])
        self.assertEqual(len(got["events"]), 8 + 2 + 2 + 2 + 3)  # and two each through dialogs, typed and saved sessions, and three folders

        # UserAssist: names in ROOT13, a folder written as a number, both lists, and one that was only ever in front.
        ran = [(p["path"], p["count"], p["last"], p["first"], p["who"], {f["label"]: f["value"] for f in p["facts"]}) for p in got["programs"]]
        self.assertTrue(all(p["by"] == "userassist" for p in got["programs"]))
        self.assertEqual(ran, [
            ("%SystemRoot%\\System32\\cmd.exe", 4, at("2026-03-12 23:30:00"), 0, "j.example", {"Time in front": "3 min 20 s", "Times brought to the front": "6", "Written in the hive as": "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\cmd.exe"}),
            ("C:\\Users\\Public\\rclone.exe", 2, at("2026-03-12 23:41:00"), 0, "j.example", {}),
            ("Microsoft.Windows.Explorer", 0, 0, 0, "j.example", {"Time in front": "1 h 6 min", "Times brought to the front": "31"}),
            ("%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Accessories\\Notepad.lnk", 1, at("2026-03-11 10:00:00"), 0, "j.example",
             {"Started from": "a shortcut", "Written in the hive as": "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}\\Accessories\\Notepad.lnk"})])
        self.assertTrue(got["programs"][1]["from"].endswith("\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count, P:\\Hfref\\Choyvp\\epybar.rkr"))

        new = ("Typed into the address bar", "Opened or saved through a file dialog", "Folders last used by each program's file dialog", "Folders opened in File Explorer")
        lists = {entry["title"]: entry for entry in got["lists"] if entry["title"] not in new}
        self.assertTrue(all(entry["who"] == "j.example" and entry["from"].startswith("NTUSER.DAT, Software\\") and len(entry["rows"]) <= 200 for entry in got["lists"]))
        self.assertEqual({title: entry["rows"] for title, entry in lists.items()}, {
            "Typed into the Run box": ["\\\\fs02.example.org\\c$", "cmd", "powershell -ep bypass"],  # in the order MRUList gives: c, a, b
            "Typed into File Explorer's address bar": ["\\\\fs02.example.org\\finance", "C:\\Users\\Public"],
            "Files opened lately (names only)": ["passwords.txt", "payroll 2026.xlsx", "finance"],  # in the order MRUListEx gives: 1, 0, 2
            "Folders opened lately (names only)": ["finance"],
            "Searched for in File Explorer": ["payroll", "password"],
            "Remote Desktop: computers typed in": ["fs02.example.org", "192.0.2.15"],
            "7-Zip: archives made": ["C:\\Users\\Public\\finance.7z", "C:\\Users\\Public\\out.7z"],
            "7-Zip: folders looked at": ["C:\\Users\\Public\\", "\\\\fs02.example.org\\finance\\"],
            "WinRAR: archives opened or made": ["C:\\Users\\Public\\staged.rar", "C:\\Users\\j.example\\Downloads\\old.rar"],
            "WinRAR: names given to new archives": ["staged.rar"],
            "PuTTY: saved connections": [{"text": "jump host", "note": "deploy@jump.example.org, port 22; last changed 2026-02-20 08:00:00 UTC"}, {"text": "Default Settings", "note": "last changed 2026-02-01 08:00:00 UTC"}],
            "PuTTY: servers connected to": ["jump.example.org, port 22", "192.0.2.40, port 2222"],
            "WinSCP: saved connections": [{"text": "deploy@files.example.org", "note": "deploy@files.example.org, port 2222; last changed 2026-03-12 23:59:30 UTC"}]})
        self.assertEqual(lists["Typed into the Run box"]["t"], at("2026-03-12 23:49:00"))
        self.assertNotIn("NEVER-READ", json.dumps(got))  # the password WinSCP saved

    def test_folders_opened_in_file_explorer(self):
        got = self.read("UsrClass.dat")
        bag = "UsrClass.dat, Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU"
        self.assertTrue(all((e["kind"], e["what"], e["who"]) == ("browsed", "Folder opened in File Explorer", "j.example") for e in got["events"]))
        # Only the newest folder of each key has the time of a visit. The rest have their own times, or no event.
        self.assertEqual([(e["path"], e["t"], e["visit"], e["from"]) for e in got["events"]], [
            ("This PC", at("2026-03-12 23:50:00"), True, bag + ", 0"),
            ("E:\\", at("2026-03-12 23:50:00"), True, bag + "\\0, 0"),
            ("E:\\Payroll and pensions", at("2026-03-12 23:50:00"), True, bag + "\\0\\0, 1"),
            ("E:\\Payroll and pensions\\2026", at("2026-03-12 23:50:00"), True, bag + "\\0\\0\\1, 0"),
            ("E:\\Old backups", at("2026-03-12 22:10:00"), False, bag + "\\0\\0, 0"),
            ("C:\\Users", at("2026-03-09 08:00:00"), True, bag + "\\0\\1, 0"),
            ("C:\\Users\\Public", at("2026-03-09 08:00:00"), True, bag + "\\0\\1\\0, 0"),
            ("\\\\FS01\\Finance", at("2026-03-12 23:48:00"), True, bag + "\\1, 0"),
            ("\\\\FS01\\Finance\\Bank", at("2026-03-12 23:48:00"), True, bag + "\\1\\0, 0")])
        details = {e["path"]: e["detail"] for e in got["events"]}
        self.assertEqual(details["E:\\Payroll and pensions"], "On drive E. The folder opened most recently in E:\\. The time is when Windows last wrote that down")
        self.assertEqual(details["E:\\Old backups"], "On drive E. Not the time of a visit: it is when the folder itself was last accessed, as noted here. When it was opened was not kept")
        self.assertEqual(got["counts"], [["Folders opened in File Explorer", 11], ["Folders that could not be named", 0]])
        away = "On a removable or network drive"
        self.assertEqual(got["lists"], [{"title": "Folders opened in File Explorer", "who": "j.example", "from": bag, "t": at("2026-03-12 23:50:00"), "rows": [
            {"text": "This PC", "note": ""}, {"text": "E:\\", "note": away}, {"text": "E:\\Payroll and pensions", "note": away}, {"text": "E:\\Payroll and pensions\\2026", "note": away},
            {"text": "\\\\FS01\\Finance", "note": away}, {"text": "\\\\FS01\\Finance\\Bank", "note": away}, {"text": "C:\\Users", "note": ""}, {"text": "C:\\Users\\Public", "note": ""},
            {"text": "E:\\Old backups", "note": away}, {"text": "C:\\", "note": ""}, {"text": "Network", "note": ""}]}])

    def test_file_dialogs_typed_addresses_and_saved_sessions(self):
        got = self.read("NTUSER.DAT")
        lists = {entry["title"]: entry["rows"] for entry in got["lists"]}
        book = "\\\\FS01\\Finance\\Bank\\Überweisungen März 2026.xlsx"
        self.assertEqual(lists["Opened or saved through a file dialog"], ["E:\\Payroll and pensions\\readme", book, "Documents\\budget.xlsx"])
        self.assertEqual(lists["Folders last used by each program's file dialog"], [{"text": "E:\\Payroll and pensions", "note": "notepad.exe"}, {"text": "\\\\FS01\\Finance\\Bank", "note": "EXCEL.EXE"}])
        chosen = [(e["t"], e["path"], e["from"].rsplit("\\", 1)[1]) for e in self.events(got, "opened") if e["what"] == "Opened or saved through a file dialog"]
        self.assertEqual(chosen, [(at("2026-03-12 23:43:00"), "E:\\Payroll and pensions\\readme", "*, 0"), (at("2026-03-12 23:42:00"), book, "xlsx, 1")])
        self.assertEqual(lists["Typed into the address bar"], ["ftp://deploy@files.example.com/in", "C:\\Users\\Public", "http://203.0.113.20/tools"])
        self.assertEqual([(e["t"], e["detail"], e["path"]) for e in self.events(got, "typed")], [
            (at("2026-03-12 23:20:00"), "ftp://deploy@files.example.com/in", ""), (at("2026-03-11 09:00:00"), "C:\\Users\\Public", "C:\\Users\\Public")])
        after = ". The time is when the session was last changed, which need not be when it was used"
        self.assertEqual([(e["t"], e["what"], e["host"], e["detail"]) for e in self.events(got, "remote-out")], [
            (at("2026-02-20 08:00:00"), "PuTTY session saved", "jump.example.org", "To jump.example.org as deploy, port 22, by ssh" + after),
            (at("2026-03-12 23:59:30"), "WinSCP session saved", "files.example.org", "To files.example.org as deploy, port 2222" + after)])
        self.assertEqual([(e["path"], e["t"], e["visit"]) for e in self.events(got, "browsed")], [
            ("Desktop", at("2026-03-05 10:00:00"), True), ("Desktop\\Договоры 2026", at("2026-03-05 10:00:00"), True), ("Desktop\\handover", at("2026-02-28 12:00:00"), False)])
        self.assertEqual(self.read("SYSTEM")["zone"], {"bias": -60, "name": "GMT Standard Time"})

    def test_unusual_shell_items(self):
        got = self.damaged()
        for name, (wanted, path, notes, leaked) in got["items"].items():
            self.assertEqual(path, wanted, name)
            self.assertFalse(leaked, name)  # the password an FTP item holds
            self.assertEqual(len(notes), 1 if name == "nothing" else 0, name)
        self.assertEqual(got["once"], ["Documents\\a.docx"])
        self.assertEqual(got["round"][0], ["Folders opened in File Explorer", 20000])

    def test_local_accounts_and_never_a_password_hash(self):
        got = self.read("SAM")
        self.assertEqual(got["what"], "SAM registry hive")
        self.assertEqual(got["accounts"], [{"sid": SID + "-500", "rid": 500, "name": "Administrator", "folder": ""}, {"sid": SID + "-1001", "rid": 1001, "name": "j.example", "folder": ""},
                                           {"sid": SID + "-1002", "rid": 1002, "name": "support", "folder": ""}])
        self.assertEqual([(f["label"], f["value"], f["from"]) for f in got["machine"]], [
            ("Local account", "Administrator (number 500), turned off: made 2025-11-02 09:14:30 UTC, never signed in, 0 sign-ins", "SAM, SAM\\Domains\\Account\\Users\\000001F4, F"),
            ("Local account", "j.example (number 1001): made 2025-11-02 09:20:11 UTC, last signed in 2026-03-12 08:01:00 UTC, password last set 2025-11-02 09:21:00 UTC, 14 sign-ins", "SAM, SAM\\Domains\\Account\\Users\\000003E9, F"),
            ("Local account", "support (number 1002): made 2026-03-12 23:29:00 UTC, last signed in 2026-03-12 23:31:00 UTC, password last set 2026-03-12 23:29:00 UTC, 1 sign-in", "SAM, SAM\\Domains\\Account\\Users\\000003EA, F")])
        self.assertEqual({e["kind"] for e in got["events"]}, {"account"})
        self.assertEqual([(e["who"], e["what"], e["t"]) for e in got["events"]], [
            ("Administrator", "Local account made", at("2025-11-02 09:14:30")),
            ("j.example", "Local account made", at("2025-11-02 09:20:11")), ("j.example", "Local account last signed in", at("2026-03-12 08:01:00")),
            ("j.example", "Local account's password last set", at("2025-11-02 09:21:00")), ("j.example", "Local account's last failed sign-in", at("2026-03-11 17:45:00")),
            ("support", "Local account made", at("2026-03-12 23:29:00")), ("support", "Local account last signed in", at("2026-03-12 23:31:00")),
            ("support", "Local account's password last set", at("2026-03-12 23:29:00"))])
        # The V values, where the hashes are, hold a marker in the made-up hive. It must be in the hive and never in what is read.
        marker = b"NTHASH-NEVER-READ-THIS!"
        self.assertIn(marker, (Path(self.folder.name) / "made" / "SAM").read_bytes())
        text = json.dumps(got)
        for form in (marker.decode(), marker.hex(), "NTHASH", "NEVER-READ"):
            self.assertNotIn(form, text)

    def test_usrclass_and_amcache(self):
        got = self.read("UsrClass.dat")
        self.assertEqual(got["what"], "UsrClass.dat registry hive")
        self.assertEqual(got["programs"], [
            {"path": "C:\\Users\\Public\\rclone.exe", "by": "muicache", "who": "j.example", "first": 0, "last": 0, "count": 0,
             "facts": [{"label": "Name", "value": "Rsync for cloud storage"}, {"label": "Company", "value": "https://rclone.example"}],
             "from": "UsrClass.dat, Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"},
            {"path": "C:\\Program Files\\Example Suite\\app.exe", "by": "muicache", "who": "j.example", "first": 0, "last": 0, "count": 0,
             "facts": [{"label": "Name", "value": "Example App"}], "from": "UsrClass.dat, Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"}])
        self.assertEqual({e["kind"] for e in got["events"]}, {"browsed"})

        got = self.read("Amcache.hve")
        self.assertEqual(got["what"], "Amcache.hve registry hive")
        self.assertEqual(got["programs"], [
            {"path": "nothing.exe", "by": "amcache", "who": "", "first": at("2026-01-01 00:00:00"), "last": 0, "count": 0, "facts": [], "from": "Amcache.hve, Root\\InventoryApplicationFile\\nopath"},
            {"path": "c:\\users\\public\\rclone.exe", "by": "amcache", "who": "", "first": at("2026-03-12 23:42:00"), "last": 0, "count": 0,
             "facts": [{"label": "SHA-1 of its first 30 MB", "value": "0123456789abcdef0123456789abcdef01234567"}, {"label": "Size", "value": "58,000,000 bytes"},
                       {"label": "Publisher", "value": "example software ltd"}, {"label": "Product", "value": "rclone"}, {"label": "Version", "value": "1.66.0"},
                       {"label": "Built, by its own account", "value": "2026-03-01 10:00:00 UTC"}],
             "from": "Amcache.hve, Root\\InventoryApplicationFile\\rclone.exe|1a2b3c4d5e6f7a8b"},
            {"path": "c:\\program files\\example suite\\tool000.exe", "by": "amcache", "who": "", "first": at("2025-11-03 03:00:00"), "last": 0, "count": 0,
             "facts": [{"label": "SHA-1", "value": "f" * 40}, {"label": "Size", "value": "1,024 bytes"}], "from": "Amcache.hve, Root\\InventoryApplicationFile\\tool000.exe|00aa11bb22cc33dd"}])
        self.assertEqual([(e["kind"], e["what"], e["t"], e["path"], e["detail"]) for e in got["events"]], [
            ("installed", "Program installed", at("2026-03-01 09:15:00"), "C:\\Program Files\\Example Archiver\\",
             "Example Archiver 2.1, by Example Software Ltd, found as AddRemoveProgram. The time is the install date Windows worked out, taken as UTC"),
            ("installed", "Program listed as installed", at("2026-01-20 03:00:00"), "",
             "Example Notes 11.2, by CN=Example, found as AppxPackage. No install date was kept, so the time is when Windows listed it")])

    def test_any_other_hive_is_only_named_and_counted(self):
        self.assertEqual(self.made["hives"]["BCD"]["read"], {"what": "BCD registry hive", "records": 6})
        self.assertEqual(self.made["hives"]["OTHER"]["read"], {"what": "Registry hive", "records": 5})
        # Names that are not Latin-1 are kept as UTF-16, and read back.
        paths = {path for path, _, _ in self.made["hives"]["OTHER"]["tree"]}
        self.assertIn("LocalState\\Ünïcode ключ\\日本語", paths)

    def test_more_subkeys_than_one_list_and_a_value_in_pieces(self):
        hive = self.made["hives"]["MANY"]
        got = hive["read"]
        self.assertEqual([e["from"] for e in got["events"]], [f"SYSTEM, ControlSet001\\Services\\filler{i:04d}" for i in range(1200)])
        self.assertEqual([e["t"] for e in got["events"]], [at("2025-11-02 09:00:00") + i for i in range(1200)])
        values = {name: data for path, _, found in hive["tree"] if path == "ControlSet001\\Control\\Large" for name, _, data in found}
        self.assertEqual(bytes.fromhex(values["Blob"]), bytes((i * 7 + (i >> 8)) & 255 for i in range(70000)))
        self.assertEqual((values["Edge"], values["Over"]), ("03" * 16344, "04" * 16345))
        found = cells((Path(self.folder.name) / "made" / "MANY").read_bytes())
        self.assertEqual((found["ri"], found["lh"] >= 4, found["db"], found["nk"]), (1, True, 2, 1206))

    def damaged(self) -> dict:
        if "odd" not in self.kept:
            self.kept["odd"] = node("damaged")
        return self.kept["odd"]

    def test_a_damaged_hive_does_not_hang_or_crash(self):
        got = self.damaged()
        self.assertEqual(got["wrong"], [])
        self.assertGreater(got["cases"], 2500)
        self.assertEqual(got["cases"], got["nothing"] + got["read"] + got["refused"])
        self.assertTrue(got["nothing"] and got["read"] and got["refused"])
        self.assertLess(got["slowest"], 4000)
        self.assertEqual(got["services"], [5000, ["Only the first 5,000 services were read: the hive has more."]])  # of 5,300
        self.assertTrue(got["oldFormat"])
        self.assertEqual(got["clean"], [])
        self.assertEqual(got["dirty"], ["This hive was not closed cleanly, so its newest changes may be in the .LOG files beside it, which are missing or empty."])
        self.assertEqual(got["log"], {"what": "Registry transaction log (changes waiting to go into its hive; not read)", "records": 0})
        self.assertIn("The file is shorter than the hive says it is, so what was in the missing part could not be read.", got["short"])

    # ---- changes waiting in the .LOG files
    def test_changes_in_the_logs_are_put_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            got = node("logs", tmp)
            self.assertEqual(got["wrong"], [])  # read and look agree, and the bytes they are given are left as they were
            self.assertEqual(got["scrambled"], 600)
            back = "Its newest changes were in the .LOG files beside it: {} put back."
            five, after = back.format("5 sets of them were"), " What came after that was damaged, so anything newer is missing."
            others = " Others could not be used, so a few changes may be missing."
            older = "This hive was not closed cleanly, and the .LOG files beside it are older than it is, so its newest changes may be missing."
            wrong = "This hive was not closed cleanly, and the .LOG files beside it are damaged or do not match it, so its newest changes may be missing."
            missing = "This hive was not closed cleanly, so its newest changes may be in the .LOG files beside it, which are missing or empty."
            dirt = "Its newest changes were in the .LOG file beside it, and were put back."
            # Which of the five changes are in the hive afterwards, and what is said of it.
            wanted = {
                "both logs": ("12345", five), "older sets in LOG2": ("12345", five), "one log": ("12345", five), "a log this far ahead": ("12345", five),
                "third set damaged": ("12", back.format("2 sets of them were") + after), "a number left out": ("12", back.format("2 sets of them were") + after),
                "a number left out between the logs": ("345", back.format("3 sets of them were") + others), "first log damaged": ("345", back.format("3 sets of them were") + others),
                "second log damaged": ("12", back.format("2 sets of them were") + after), "first set in the hive already": ("345", back.format("3 sets of them were")),
                "older logs": ("", older), "a log from an earlier day": ("345", back.format("3 sets of them were")), "another hive's logs": ("", wrong), "no logs": ("", missing), "empty logs": ("", missing), "logs of zeros": ("", wrong),
                "damaged header": ("12345", five), "closed cleanly": ("", None),
                "older kind": ("12345", dirt), "older kind, two logs": ("12345", dirt), "older kind, half written": ("", wrong), "older kind, another time": ("", wrong), "older kind, cut short": ("", wrong)}
            self.assertEqual({name: (case["steps"], case["notes"][0] if case["notes"] else None) for name, case in got["cases"].items()}, wanted)
            if not self.offreg:
                return
            # Windows' own library reads the same files, with the logs beside them.
            for name, case in got["cases"].items():
                refused = "may be missing." in (wanted[name][1] or "") and not case["steps"] or wanted[name][1] == missing
                try:
                    listed = self.offreg.tree(Path(tmp) / case["file"])
                except OSError:
                    # It gives up on a hive it cannot put right, and also on a log cut short in the middle of its bytes.
                    self.assertTrue(refused, name)
                    continue
                self.assertFalse(refused, name)
                self.assertEqual("".join(key[4:] for key in sorted(listed) if listed[key][1].get("big", [0, ""])[1].startswith("01")), case["steps"], name)

    def test_a_service_that_is_only_in_the_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            late = node("logs", tmp)["late"]
        self.assertNotIn("Late", late["without"])
        self.assertIn("Late", late["with"])
        self.assertTrue(late["same"])  # everything else is as if Windows had written it to the hive itself
        self.assertEqual(late["notes"], ["Its newest changes were in the .LOG files beside it: 1 set of them was put back."])

    # ---- one hive opened to walk through
    def opened(self) -> dict:
        if "look" not in self.kept:
            self.kept["look"] = node("look")
        return self.kept["look"]

    def test_the_top_of_a_hive_and_the_way_back(self):
        got = self.opened()
        top, software = got["top"], "Software\\Microsoft\\Windows\\CurrentVersion\\"
        self.assertTrue(got["same"])  # asked for nothing at all, it gives the top
        self.assertEqual((top["title"], top["at"], top["crumbs"], top["rows"], top["total"]), ("NTUSER.DAT registry hive, j.example", "", [{"at": "", "name": "NTUSER.DAT"}], [], 0))
        self.assertEqual(top["branches"][0], {"at": software + "Run", "name": "Run keys", "note": "What starts at every sign-in", "t": at("2026-03-12 23:56:00"), "group": "Good places to look"})
        self.assertEqual([b["name"] for b in top["branches"] if b["group"] == "Every key"], ["Control Panel", "Software"])
        self.assertEqual([b["note"] for b in top["branches"] if b["name"] == "Software"], ["7 keys"])
        kinds = got["kinds"]
        self.assertEqual(kinds["crumbs"], [{"at": "", "name": "NTUSER.DAT"}, {"at": "Software", "name": "Software"}, {"at": "Software\\Example", "name": "Example"}, {"at": "Software\\Example\\Kinds", "name": "Kinds"}])
        self.assertIn("This key last changed on 2026-03-12 12:00:00 UTC", kinds["notes"][0])
        # A key that is not there gives the nearest above it, and names may be in small letters.
        self.assertEqual((got["lost"]["at"], got["lost"]["notes"][0]), (software + "Run", "There is no such key in this hive, so the nearest one above it is shown."))
        self.assertEqual(got["small"], software + "Run")
        self.assertEqual(got["titles"], {"SYSTEM": "SYSTEM registry hive", "UsrClass.dat": "UsrClass.dat registry hive, j.example", "BCD": "BCD registry hive", "OTHER": "settings.dat registry hive"})
        self.assertEqual(got["service"], {"at": "ControlSet001\\Services\\ExampleBackup", "name": "ExampleBackup", "note": "5 values: Example Backup Agent", "t": at("2025-11-02 10:00:00")})

    def test_values_in_plain_words(self):
        got = self.opened()
        rows = {row["cells"][0]: (row["cells"][1:], {m["label"]: m["value"] for m in row["more"]}) for row in got["kinds"]["rows"]}
        self.assertEqual({name: cells for name, (cells, _) in rows.items() if name != "long"}, {
            "text": ["REG_SZ", "plain text"], "list": ["REG_MULTI_SZ", "one; two"], "number": ["REG_DWORD", "3390 (0x00000d3e)"], "minus": ["REG_DWORD", "4294967236 (0xffffffc4)"],
            "big": ["REG_QWORD", "12345678901234567890 (0xab54a98ceb1f0ad2)"], "when": ["REG_BINARY", "2026-03-12 23:40:00 UTC (00 c8 93 8a 79 b2 dc 01)"],
            "whenBig": ["REG_QWORD", "2026-03-12 23:40:00 UTC, 134178324000000000 (0x01dcb2798a93c800)"], "InstallDate": ["REG_DWORD", "1762074847 (0x690720df)"],
            "bytes": ["REG_BINARY", "00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f …"], "named": ["REG_BINARY", "payroll 2026.xlsx (70 00 61 00 79 00 72 00 6f 00 6c 00 6c 00 20 00 …)"],
            "empty": ["REG_SZ", "(empty)"], "nothing": ["REG_BINARY", "(empty)"], "tail": ["REG_SZ", "seen"], "(default)": ["REG_SZ", "the default"], "\u2400odd": ["REG_SZ", "starts with a zero"]})
        self.assertEqual(len(rows["long"][0][1]), 300)  # a cell is kept short, and the rest is in the row
        self.assertTrue(rows["long"][1]["Value"].startswith("x" * 4096 + "\n") and rows["long"][1]["Value"].endswith("of 9,000 letters in all"))
        self.assertEqual((rows["minus"][1]["With a sign"], rows["InstallDate"][1]["As a date"], rows["tail"][1]["After the end of the text"]), ("-60", "2025-11-02 09:14:07 UTC", "kept out of sight"))
        dump = rows["bytes"][1]["Value"].split("\n")
        self.assertEqual((len(dump), dump[4], dump[-1]), (257, "0040  40 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f  @ABCDEFGHIJKLMNO", "… and 904 more bytes"))
        self.assertEqual(rows["when"][1]["Where"], "NTUSER.DAT, Software\\Example\\Kinds, when")
        # Put in order, a part at a time, and one type only.
        self.assertEqual(got["kindsByName"][:5], ["(default)", "big", "bytes", "empty", "InstallDate"])
        self.assertEqual(([r["cells"][0] for r in got["kindsPage"]["rows"]], got["kindsPage"]["total"]), (["when", "text", "tail"], 16))
        self.assertEqual((got["kindsText"]["total"], {r["cells"][1] for r in got["kindsText"]["rows"]}), (6, {"REG_SZ"}))
        self.assertEqual({o["label"]: o["n"] for o in got["kindsText"]["filters"][0]["options"]}, {"REG_SZ": 6, "REG_BINARY": 4, "REG_DWORD": 3, "REG_MULTI_SZ": 1, "REG_QWORD": 2})
        # UserAssist's names are read back from ROT13, with what each entry says.
        first = got["assist"]["rows"][0]
        self.assertEqual(first["cells"][0], "%SystemRoot%\\System32\\cmd.exe")
        self.assertTrue(first["cells"][2].startswith("run 4 times, last 2026-03-12 23:30:00 UTC ("))
        self.assertEqual({m["label"]: m["value"] for m in first["more"]}["Name as written in the hive"], "{1NP14R77-02R7-4R5Q-O744-2RO1NR5198O7}\\pzq.rkr")
        self.assertIn("Version", [r["cells"][0] for r in got["assist"]["rows"]])

    def test_searching_a_hive(self):
        got = self.opened()
        count = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count"
        for found in (got["found"], got["foundUnder"]):  # from the top, and from a key down
            self.assertEqual([(r["at"], r["cells"][:3]) for r in found["rows"]], [(count, ["Name of a value", count, "C:\\Users\\Public\\rclone.exe"])])
        self.assertEqual([c["id"] for c in got["found"]["columns"]], ["in", "key", "name", "value", "t"])
        self.assertEqual((got["foundNone"]["rows"], got["foundNone"]["total"], got["foundNone"]["notes"]), ([], 0, []))
        # A path as Registry Editor writes it leads to its key, and CurrentControlSet to the one in use.
        self.assertEqual(got["foundPath"], ["Software\\Microsoft\\Windows\\CurrentVersion\\Run"])
        self.assertEqual(got["current"], ["ControlSet001\\Services\\PSEXESVC"])
        # More than can be listed or kept is said, and the rest can still be found.
        large = got["large"]
        self.assertEqual((large["listed"], large["notes"][1], large["found"]), (2000, "Only the first 2,000 of the 6,200 keys here are listed. Search to find any of the others.", ["Root\\Item6199"]))
        self.assertEqual(large["all"], [5000, 200, ["The search stopped at 5,000 matches. Search for more of the name, or step into a key first."]])
        self.assertEqual(large["page"], ["Item4998", "Item4999"])
        self.assertRegex(got["slow"][0], r"^The search stopped after 3 seconds, with \d+ of the hive's 6,202 keys looked at\. ")

    def test_nothing_secret_is_shown_or_found(self):
        got = self.opened()
        self.assertEqual(got["leaks"], [])  # after stepping into every key of three hives, and searching for what is hidden
        self.assertGreater(got["keys"], 90)
        shown = dict(got["secrets"])
        for name in ("DefaultPassword", "passwd", "api_key", "Private Key", "AccessToken", "clientSecret", "UserPwd", "ProductKey", "inBytes"):
            self.assertEqual(shown[name], "(hidden)", name)
        self.assertEqual({name: shown[name] for name in ("url", "command", "use", "use2", "add", "exec", "connect", "assembly")}, {
            "url": "ftp://deploy@files.example.com/in", "command": "C:\\Tools\\tool.exe --password (hidden) --fast", "use": "net use Z: \\\\FS01\\Finance (hidden) /user:example\\bob",
            "use2": "net use \\\\FS01\\Finance /user:bob (hidden)", "add": "net user support (hidden) /add", "exec": "psexec \\\\FS01 -u admin -p (hidden) cmd",
            "connect": "Server=FS01;Uid=sa;Pwd=(hidden);", "assembly": "Example, PublicKeyToken=0123456789abcdef"})  # the last is part of a file's name
        self.assertEqual(got["communities"][0], "(hidden)")
        self.assertEqual({row["cells"][2] for row in got["sam"]["user"]["rows"]}, {"(hidden)"})
        self.assertEqual(got["sam"]["names"][0]["more"][1], {"label": "Account number", "value": "1001"})
        self.assertEqual(got["security"], {"title": "SECURITY registry hive", "notes": ["This hive holds saved passwords and the keys to them, so nothing in it is shown."]})

    def test_good_places_to_look(self):
        places = {hive: dict(found) for hive, found in self.opened()["places"].items()}
        self.assertEqual(places["SYSTEM"]["USBSTOR"], "ControlSet001\\Enum\\USBSTOR")
        self.assertTrue({"Services", "BAM", "Remote Desktop"} <= set(places["SYSTEM"]))
        self.assertNotIn("MountedDevices", places["SYSTEM"])  # the made-up hive has none
        self.assertTrue({"Run keys", "Run keys, 32-bit", "NetworkList", "Winlogon", "Defender exclusions"} <= set(places["SOFTWARE"]))
        self.assertTrue({"Run keys", "UserAssist", "RecentDocs", "RunMRU", "TypedPaths", "Terminal Server Client"} <= set(places["NTUSER.DAT"]))
        self.assertEqual((set(places["UsrClass.dat"]), set(places["SAM"]), places["BCD"], places["OTHER"]), ({"BagMRU", "MuiCache"}, {"Local accounts"}, {}, {}))
        self.assertEqual(set(places["Amcache.hve"]), {"InventoryApplicationFile", "InventoryApplication"})
        got = self.opened()
        self.assertEqual(got["stray"], ["UsrClass.dat registry hive", 9])  # known for what it is with a Software key of its own
        self.assertEqual((got["log"]["title"], got["nothing"]), ("Registry transaction log", None))

    def test_amcache_without_folders(self):
        got = self.opened()
        said = {program["path"]: [(fact["label"], fact["value"]) for fact in program["facts"]] for program in got["bare"]["programs"]}
        self.assertEqual(said, {
            "rclone.exe": [("SHA-1", "b" * 40)],
            "examplebackupsvc": [("SHA-1", "c" * 40), ("Name", "Cut short by Windows after 16 characters")],
            "exampletool1.exe": [("SHA-1", "d" * 40)],  # 16 characters, and all of it
            "example.sys": [],
            "ExampleBackupAgent.exe": [("SHA-1", "e" * 40), ("Size", "2,048 bytes"), ("Publisher", "example software ltd"), ("Version", "4.2")],
            "c:\\tools\\tool000.exe": [("SHA-1", "f" * 40)]})
        self.assertEqual({(program["by"], program["first"], program["last"], program["count"]) for program in got["bare"]["programs"]}, {("amcache", at("2026-03-12 23:42:00"), 0, 0)})
        self.assertIn("Amcache.hve, Root\\InventoryApplicationFile\\rclone.exe|1a2b3c4d5e6f7a8b", {program["from"] for program in got["bare"]["programs"]})
        self.assertEqual(got["bare"]["notes"], ["Amcache gives no folder for 5 program files, because this version of Windows does not record it, and 1 of the names is cut short after 16 characters."])
        self.assertEqual(got["oneBare"], ["Amcache gives no folder for 1 program file, because this version of Windows does not record it."])

    def test_older_layouts_and_other_names(self):
        got = self.damaged()
        # Windows 8 keeps more with each ShimCache entry, and Windows 7 keeps a USB drive's times one key further down.
        self.assertEqual(got["eight"], {"notes": [], "usb": [["USB drive first plugged in", at("2026-02-01 12:00:00"), "BB99"]], "programs": [
            ["SYSVOL\\Windows\\System32\\cmd.exe", at("2025-10-01 04:00:00"), "1 of 2, newest first"], ["C:\\Users\\Public\\rclone.exe", at("2026-03-12 23:38:00"), "2 of 2, newest first"]]})
        self.assertEqual(got["seven"]["notes"], ["The list of files Windows checked for compatibility (ShimCache) is in a layout from before Windows 8, which is not read."])
        self.assertNotIn("programs", got["seven"])
        self.assertEqual(got["byName"], ["DEFAULT registry hive", "DEFAULT", "", "NTUSER.DAT registry hive", ""])

    # ---- against Windows' own library
    def same_as_windows(self, name: str, hive: dict, listed: dict) -> None:
        """What the reader found in a hive is what Windows lists: every key, its time to the second and every value."""
        ours = {path: [t, {value: [kind, data] for value, kind, data in values}] for path, t, values in hive["tree"]}
        self.assertEqual(set(ours), set(listed), name)
        for path, (written, values) in listed.items():
            self.assertEqual(ours[path], [seconds(written), values], f"{name}, {path}")

    def holds_what_was_asked(self, name: str, listed: dict, times: bool) -> None:
        """A hive as Windows lists it has every key and value of the made-up one, and nothing else."""
        spec = self.made["spec"][name]["keys"]
        wanted = {}
        for path in spec:
            parts = path.split("\\")
            for i in range(1, len(parts) + 1):
                wanted.setdefault("\\".join(parts[:i]), {})
            wanted[path] = {value: [kind, data] for value, kind, data in spec[path]["values"]}
        wanted.setdefault("", {})
        self.assertEqual({path: values for path, (_, values) in listed.items()}, wanted, name)
        if times:
            for path, (written, _) in listed.items():
                self.assertEqual(seconds(written), spec.get(path, {}).get("t") or at("2026-01-01 00:00:00"), f"{name}, {path}")

    def reads_the_same(self, folder: Path, listed: dict, files: dict) -> None:
        """Reading a hive Windows wrote gives what reading the maker's does, once the maker's keys have Windows' times."""
        (folder / "times.json").write_text(json.dumps({name: {path: seconds(written) for path, (written, _) in keys.items()} for name, keys in listed.items()}), encoding="utf-8")
        ours = node("make", str(folder / "ours"), str(folder / "times.json"))["hives"]
        theirs = node("read", *(f"{name}={path}" for name, path in files.items()))
        for name in files:
            self.same_as_windows(name, theirs[name], listed[name])
            self.assertEqual(theirs[name]["read"], ours[name]["read"], name)
            self.assertEqual(theirs[name]["read"].get("notes", []), NOTES.get(name, []), name)
            # And it is the made-up machine that was read, not two empty answers that agree.
            for part in ("machine", "accounts", "programs", "lists", "counts"):
                self.assertEqual(len(theirs[name]["read"].get(part, [])), len(self.made["hives"][name]["read"].get(part, [])), f"{name}, {part}")
            self.assertEqual(sorted(e["what"] for e in theirs[name]["read"].get("events", [])), sorted(e["what"] for e in self.made["hives"][name]["read"].get("events", [])), name)

    def test_hives_windows_wrote(self):
        # The zip holds six hives offreg.dll wrote from the made-up keys, and what it listed in each when it read them back.
        with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(FIXTURES) as z:
            z.extractall(tmp)
            folder = Path(tmp)
            listed = json.loads((folder / "listed.json").read_text(encoding="utf-8"))
            self.assertEqual(set(listed), set(KEPT))
            for name in KEPT:
                self.holds_what_was_asked(name, listed[name], times=False)
                if self.offreg:  # and Windows still lists the same
                    self.assertEqual(self.offreg.tree(folder / name), {path: [written, values] for path, (written, values) in listed[name].items()}, name)
            self.reads_the_same(folder, listed, {name: folder / name for name in KEPT})
            large = cells((folder / "SYSTEM").read_bytes())
            self.assertEqual(large.get("db"), 1)  # the ShimCache value, in pieces

    def test_windows_writes_and_the_reader_reads(self):
        if not self.offreg:
            self.skipTest("offreg.dll is not here")
        with tempfile.TemporaryDirectory() as tmp:
            folder, listed = Path(tmp), {}
            for name, spec in self.made["spec"].items():
                self.offreg.write(spec["keys"], folder / name)
                listed[name] = self.offreg.tree(folder / name)
                self.holds_what_was_asked(name, listed[name], times=False)
            self.reads_the_same(folder, listed, {name: folder / name for name in listed})
            # Windows put the 1,200 services in three lists under a list of lists, and the large values in pieces.
            found = cells((folder / "MANY").read_bytes())
            self.assertEqual((found["ri"], found["db"], found["nk"]), (1, 2, 1206))
            self.assertEqual(len(listed["MANY"]["ControlSet001\\Control\\Large"][1]["Blob"][1]), 140000)
            self.assertEqual(sum(1 for path in listed["MANY"] if path.startswith("ControlSet001\\Services\\")), 1200)

    def test_windows_opens_what_the_maker_writes(self):
        if not self.offreg:
            self.skipTest("offreg.dll is not here")
        keys = values = 0
        for name, hive in self.made["hives"].items():
            listed = self.offreg.tree(Path(self.folder.name) / "made" / name)
            self.holds_what_was_asked(name, listed, times=True)
            self.same_as_windows(name, hive, listed)
            keys += len(listed)
            values += sum(len(found) for _, found in listed.values())
        self.assertGreater(keys, 1300)
        self.assertGreater(values, 3700)

    @unittest.skipUnless(sys.platform == "win32", "Only Windows can load a hive")
    def test_windows_itself_loads_what_the_maker_writes(self):
        # Stricter than the library: the loader Windows uses for its own hives, which refuses one it finds fault with.
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            for name, hive in self.made["hives"].items():
                shutil.copy(Path(self.folder.name) / "made" / name, Path(tmp) / name)
                listed = kernel_tree(Path(tmp) / name)
                if listed is None:
                    self.skipTest("A hive cannot be loaded here")
                self.holds_what_was_asked(name, listed, times=True)
                self.same_as_windows(name, hive, listed)


def write_fixtures() -> None:
    offreg, made = Offreg.load(), None
    if not offreg:
        sys.exit("offreg.dll is not here: the hives can only be written on Windows.")
    with tempfile.TemporaryDirectory() as tmp:
        made = node("make", str(Path(tmp) / "made"))
        listed = {}
        for name in KEPT:
            offreg.write(made["spec"][name]["keys"], Path(tmp) / name)
            if names_in((Path(tmp) / name).read_bytes()):
                sys.exit(f"{name} holds the name of this machine or this account, so nothing was written.")
            listed[name] = offreg.tree(Path(tmp) / name)
        FIXTURES.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(FIXTURES, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for name in KEPT:
                z.write(Path(tmp) / name, name)
            z.writestr("listed.json", json.dumps(listed, separators=(",", ":")))
    print(f"Wrote {FIXTURES} ({FIXTURES.stat().st_size:,} bytes)")


if __name__ == "__main__":
    if "--write-fixtures" in sys.argv:
        write_fixtures()
    else:
        unittest.main()
