"""Small text evidence files: docs/evidence/text.js and the files docs/evidence/text.make.js writes.

Everything in them is made up (tests/evidence_text.js has them all). Each kind is read as written, with Windows
and Unix line ends, with a byte order mark and as UTF-16, and no password or key in a file may be in its result.
The same goes for opening one (``look``), which shows the whole file with what is secret in it hidden.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
T = int(datetime(2026, 3, 12, 23, 40, tzinfo=timezone.utc).timestamp())


def node(what: str, *more: str):
    """Runs the harness. None when Node is older than 20."""
    done = subprocess.run(["node", str(ROOT / "tests" / "evidence_text.js"), str(ROOT), what, *more], capture_output=True, text=True, encoding="utf-8", timeout=600)
    if done.returncode == 3:
        return None
    if done.returncode:
        raise AssertionError(done.stderr[:2000])
    return json.loads(done.stdout)


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class TextEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = node("read")
        if cls.out is None:
            raise unittest.SkipTest("Node is older than 20")
        cls.results = cls.out["results"]
        cls.opened = node("look")

    def events(self, name):
        return [(e["t"] - T, e["kind"], e["what"], e["detail"]) for e in self.results[name].get("events", [])]

    def rows(self, name, title):
        lists = self.results[name]["lists"]
        self.assertEqual([title], [x["title"] for x in lists])
        return [r if isinstance(r, str) else r["text"] for r in lists[0]["rows"]]

    def test_no_secret_is_shown(self):
        self.assertEqual([], self.out["secrets"])

    def test_every_encoding_reads_the_same(self):
        self.assertEqual({}, {k: v for k, v in self.out["encodings"].items() if v})

    def test_other_files_are_left_alone(self):
        self.assertEqual([None] * 7, self.out["other"])

    def test_an_unknown_file_time_makes_no_event(self):
        self.assertEqual([1, 1], self.out["noTime"])

    NAMES = {"tvLog": "TeamViewer15_Logfile.log, line ", "tvLogBare": "TeamViewer15_Logfile_OLD.log, line ", "splashtop": "SPLog.txt, line ", "splashtopFiles": "FTCLog.txt, line ", "supremoIn": "Supremo.00.Incoming.log, line ",
             "supremoOut": "Supremo.00.Client.log, line ", "supremoFiles": "Supremo.00.FileTransfer.log, line ", "ultraIn": "Connection_IN_Log.txt, line ", "ultraLog": "ConnectionLog.Log, line ", "rut": "rut_log_2026-03.html, row ",
             "ammyy": "access.log, line ", "rustdesk": "RustDesk_rCURRENT.log, line ", "atera": "log.txt, line ", "logmein": "LogMeIn.log, line ", "action1": "action1_log_1.log, line ", "level": "level.log, line ", "tightvnc": "tvnserver.log, line ",
             "ultravnc": "mslogon.log, line ", "realvnc": "vncserver.log, line ", "ngrok": "ngrok.log, line ", "cloudflared": "cloudflared.log, line ", "tailscale": "tailscale-service-", "sshd": "sshd.log, line ", "mplog": "MPLog-", "crash": "Report.wer, in AppCrash_", "transcript": "PowerShell_transcript."}

    def test_every_event_says_where_it_was_read(self):
        for name, result in self.results.items():
            for e in (result or {}).get("events", []):
                self.assertTrue(e["from"].startswith(tuple(["connection_trace", "ad", "Connections", "rclone", "setupapi", "Default", self.NAMES.get(name, "?")])), name)
                self.assertGreater(e["t"], 0)

    def test_anydesk_sessions(self):
        self.assertEqual([
            (0, "remote-session", "AnyDesk session came in", "From AnyDesk number 100200300 (s.sample@ad), accepted by a person at the machine"),
            (60, "remote-session", "AnyDesk session came in", "From AnyDesk number 100200301, let in by the unattended access password"),
            (120, "remote-session", "AnyDesk session turned away", "From AnyDesk number 100200302, rejected"),
            (180, "remote-session", "AnyDesk session went out", "To AnyDesk number 100200303, accepted by a person at the machine"),
        ], self.events("sessions"))
        self.assertIn("UTC", self.results["sessions"]["notes"][0])

    def test_anydesk_trace(self):
        self.assertEqual([(0, "AnyDesk connection came in"), (1, "AnyDesk accepted a connection request"), (60, "AnyDesk file transfer started"), (90, "AnyDesk file transfer started"), (95, "AnyDesk file transfer started")],
                         [(t, what) for t, _, what, _ in self.events("trace")])
        events = self.results["trace"]["events"]
        self.assertEqual(("From 203.0.113.7, port 50123", "203.0.113.7", "ad_svc.trace, line 1"), (events[0]["detail"], events[0]["host"], events[0]["from"]))
        self.assertEqual(("C:\\Finance\\Payroll", "ad_svc.trace, line 4"), (events[2]["path"], events[2]["from"]))
        user = self.results["userTrace"]["events"]
        self.assertEqual(["2001:db8::7", None], [e.get("host") for e in user])  # a folder's name is not an address
        self.assertEqual("j.example", user[0]["who"])

    def test_teamviewer(self):
        self.assertEqual([(0, "remote-session", "TeamViewer session came in", "From SAMPLE PC 2 (1002003004), until 2026-03-13 00:10:00, remote control")], self.events("tvIn"))
        self.assertEqual("j.example", self.results["tvIn"]["events"][0]["who"])
        self.assertEqual([(0, "remote-session", "TeamViewer session went out", "To 1002003005, until 2026-03-12 23:50:00, file transfer")], self.events("tvOut"))

    def test_rclone(self):
        self.assertEqual([
            "drop: sftp, user s.sample, host files.example.com",
            "s3box: s3, provider Example, endpoint https://s3.example.com/a, region eu-west-1",
            "dav: webdav, address https://dav.example.com/s/…",
            "odd: webdav, address (not shown: it may hold a password)",
            "drive: drive, shared drive 0Example",
            "blob: azureblob, account examplestore",
            "b2: b2",
            "vault: crypt, encrypted, kept in drop:backup",
            "vault2: crypt, encrypted, kept in a place written out in full, not shown because it may hold a password",
            "strange: sftp",
        ], self.rows("rclone", "rclone remotes"))
        self.assertEqual({"Where the copies went"}, {r["note"] for r in self.results["rclone"]["lists"][0]["rows"]})
        self.assertEqual(("transfer-setup", "rclone was set up"), self.events("rclone")[0][1:3])
        locked = self.results["rcloneLocked"]
        self.assertNotIn("lists", locked)
        self.assertIn("encrypted", locked["notes"][0])

    def test_setup_log(self):
        self.assertEqual([
            (0, "usb", "USB drive first set up", "Example Flash Drive, serial number AA00112233445566"),
            (5, "usb", "Device first set up", "Example Flash Drive, serial number AA00112233445566"),
            (10, "usb", "Device first set up", "Vendor ABCD, product 1234, serial number 6&1a2b3c4d&0&2 (made up by Windows: it has none of its own)"),
            (25, "usb", "Device first set up", "Example Disk, serial number 4&aa&0 (made up by Windows: it has none of its own), but Windows recorded that it failed"),
            (900, "usb", "USB drive set up again", "Example Flash Drive, serial number AA00112233445566"),
        ], self.events("setup"))
        first = self.results["setup"]["events"][0]
        self.assertEqual(("Example", "Flash Drive", "AA00112233445566", True), (first["vendor"], first["product"], first["serial"], first["local"]))
        self.assertTrue(all(e["local"] for e in self.results["setup"]["events"]))
        self.assertIn("local time", self.results["setup"]["notes"][0])

    def test_hosts(self):
        self.assertEqual(["203.0.113.9 update.example.com www.example.com", "0.0.0.0 blocked.example.com"], self.rows("hosts", "hosts file entries"))
        self.assertNotIn("lists", self.results["hostsPlain"])

    def test_remote_desktop(self):
        self.assertEqual(["full address: 198.51.100.20:3390", "username: FS01\\s.sample", "gatewayhostname: gate.example.com"], self.rows("rdp", "Saved Remote Desktop connection"))
        self.assertEqual([(0, "rdp-out", "Remote Desktop connection saved", "To 198.51.100.20:3390 as FS01\\s.sample")], self.events("rdp"))
        self.assertEqual("198.51.100.20:3390", self.results["rdp"]["events"][0]["host"])

    def test_ssh(self):
        self.assertEqual(["[git.example.com]:2222, key type ssh-rsa", "files.example.com,198.51.100.7, key type ssh-ed25519, ecdsa-sha2-nistp256"], self.rows("known", "SSH servers this account connected to"))
        self.assertTrue(self.results["known"]["notes"][0].startswith("1 entry has"))
        self.assertEqual(["ssh-rsa, no comment", "ssh-ed25519, comment s.sample@laptop"], self.rows("keys", "Keys allowed to sign in by SSH"))
        self.assertEqual(["ssh-ed25519, comment kali@sample"], self.rows("adminKeys", "Keys allowed to sign in by SSH"))

    def test_file_transfer_programs(self):
        self.assertEqual(["ftp.example.com, port 21, FTP, user s.sample"], self.rows("recent", "FileZilla recent servers"))
        self.assertEqual(["Drop <1>: files.example.com, port 2222, SFTP, user a&b", "s3.example.com, port 443, S3, its user is not shown"], self.rows("sites", "FileZilla saved sites"))
        self.assertEqual(["Example site: files.example.com, port 2222, SFTP, user s.sample", "s.sample@ftp.example.com: ftp.example.com, port 21, FTP, user s.sample", "s3.example.com, S3, its user is not shown"],
                         self.rows("winscp", "WinSCP saved sites"))

    # ---- logs of other remote access tools

    def told(self, name):
        """What each event says, its address and whether its time is the machine's own local time."""
        return [(e["t"] - T, e["what"], e["detail"], e.get("host", ""), bool(e.get("local"))) for e in self.results[name].get("events", [])]

    def lists(self, name):
        return {x["title"]: [r if isinstance(r, str) else r["text"] for r in x["rows"]] for x in self.results[name].get("lists", [])}

    def test_teamviewer_log(self):
        self.assertEqual([
            (0, "TeamViewer session came in", "From SAMPLE PC 2 (1002003004), let in by the fixed password, which needs nobody at the machine", "", False),
            (60, "TeamViewer file transfer to this machine", "The file was written here", "", False),
            (70, "TeamViewer file transfer from this machine", "The file was sent from here", "", False),
            (600, "TeamViewer session turned away", "The password given was wrong. The one asked for was the one shown on the screen", "", False),
            (700, "TeamViewer session turned away", "From OTHER (1002003006), not on this machine's list of allowed partners", "", False),
            (800, "TeamViewer session went out", "To 1002003005. The line says it was tried, not that it worked", "", False),
        ], self.told("tvLog"))
        self.assertEqual(["C:\\Temp\\a.exe", "C:\\Finance\\b.xlsx"], [e["path"] for e in self.results["tvLog"]["events"][1:3]])
        self.assertEqual({"Addresses in the TeamViewer log": ["203.0.113.7: 2 times"]}, self.lists("tvLog"))
        # With no first line there is no time zone, so the times are local.
        self.assertEqual([(0, "TeamViewer session came in", "From SAMPLE PC 2 (1002003004)", "", True)], self.told("tvLogBare"))

    def test_splashtop(self):
        who = "From the computer SAMPLE-PC, address 203.0.113.%d, Splashtop account s.sample@example.com"
        self.assertEqual([
            (-300 * 86400, "Splashtop session came in", who % 7, "203.0.113.7", True),  # last year: the log has no year
            (-600, "Splashtop session came in", who % 8, "203.0.113.8", True),
            (-500, "Splashtop file transfer to this machine", "Asked for in Splashtop's file transfer window", "", True),
            (-400, "Splashtop file transfer from this machine", "Asked for in Splashtop's file transfer window", "", True),
        ], self.told("splashtop"))
        self.assertEqual([("C:\\Temp\\a b.zip", "120 KB, by s.sample, address 203.0.113.7"), ("b.xlsx", "3 KB, by s.sample, address 203.0.113.7")], [(e["path"], e["detail"]) for e in self.results["splashtopFiles"]["events"]])
        self.assertTrue(any("left out of this log" in n or "leaves the year out" in n for n in self.results["splashtop"]["notes"]))

    def test_tools_with_a_number_and_no_address(self):
        self.assertEqual([(0, "Supremo session came in", "The log says: SAMPLE-PC", "", True), (1000, "Supremo session came in", "The log says: (not shown: it may hold a password)", "", True)], self.told("supremoIn"))
        self.assertEqual([(0, "Supremo session went out", "To Supremo number 100200300", "", True)], self.told("supremoOut"))
        self.assertEqual([("Supremo file transfer to this machine", "C:\\Temp\\a.exe"), ("Supremo file transfer from this machine", "C:\\Finance\\b.xlsx")], [(e["what"], e["path"]) for e in self.results["supremoFiles"]["events"]])
        self.assertEqual([(0, "UltraViewer session came in", "From UltraViewer number 10200300 (SAMPLE-PC)", "", True)], self.told("ultraIn"))
        self.assertEqual([(0, "UltraViewer session came in", "From UltraViewer number 10200300", "", True), (60, "UltraViewer session went out", "To UltraViewer number 10200301", "", True)], self.told("ultraLog"))
        self.assertEqual([(0, "Ammyy Admin session came in", "From Ammyy number 10200300", "", True)], self.told("ammyy"))

    def test_tools_with_an_address(self):
        self.assertEqual([(0, "Remote Utilities session came in", "From 203.0.113.7", "203.0.113.7", False), (90, "Remote Utilities file transfer", "From 203.0.113.7", "203.0.113.7", False)], self.told("rut"))
        self.assertEqual([(0, "RustDesk connection came in", "From 203.0.113.7", "203.0.113.7", False), (60, "RustDesk session turned away", "From 203.0.113.8, too many wrong passwords", "203.0.113.8", False)], self.told("rustdesk"))
        self.assertEqual([(0, "LogMeIn sign-in came in", "From 203.0.113.7, as s.sample", "203.0.113.7", True)], self.told("logmein"))
        self.assertEqual([(0, "TightVNC connection came in", "From 203.0.113.7", "203.0.113.7", True)], self.told("tightvnc"))
        self.assertEqual([(0, "UltraVNC session came in", "From 203.0.113.7", "203.0.113.7", True), (60, "UltraVNC session turned away", "From 203.0.113.8, wrong sign-in", "203.0.113.8", True)], self.told("ultravnc"))
        self.assertEqual([(0, "RealVNC session came in", "From 203.0.113.7, signed in as admin", "203.0.113.7", False), (60, "RealVNC session turned away", "From 203.0.113.8, not signed in", "203.0.113.8", False)], self.told("realvnc"))

    def test_tools_run_from_a_console(self):
        self.assertEqual([("process", "Atera ran a command on this machine", "whoami /all"), ("process", "Atera ran a command on this machine", "net user backup2 (hidden) /add")], [(e["kind"], e["what"], e["command"]) for e in self.results["atera"]["events"]])
        self.assertEqual([("remote-session", "Action1 session came in", "The line does not say who it was"), ("installed", "Action1 was told to install a program", "Example Tool")], [(e["kind"], e["what"], e["detail"]) for e in self.results["action1"]["events"]])
        self.assertEqual(["Level session came in"] * 2, [e["what"] for e in self.results["level"]["events"]])

    def test_tunnels(self):
        self.assertEqual([(0, "ngrok tunnel opened", "tcp://1.tcp.example.com:12345 leads to localhost:3389", "1.tcp.example.com", False), (60, "ngrok connection came in", "From 203.0.113.7", "203.0.113.7", False)], self.told("ngrok"))
        self.assertEqual([(0, "Cloudflare tunnel opened", "https://made-up-words.trycloudflare.com leads to this machine", "made-up-words.trycloudflare.com", False), (5, "Cloudflare tunnel connected", "This machine was joined to Cloudflare's network", "", False),
                          (900, "Cloudflare tunnel opened", "Tunnel number 0a1b2c3d-0000-4000-8000-000000000002", "", False)], self.told("cloudflared"))
        self.assertEqual([(0, "Tailscale connection came in", "From 192.0.2.5 to this machine's port 3389", "192.0.2.5", False), (60, "Tailscale file transfer to this machine", "12.3MB from 192.0.2.5", "192.0.2.5", False),
                          (90, "Tailscale file transfer from this machine", "A file was sent to another machine on the same Tailscale network", "", False)], self.told("tailscale"))

    def test_openssh_log(self):
        self.assertEqual([
            (0, "SSH session came in", "From 203.0.113.7, with a key", "203.0.113.7", True), (60, "SSH session turned away", "From 203.0.113.8, wrong password and no such account", "203.0.113.8", True), (61, "SSH session turned away", "From 203.0.113.8, wrong password", "203.0.113.8", True),
            (90, "SSH file transfer from this machine", "1,200 bytes, by SFTP", "", True), (95, "SSH file transfer to this machine", "900 bytes, by SFTP", "", True)], self.told("sshd"))
        events = self.results["sshd"]["events"]
        self.assertEqual((["s.sample", "admin", "admin"], "C:\\Finance\\b.xlsx"), ([e["who"] for e in events[:3]], events[3]["path"]))
        self.assertEqual({"Addresses that failed to sign in by SSH": ["203.0.113.8: 2 times"]}, self.lists("sshd"))

    def test_settings_say_where_a_tool_leads(self):
        self.assertEqual({"RustDesk servers": ["server in use: relay.example.com:21116", "server that was set: relay.example.com"]}, self.lists("rustdeskSet"))
        self.assertEqual({"SimpleHelp servers": ["https://help.example.com:443", "help2.example.com"]}, self.lists("simplehelp"))
        self.assertEqual({"MeshAgent server": ["group name: Example", "server: wss://mesh.example.com:443/agent.ashx"]}, self.lists("mesh"))
        self.assertEqual({"NetSupport gateway": ["gateway: gate.example.com:443", "port: 443"]}, self.lists("netsupport"))
        self.assertEqual({"ScreenConnect server": ["calls relay.example.com, port 443", "relay.example.com was at 203.0.113.9, last found on 2026-03-12 23:40:00 UTC"]}, self.lists("screenconnect"))
        self.assertEqual({"ngrok tunnels in its settings": ["protocol: tcp", "leads to: 3389"]}, self.lists("ngrokSet"))
        self.assertEqual({"Cloudflare tunnels in its settings": ["tunnel name: example", "public address: rdp.example.com", "leads to: rdp://localhost:3389"]}, self.lists("cloudflaredSet"))

    def test_a_file_known_only_by_name_says_so(self):
        for name, first, last in (("splashtopAgent", 0, 60), ("ateraOther", 0, 8 * 3600 + 1200), ("vncOther", 0, 0)):
            result = self.results[name]
            self.assertNotIn("events", result)
            self.assertEqual((first, last), (result["from"] - T, result["to"] - T), name)
            self.assertIn("Open it and read it", result["notes"][0])
        self.assertIn("Application event log", self.results["chromeRemote"]["notes"][0])

    # ---- Windows' own text records

    def test_programs_started_from_the_desktop(self):
        self.assertEqual([("C:\\Temp\\a.exe", "pca", T), ("C:\\Users\\j.example\\Downloads\\b c.exe", "pca", T + 60)], [(p["path"], p["by"], p["last"]) for p in self.results["pcaLaunch"]["programs"]])
        first, driver = self.results["pcaGeneral"]["programs"]
        self.assertEqual(("%USERPROFILE%\\a.exe", T + 60, ["Example", "Example Ltd", "1.0"]), (first["path"], first["last"], [f["value"] for f in first["facts"][:3]]))
        self.assertIn("Abnormal process exit with code 0x1 (2026-03-12 23:40:00 UTC)", first["facts"][3]["value"])
        self.assertNotIn("last", driver)  # a driver that was blocked did not run
        self.assertEqual(self.results["pcaGeneral"]["programs"], self.out["zeros"]["programs"])  # zeros left by a crash

    def test_defender_log(self):
        self.assertEqual([(70, "defender-found", "Defender found a threat", "HackTool:Win32/Example.A!dha"), (80, "defender-exclusion", "Defender was told to skip something", "C:\\Temp"),
                          (90, "defender-found", "Defender blocked a file", "Defender stopped a program from opening this file: C:\\Windows\\explorer.exe")], self.events("mplog"))
        self.assertEqual("C:\\Temp\\a.exe", self.results["mplog"]["events"][0]["path"])
        self.assertEqual([("a.exe", "mplog", T, T + 60, ["15", "C:\\Temp\\d.zip"])], [(p["path"], p["by"], p["first"], p["last"], [f["value"] for f in p["facts"]]) for p in self.results["mplog"]["programs"]])

    def test_firewall_log(self):
        self.assertEqual({"Allowed in by the firewall": ["203.0.113.8 to port 22 (TCP): 1 time"], "Refused by the firewall": ["203.0.113.7 to port 3389 (TCP): 2 times"], "Internet addresses this machine reached": ["198.51.100.9, port 443 (TCP): 1 time"]}, self.lists("firewall"))
        self.assertTrue(self.results["firewall"]["notes"][0].startswith("2 drop, 2 allow."))
        self.assertNotIn("events", self.results["firewall"])

    def test_crash_report(self):
        self.assertEqual([(0, "crash", "Program crashed", "Stopped working, in example.dll, code c0000005")], self.events("crash"))
        self.assertEqual("C:\\Temp\\a.exe", self.results["crash"]["events"][0]["path"])

    def test_powershell_transcript(self):
        events = self.results["transcript"]["events"]
        self.assertEqual([(0, "powershell.exe -Command $password = '(hidden)'"), (0, "whoami"), (60, "net use X: \\\\fs02\\c$ (hidden) /user:admin"), (90, "Get-Process")], [(e["t"] - T, e["command"]) for e in events])
        self.assertEqual({("powershell", "FS01\\j.example", True)}, {(e["kind"], e["who"], e["local"]) for e in events})

    # ---- opening one file

    def cells(self, name):
        view = self.opened["views"][name]
        return [c["label"] for c in view["columns"]], [r["cells"] for r in view["rows"]]

    def test_opening_a_file_never_shows_a_secret(self):
        self.assertEqual([], self.opened["secrets"])
        self.assertEqual([], self.opened["found"])  # nor does a search say that one is there

    def test_opening_a_file_is_the_same_in_every_encoding(self):
        self.assertEqual({}, {k: v for k, v in self.opened["encodings"].items() if v})
        self.assertEqual("café\n€1\n", self.opened["views"]["letters"]["text"])  # Windows-1252
        self.assertEqual("one\ntwo\n", self.opened["views"]["tail"]["text"])  # zeros after a crash

    def test_opened_files_keep_to_the_contract(self):
        self.assertEqual([], self.opened["shapes"])
        self.assertEqual([None] * 5, self.opened["none"])  # nothing, zeros, a picture, a program

    def test_what_the_collector_wrote(self):
        labels, rows = self.cells("processes")
        self.assertEqual(["Name", "Owner", "Start time", "Command line", "Process ID", "Parent process ID", "Executable path", "Session ID"], labels)
        self.assertEqual(["a.exe", "FS01\\s.sample", T + 60, 'a.exe --password (hidden) "x, y"', "4100", "4", "C:\\Temp\\a.exe", "1"], rows[0])  # newest first
        self.assertEqual("Running programs", self.opened["views"]["processes"]["title"])
        labels, rows = self.cells("connections")
        self.assertEqual((["Process name", "Remote address", "Remote port", "State"], 0), (labels[:4], rows[2][6]))  # a time that was never set
        self.assertEqual(["1: A (an IPv4 address)", "28: AAAA (an IPv6 address)", "1: A (an IPv4 address)"], [r[2] for r in self.cells("names")[1]])
        self.assertEqual("9003: No such name", self.cells("names")[1][2][4])
        self.assertEqual(["2026-03-12", "2026-01-01"], [r[2] for r in self.cells("software")[1]])
        self.assertEqual([["fDenyTSConnections", "0", "HKLM\\SYSTEM\\Example"], ["PortNumber", "3389", "HKLM\\SYSTEM\\Example"], ["DefaultPassword", "(hidden)", "HKLM\\SYSTEM\\Example"]], self.cells("settings")[1])
        self.assertEqual(["Host name", "FS01"], self.cells("machine")[1][0])  # one row of settings is turned on its side
        self.assertIn(["Last boot up time", "2026-03-12 23:40:00 UTC"], self.cells("machine")[1])
        self.assertEqual((["Session ID", "Client computer name"], []), self.cells("empty"))
        files = self.opened["views"]["files"]
        self.assertEqual([("Path", "path"), ("Size", "size"), ("Modified", "time"), ("Created", "time")], [(c["label"], c["type"]) for c in files["columns"]])

    def test_other_tables(self):
        labels, rows = self.cells("export")
        self.assertEqual(["User name", "Password", "API key", "Password last set", "Notes"], labels)
        self.assertEqual([["s.sample", "(hidden)", "(hidden)", 1769940000, "first line pwd=(hidden)"], ["j.example", "(hidden)", "", 1770976800, "Authorization: (hidden)"]], rows)  # day first: one of the dates settles it
        self.assertEqual(["text", "size", "time"], [c["type"] for c in self.opened["views"]["tabs"]["columns"]])
        web = self.opened["web"]
        self.assertEqual(["When", "Client address", "Method", "Page", "Query", "Status", "Cookie"], [c["label"] for c in web["columns"]])
        self.assertEqual([T, "203.0.113.7", "GET", "/a", "token=(hidden)", "200", "(hidden)"], web["rows"][1]["cells"])
        self.assertEqual((2, ["DROP", "203.0.113.7", "192.0.2.6", "3389"]), (self.opened["firewall"]["total"], self.opened["firewall"]["rows"][0]["cells"][1:5]))
        self.assertEqual([["C:\\Users\\j.example\\Downloads\\b c.exe", T + 60], ["C:\\Temp\\a.exe", T]], self.opened["pca"][0])
        self.assertEqual([T + 90, "1: Its driver was blocked", "C:\\Temp\\x.sys", ""], self.opened["pca"][1][0])

    def test_searching_sorting_and_filtering(self):
        asked = self.opened["asked"]
        self.assertEqual((["b.exe"], ["a.exe"], 1), (asked["search"], asked["words"], asked["hidden"]))
        self.assertEqual((["System", "b.exe", "a.exe"], ["a.exe", "b.exe", "System"]), (asked["up"], asked["down"]))  # 4, 900, 4100
        self.assertEqual(["Other Tool", "Example Tool"], asked["version"])  # 1.9 before 1.10
        self.assertEqual((["203.0.113.9", "203.0.113.7"], [["Established", 2], ["Listen", 1]], 0), (asked["filter"], asked["beside"], asked["none"]))
        self.assertEqual("0.0.0.0", asked["blankLast"][2])
        self.assertEqual((3, 1, "System"), (asked["page"]["total"], len(asked["page"]["rows"]), asked["page"]["rows"][0]["cells"][0]))
        self.assertEqual((["ERROR failed: password=(hidden)"], 1), (asked["log"], asked["level"]))
        self.assertEqual("WARN ended", asked["newest"][0])
        self.assertEqual([["Command line", 506]], asked["long"])
        self.assertEqual((["GMT Standard Time"], 3), (asked["one"], asked["odd"]))

    def test_logs(self):
        labels, rows = self.cells("log")
        self.assertEqual((["When", "Line"], [T, T + 60, T + 120, T + 180]), (labels, [r[0] for r in rows]))
        more = self.opened["views"]["log"]["rows"][1]["more"]
        self.assertEqual("All of it", more[0]["label"])
        self.assertTrue(more[0]["value"].endswith("   at line 2\n   token: (hidden)\n-----BEGIN RSA PRIVATE KEY----- (hidden)\n-----END RSA PRIVATE KEY-----"))
        self.assertEqual([1775210400, 1776074400, 1776160800], [r[0] for r in self.cells("dayFirst")[1]])
        self.assertEqual([1767088800, 1767348000, 1773309600], [r[0] for r in self.cells("noYear")[1]])  # the first is from the year before
        self.assertEqual('{"time": "2026-03-12T23:41:00Z", "level": "error", "key": "(hidden)", "msg": "at 23:41:00"}', self.cells("jsonLines")[1][1][1])

    def test_text(self):
        text = {k: v["text"] for k, v in self.opened["views"].items() if v.get("text")}
        shown = json.loads(text["json"].replace("12345678901234567890", "1"))
        self.assertIn('"serial": 12345678901234567890', text["json"])  # every digit is kept
        self.assertEqual(("(hidden)", {"Main": "(hidden)"}, ["(hidden)", "(hidden)"], True), (shown["password"], shown["ConnectionStrings"], shown["tokens"], shown["passwordRequired"]))
        self.assertEqual([{"key": "apiKey", "value": "(hidden)"}, {"value": "(hidden)", "name": "db_password"}, {"key": "colour", "value": "red"}], shown["options"])
        self.assertIn('"client_secret": "(hidden)"', text["jsonCut"])
        self.assertIn("damaged or cut short", self.opened["views"]["jsonCut"]["notes"][0])
        for part in ('connectionString="(hidden)"', '<!-- <add key="OldPassword" value="(hidden)"/> -->', '<add key="Colour" value="red"/>', "Server=192.0.2.9;Password=&quot;(hidden)&quot;;", '<identity user="s.sample"/>'):
            self.assertIn(part, text["xml"])
        self.assertEqual(["[db]", "server=192.0.2.9", "password = (hidden)", "; token: (hidden)", "url=https://u:(hidden)@example.com/x", "PasswordRequired=yes", "connectionString=(hidden)", "Host=u:(hidden)@files.example.com",
                          "-----BEGIN RSA PRIVATE KEY----- (hidden)", "-----END RSA PRIVATE KEY-----", "Authorization: (hidden)", "last=1", ""], text["ini"].split("\n"))
        self.assertEqual("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: s.sample\nPublic-Lines: 1\nQUJDREVGRw==\nPrivate-Lines: 2 (hidden)", text["putty"])
        self.assertIn("LEVEL=info\n", text["oneLine"])
        self.assertIn("AFTER: 1\n", text["oneLine"])
        self.assertEqual("db:\n  user: s.sample\n  password: |\n    (hidden)\n    (hidden)\n  port: 5432\ntokens:\n  (hidden)\n  (hidden)\nprivate_key: >-\n  (hidden)\nend: true\n", text["yaml"])
        self.assertEqual("Password set to (hidden)\nThe password is wrong\ncurl -u s.sample:(hidden) https://example.com\nnet use X: \\\\fs02\\c$ (hidden) /user:admin\nmysql -p(hidden) -u root\nhttps://example.com/?access_token=(hidden)&x=1\n", text["free"])
        rclone = self.opened["rclone"]
        self.assertIn("[drop]\ntype = sftp\nhost = files.example.com\nuser = s.sample\npass = (hidden)", rclone)
        self.assertIn("account = examplestore\nkey = (hidden)", rclone)

    def test_a_long_file_is_searched_whole(self):
        total, last, end, secret = self.opened["long"]
        self.assertEqual((340006, [{"cells": [340006, "the end"], "more": []}], 0), (total, last, secret))
        self.assertEqual(["the end", "password = (hidden)", "-----END RSA PRIVATE KEY-----", "(hidden)", "(hidden)", "-----BEGIN RSA PRIVATE KEY----- (hidden)", "a line of words"], end)

    def test_the_secret_patterns_are_the_ones_the_event_log_reader_has(self):
        def lines(name):
            text = (ROOT / "docs" / "evidence" / name).read_text(encoding="utf-8")
            return re.search(r'    const HID = "\(hidden\)";\n.*?\n    function hide\(text\) \{.*?\n    \}\n', text, re.S).group(0)
        self.assertEqual(lines("evtx.js"), lines("text.js"))

    def test_damaged_files_never_hang(self):
        with ThreadPoolExecutor(6) as pool:
            parts = list(pool.map(lambda i: node("damaged", str(i), "6"), range(6)))
        self.assertEqual(([], []), ([x for p in parts for x in p["failed"]], [x for p in parts for x in p["slow"]]))
        self.assertGreater(sum(p["runs"] for p in parts), 6000)

    def test_a_large_log_is_quick(self):
        out = node("large")
        self.assertGreater(out["size"], 20 * 1024 ** 2)
        self.assertEqual((180, 180000, "ad_svc.trace, line 179001"), (out["events"], out["records"], out["last"]["from"]))
        self.assertLess(out["took"], 5000)
        look = out["look"]
        self.assertEqual((400000, 99999, 1, 400000, [["Owner", 7]]), (look["total"], look["largest"], look["found"], look["lines"], look["owners"]))
        self.assertLess(look["slowest"], 5000)


if __name__ == "__main__":
    unittest.main()
