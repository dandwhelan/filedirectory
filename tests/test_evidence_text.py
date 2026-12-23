"""Small text evidence files: docs/evidence/text.js and the files docs/evidence/text.make.js writes.

Everything in them is made up (tests/evidence_text.js has them all). Each kind is read as written, with Windows
and Unix line ends, with a byte order mark and as UTF-16, and no password or key in a file may be in its result.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
T = int(datetime(2026, 3, 12, 23, 40, tzinfo=timezone.utc).timestamp())


def node(what: str):
    """Runs the harness. None when Node is older than 20."""
    done = subprocess.run(["node", str(ROOT / "tests" / "evidence_text.js"), str(ROOT), what], capture_output=True, text=True, encoding="utf-8", timeout=600)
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
        self.assertIsNone(self.results["tvLog"])

    def test_an_unknown_file_time_makes_no_event(self):
        self.assertEqual([1, 1], self.out["noTime"])

    def test_every_event_says_where_it_was_read(self):
        for name, result in self.results.items():
            for e in (result or {}).get("events", []):
                self.assertTrue(e["from"].startswith(tuple(["connection_trace", "ad", "Connections", "rclone", "setupapi", "Default"])), name)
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

    def test_damaged_files_never_hang(self):
        out = node("damaged")
        self.assertEqual(([], []), (out["failed"], out["slow"]))
        self.assertGreater(out["runs"], 2000)

    def test_a_large_log_is_quick(self):
        out = node("large")
        self.assertGreater(out["size"], 20 * 1024 ** 2)
        self.assertEqual((180, 180000, "ad_svc.trace, line 179001"), (out["events"], out["records"], out["last"]["from"]))
        self.assertLess(out["took"], 5000)


if __name__ == "__main__":
    unittest.main()
