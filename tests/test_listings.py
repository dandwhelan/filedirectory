"""Listing import, sorting, roll-ups and review. All names are made up."""
from __future__ import annotations

import base64
import csv
import gzip
import http.client
import io
import json
import re
import threading
import unittest
import zipfile
from collections import Counter
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from backend import config, handlers, listings, names, pii
from backend import space as space_mod
from backend.db import get_db
from backend.readers import ListingError, detect, read_listing
from tests.test_pii import _PiiTestBase

MFT_HEADER = ("EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,"
              "Extension,FileSize,IsDirectory,IsAds,LastModified0x10\n")
MFT = MFT_HEADER + (
    '40,1,True,5,5,.,Share,,0,True,False,2024-01-01 00:00:00.0000000\n'
    '41,1,True,40,1,.\\Share,HR,,0,True,False,2024-01-01 00:00:00.0000000\n'
    '42,1,True,41,1,.\\Share\\HR,"Example, Jane sick_note.pdf",.pdf,100,False,False,2024-01-02 03:04:05.1234567\n'
    '42,1,True,41,1,.\\Share\\HR,"Example, Jane sick_note.pdf",.pdf,100,False,False,2024-01-02 03:04:05.1234567\n'
    '43,1,True,40,1,.\\Share,BMW_Invoice2024.pdf,.pdf,50,False,False,2024-01-02 03:04:05.1234567\n'
    '44,1,True,40,1,.\\Share,BMW_Invoice2024.pdf:Zone.Identifier,,26,False,True,2024-01-02 03:04:05.1234567\n'
    '45,2,False,40,1,.\\Share,old payslip.pdf,.pdf,70,False,False,2024-01-02 03:04:05.1234567\n')

CHAINSAW = (
    "timestamp,detections,path,FileNamePath,StandardInfoLastModified0x10,StandardInfoLastAccess0x10,FileNameCreated0x30,"
    "FileNameLastModified0x30,FileNameLastAccess0x30,FileSize,IsADirectory,IsDeleted,HasAlternateDataStreams,DataStreams\n"
    '2024-01-02T03:04:05+00:00,Made-up rule,C:\\evidence\\$MFT,Share/HR/payslip jan.pdf,2024-01-02T03:04:05.123456Z,,,,,100,false,false,false,[]\n'
    '2024-01-02T03:04:05+00:00,Made-up rule,C:\\evidence\\$MFT,Share/HR,2024-01-02T03:04:05Z,,,,,0,true,false,false,[]\n'
    '2024-01-02T03:04:05+00:00,Made-up rule,C:\\evidence\\$MFT,Share/old cv.docx,2024-01-02T03:04:05Z,,,,,70,false,true,false,[]\n')

DIR = """ Volume in drive D is Data

 Directory of D:\\Share\\Pay

02/01/2024  09:15    <DIR>          .
02/01/2024  09:15    <DIR>          ..
02/01/2024  09:16         1,234,567 12 payslips \u00a3.xlsx
02/01/2024  09:17                 5 notes.txt
               2 File(s)      1,234,572 bytes
"""


class ReaderTests(_PiiTestBase):
    def read(self, data: str | bytes, name: str = "in.dat", **kw):
        path = Path(self._tmp.name) / name
        path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
        kind, rows = read_listing(path, **kw)
        return kind, list(rows)

    def files(self, rows):
        return [(e.folder, e.name, e.size) for e in rows if e.name]

    def test_mft(self):
        kind, rows = self.read(MFT)
        self.assertEqual(kind, "mft")
        self.assertEqual(self.files(rows), [("Share\\HR", "Example, Jane sick_note.pdf", 100),
                                            ("Share", "BMW_Invoice2024.pdf", 50)])
        self.assertEqual(len(self.files(self.read(MFT, include_deleted=True)[1])), 3)

    def test_chainsaw_csv_uses_the_file_path_not_the_mft_it_read(self):
        kind, rows = self.read(CHAINSAW)
        self.assertEqual(kind, "chainsaw")
        self.assertEqual(self.files(rows), [("Share\\HR", "payslip jan.pdf", 100)])
        self.assertEqual(rows[0].modified, "2024-01-02 03:04:05")
        self.assertEqual(self.files(self.read(CHAINSAW, include_deleted=True)[1])[1], ("Share", "old cv.docx", 70))

    def test_powershell_csv_utf16(self):
        text = '#TYPE Selected\r\n"FullName","Length","LastWriteTime"\r\n"D:\\Share\\a.txt","12","02/01/2024 09:00:00"\r\n'
        kind, rows = self.read(text.encode("utf-16"))
        self.assertEqual((kind, self.files(rows)), ("csv", [("D:\\Share", "a.txt", 12)]))

    def test_semicolon_csv_with_folder_and_status(self):
        kind, rows = self.read("Directory;Name;Size;Status\nX:\\A;b.pdf;1.024;Copied\n")
        self.assertEqual(rows[0][:3] + (rows[0].status,), ("X:\\A", "b.pdf", 1024, "Copied"))

    def test_dir_output_in_console_code_page(self):
        for encoding in ("utf-8", "cp850"):
            kind, rows = self.read(DIR.replace("\n", "\r\n").encode(encoding))
            self.assertEqual(kind, "dir")
            self.assertEqual(self.files(rows), [("D:\\Share\\Pay", "12 payslips \u00a3.xlsx", 1234567),
                                                ("D:\\Share\\Pay", "notes.txt", 5)])

    def test_text_list_works_out_folders(self):
        kind, rows = self.read("/srv/share\n/srv/share/hr\n/srv/share/hr/cv.pdf\n")
        self.assertEqual((kind, self.files(rows)), ("text", [("srv\\share\\hr", "cv.pdf", 0)]))

    def test_json_export_and_powershell_json(self):
        export = {"children": [{"name": "hr", "path": "hr", "is_dir": True, "size": 0, "children": [
            {"name": "cv.pdf", "path": "hr/cv.pdf", "is_dir": False, "size": 9}]}]}
        self.assertEqual(self.files(self.read(json.dumps(export))[1]), [("hr", "cv.pdf", 9)])
        flat = [{"FullName": "D:\\hr\\cv.pdf", "Length": 9}]
        self.assertEqual(self.files(self.read(json.dumps(flat))[1]), [("D:\\hr", "cv.pdf", 9)])

    def test_zip_and_gzip(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("mft.csv", MFT)
        self.assertEqual(self.read(buf.getvalue())[0], "mft")
        self.assertEqual(self.read(gzip.compress(MFT.encode()))[0], "mft")

    def test_bad_input_is_explained(self):
        for text, hint in (("", "empty"), ("hello world\n", "format"), ("{oops", "JSON"),
                           ("    Directory: D:\\\n\nMode                 LastWriteTime         Length Name\n", "CSV version"),
                           ("D:\\\n\u251c\u2500\u2500\u2500HR\n", "tree")):
            with self.assertRaisesRegex(ListingError, hint):
                self.read(text)


class MatchingTests(unittest.TestCase):
    def test_split_words(self):
        self.assertEqual(pii.split_words("Payslip_JAN2024"), ["payslip", "jan", "2024"])
        self.assertEqual(pii.split_words("P45 driver's-V5C.p11d"), ["p45", "drivers", "v5c", "p11d"])

    def test_uk_terms_and_joined_words(self):
        patterns = [{**p, "id": i} for i, p in enumerate(pii.BUILTIN_PATTERNS)]
        matcher = pii.Matcher(patterns)
        def labels(text):
            return {patterns[i]["label"] for i in matcher.find(text)}
        self.assertIn("UK payroll forms", labels("P45_Example"))
        self.assertIn("Pay, salaries and timesheets", labels("JanPayslips2024"))
        self.assertIn("Pay, salaries and timesheets", labels("PaySlip"))
        self.assertIn("Vehicle keeper records", labels("AB12CDE-V5C"))
        self.assertEqual(labels("Vereinbarung"), set())
        self.assertNotIn("Sickness and absence", labels("classic"))
        for text in ("P60s 2024", "P11Ds", "CVs", "CV2024", "HR2023", "sicknote"):
            self.assertTrue(labels(text), text)
        for text in ("24 HR service", "CV joint"):
            self.assertEqual(labels(text), set(), text)
        self.assertFalse(pii.VRM.search("FY24 YTD"))
        self.assertEqual(pii.split_ext("Rota 12.05.24"), ("Rota 12.05.24", ""))
        self.assertEqual(pii.split_ext("a.b.PDF"), ("a.b", "pdf"))

    def test_exceptions_and_folder_names(self):
        patterns = [{**p, "id": i} for i, p in enumerate(pii.BUILTIN_PATTERNS)]
        def rule(folder, name):
            return listings.Classifier(patterns).classify(folder, name)[1]
        self.assertEqual(rule("Pay", "Staff bonus.xlsx"), "Commission and bonus")
        self.assertEqual(rule("Pay", "Bonus credit note 1.pdf"), "Supplier and ledger records")
        self.assertNotEqual(rule("Bonus Rec", "bonus 12.pdf"), "Commission and bonus")  # inherited
        self.assertEqual(rule("Company Credit Cards\\Credit card receipts", "a.pdf"), "Company card spending")
        self.assertEqual(rule("Mgmt", "Accts v5.xlsx"), "")
        self.assertEqual(rule("Paid\\EXAMPLE - AB12 CDE", "scan001.pdf"), "Folder named after a vehicle")
        self.assertEqual(rule("Paid\\Jane Example", "scan001.pdf"), "Folder named after a person")
        self.assertEqual(rule("Paid", "AB12CCJ.pdf"), "Vehicle registration in file name")

    def test_people_and_identifiers(self):
        self.assertEqual(names.person_in("Jane Example holiday form"), "Jane Example")
        self.assertEqual(names.person_in("JANE_EXAMPLE"), "JANE EXAMPLE")
        self.assertEqual(names.person_in("Mary O'Example cv"), "Mary O'Example")
        self.assertEqual(names.person_in("Jane Thomas"), "Jane Thomas")
        for text in ("April Statement", "James Motors invoice", "bank rec", "Mark Up"):
            self.assertEqual(names.person_in(text), "", text)
        found = {d[0] for d in names.DETECTORS if d[4]("QQ123456C")}
        self.assertEqual(found, set())  # QQ is never issued
        self.assertTrue(any(d[4]("AB 12 34 56 C") for d in names.DETECTORS if d[0].startswith("NI")))


class StoreTests(_PiiTestBase):
    def setUp(self):
        super().setUp()
        self.root = Path(self._tmp.name)
        self.src = self.root / "mft.csv"
        self.src.write_text(MFT, encoding="utf-8")
        self.conn = get_db()
        self.addCleanup(self.conn.close)

    def tearDown(self):
        self.conn.close()
        super().tearDown()

    def load(self, **kw):
        return listings.import_listing(self.conn, self.src, "Test", **kw)["id"]

    def test_import_sort_and_roll_up(self):
        status = self.root / "status.csv"
        status.write_text('Path,Status\n"share\\hr\\Example, Jane sick_note.pdf",Copied\n')
        lid = self.load(status_csv=status, status_folders=[("Share", "Not reached")])
        rows = {f["name"]: f for f in listings.files(self.conn, lid, {})["files"]}
        sick = rows["Example, Jane sick_note.pdf"]
        self.assertEqual((sick["status"], sick["severity"], sick["rule"], sick["evidence"]),
                         (1, 3, "Sickness and absence", "name"))
        self.assertIn("HR and staff files", sick["also"])
        self.assertEqual((rows["BMW_Invoice2024.pdf"]["status"], rows["BMW_Invoice2024.pdf"]["severity"]), (3, 1))
        top = listings.folders(self.conn, lid, {})["folders"]
        self.assertEqual([(f["name"], sum(f["counts"]), f["bytes"]) for f in top], [("Share", 2, 150)])
        copied = listings.folders(self.conn, lid, {"status": "1,2"})["folders"]
        self.assertEqual(copied[0]["counts"], [1, 0, 0, 0, 0])
        self.assertEqual(len(listings.files(self.conn, lid, {"q": "sick_"})["files"]), 1)
        self.assertEqual(len(listings.files(self.conn, lid, {"q": "%"})["files"]), 0)

    def test_replace_keeps_reviews_and_children_inherit(self):
        lid = self.load()
        with self.assertRaises(ListingError):
            self.load()
        listings.add_review(self.conn, lid, {"path": "Share", "decision": "personal_data", "reviewer": "A"})
        lid = self.load(replace=True)
        share = listings.folders(self.conn, lid, {})["folders"][0]
        self.assertFalse(share["review"]["inherited"])
        hr = listings.folders(self.conn, lid, {"parent": str(share["seq"])})["folders"][0]
        self.assertTrue(hr["review"]["inherited"])
        listings.add_review(self.conn, lid, {"path": "Share", "decision": "", "reviewer": "A"})
        self.assertIsNone(listings.folders(self.conn, lid, {})["folders"][0]["review"])
        self.assertEqual(len(listings.review_log(self.conn, lid)["reviews"]), 2)

    def test_group_filter_lists_what_the_likelihood_counted(self):
        lid = self.load()
        likely = listings.cells(self.conn, lid, {})["likely"]
        self.assertTrue(likely)
        for category, _percent, files, _rules in likely:
            found = listings.files(self.conn, lid, {"category": category})["files"]
            self.assertEqual(len(found), files)
            self.assertEqual({f["category"] for f in found}, {category})
        self.assertEqual(listings.files(self.conn, lid, {"category": "No such group"})["files"], [])
        rows = list(csv.reader(io.StringIO(b"".join(listings.export_csv(
            self.conn, lid, {"kind": "files", "category": likely[0][0]})).decode("utf-8-sig"))))
        self.assertEqual(len(rows) - 1, likely[0][2])

    def test_likely_contents_roll_up_lists_what_it_counted(self):
        row = '{n},1,True,{parent},1,{path},{name},,{size},False,False,2024-01-02 03:04:05.1234567\n'
        licences = ".\\Share\\Driving licences"
        self.src.write_text(MFT_HEADER + (
            '40,1,True,5,5,.,Share,,0,True,False,2024-01-01 00:00:00.0000000\n'
            '41,1,True,40,1,.\\Share,Driving licences,,0,True,False,2024-01-01 00:00:00.0000000\n'
            + row.format(n=42, parent=41, path=licences, name="Driving licence A.jpg", size=3_200_000)
            + row.format(n=43, parent=41, path=licences, name="Driving licence B.docx", size=2_900_000)
            + row.format(n=44, parent=41, path=licences, name="Driving licence C.docx", size=38_000)
            + row.format(n=45, parent=41, path=licences, name="thumb.png", size=9_000)
            + row.format(n=46, parent=41, path=licences, name="Driving licence D.pdf", size=0)
            + row.format(n=47, parent=40, path=".\\Share", name="payroll 2025.xlsx", size=31_000_000)
            + row.format(n=48, parent=40, path=".\\Share", name="notes.docx", size=2_000_000)
            + row.format(n=49, parent=40, path=".\\Share", name="setup.dll", size=500_000)), encoding="utf-8")
        lid = self.load()
        every = {f["name"]: f for f in listings.files(self.conn, lid, {})["files"]}
        self.assertEqual(len(every), 8)
        self.assertEqual(every["Driving licence B.docx"]["contents"],
                         "A document with pictures or scans pasted in. Possibly showing ID documents.")
        self.assertEqual(every["notes.docx"]["contents"], "A document with pictures or scans pasted in.")
        self.assertEqual((every["Driving licence D.pdf"]["contents"], every["setup.dll"]["contents"]), ("", ""))

        out = listings.cells(self.conn, lid, {})
        self.assertEqual(sum(c[3] for c in out["cells"]), 8)  # the other totals are as they were
        self.assertEqual(len({(f[0], f[2], f[6]) for f in out["forms"]}), len(out["forms"]))
        forms = {(f[0], f[2]): f for f in out["forms"]}
        self.assertEqual(forms[("picture", "Government ID")][3:], ["Photos and scans showing ID documents", 1, 3_200_000, 3])
        self.assertEqual(forms[("scanned", "Government ID")][1], "Documents with scans or pictures")
        self.assertEqual(forms[("icon", "Government ID")][3], "Icons and thumbnails matched as ID documents")
        # Only files whose name matched are counted, and only those with a size and a known type.
        self.assertEqual(sum(f[4] for f in out["forms"]), 5)
        order = [(-f[6], -f[4]) for f in out["forms"]]  # most sensitive first, then the most files
        self.assertEqual(order, sorted(order))
        for form, _name, category, _words, files, size, severity in out["forms"]:
            found = listings.files(self.conn, lid, {"form": form, "category": category, "severity": str(severity)})["files"]
            self.assertEqual((len(found), sum(f["size"] for f in found)), (files, size), (form, category))
            self.assertEqual({(f["category"], f["severity"]) for f in found}, {(category, severity)})
        # On its own the filter also lists files with no match.
        alone = {f["name"] for f in listings.files(self.conn, lid, {"form": "scanned"})["files"]}
        self.assertEqual(alone, {"Driving licence B.docx", "notes.docx"})
        with self.assertRaises(ListingError):
            listings.files(self.conn, lid, {"form": "no such form"})
        # A folder that is not ticked is left out, as it is from every other total.
        listings.set_ticks(self.conn, lid, {"ticks": {"Share\\Driving licences": False}})
        self.assertEqual([(f[0], f[4]) for f in listings.cells(self.conn, lid, {})["forms"]], [("rows", 1)])

    def test_likely_contents_row_is_never_worded_or_coloured_for_another_level(self):
        # One group, three levels: a card statement, a bank letter and ordinary invoices and expenses.
        row = '{n},1,True,40,1,.\\Accounts,{name},,{size},False,False,2024-01-02 03:04:05.1234567\n'
        names = ["Credit card number list.pdf", "Bank mandate.pdf", "Invoice 1001.pdf", "Invoice 1002.pdf",
                 "Purchase order 77.pdf", "Travel expense March.pdf", "Invoice 1003.jpg"]
        self.src.write_text(MFT_HEADER + '40,1,True,5,5,.,Accounts,,0,True,False,2024-01-01 00:00:00.0000000\n'
                            + "".join(row.format(n=50 + at, name=name, size=90_000) for at, name in enumerate(names)),
                            encoding="utf-8")
        lid = self.load()
        every = {f["name"]: f for f in listings.files(self.conn, lid, {})["files"]}
        self.assertEqual({f["category"] for f in every.values()}, {"Financial accounts"})
        self.assertEqual({name: f["severity"] for name, f in every.items()},
                         dict(zip(names, [3, 2, 1, 1, 1, 1, 1])))
        self.assertEqual(every["Invoice 1001.pdf"]["contents"], "A few pages of text. Possibly about invoices.")
        self.assertEqual(every["Travel expense March.pdf"]["contents"], "A few pages of text. Possibly about expenses.")
        self.assertEqual(every["Bank mandate.pdf"]["contents"], "A few pages of text. Possibly about bank or card details.")

        forms = listings.cells(self.conn, lid, {})["forms"]
        self.assertEqual([[f[0], *f[3:]] for f in forms], [
            ["text", "Text documents about bank or card details", 1, 90_000, 3],
            ["text", "Text documents about bank or card details", 1, 90_000, 2],
            ["text", "Text documents about invoices and expenses", 4, 360_000, 1],
            ["picture", "Photos and scans showing invoices", 1, 90_000, 1]])
        for form, _name, category, _words, files, _size, severity in forms:
            found = listings.files(self.conn, lid, {"form": form, "category": category, "severity": str(severity)})["files"]
            self.assertEqual((len(found), {f["severity"] for f in found}), (files, {severity}))

    def unpack(self, html: bytes) -> list:
        """The lines held inside an offline copy."""
        found = re.search(rb'<script type="application/octet-stream" id="pack">([A-Za-z0-9+/=]+)</script>', html)
        self.assertIsNotNone(found)
        return [json.loads(line) for line in gzip.decompress(base64.b64decode(found.group(1))).decode("ascii").splitlines()]

    def test_offline_copy(self):
        self.src.write_text(MFT + '46,1,True,40,1,.\\Share,caf\u00e9 \u2028 menu.docx,.docx,9,False,False,\n', encoding="utf-8")
        lid = self.load()
        listings.add_review(self.conn, lid, {"path": "Share\\HR", "decision": "personal_data", "reviewer": "A", "note": "n"})
        html = b"".join(listings.package(self.conn, lid, {}))
        self.assertTrue(html.startswith(b"<!doctype html>"))
        self.assertNotIn(listings.PACK_MARK.encode(), html)
        header, *rows = self.unpack(html)
        self.assertEqual((header["trawl"], header["name"], header["source"]), (1, "Test", "mft.csv"))
        self.assertEqual(header["reviews"]["Share\\HR"]["decision"], "personal_data")
        rules = [r[0] for r in header["rules"]]
        files = {}
        for row in rows:
            if isinstance(row, str):
                folder = row
            else:
                files[row[0]] = (folder, *row[1:])
        # [size, modified, status, severity, rule, evidence, term, also], empty values left off the end.
        sick = files["Example, Jane sick_note.pdf"]
        self.assertEqual((sick[0], sick[1], sick[4]), ("Share\\HR", 100, 3))
        self.assertEqual(rules[sick[5] - 1], "Sickness and absence")
        self.assertEqual(sick[6], 1)  # found in the name
        self.assertIn("HR and staff files", sick[8])
        self.assertEqual(files["caf\u00e9 \u2028 menu.docx"], ("Share", 9))
        # What the copy holds is what the listing answers.
        asked = {f["name"]: (f["severity"], f["rule"], f["term"]) for f in listings.files(self.conn, lid, {})["files"]}
        self.assertEqual({n: (f[4] if len(f) > 4 else 0, rules[f[5] - 1] if len(f) > 5 and f[5] else "", f[7] if len(f) > 7 else "")
                          for n, f in files.items()}, asked)

        # An unticked folder stays out, with its decision.
        listings.set_ticks(self.conn, lid, {"ticks": {"Share\\HR": False}})
        header, *rows = self.unpack(b"".join(listings.package(self.conn, lid, {})))
        self.assertEqual(header["reviews"], {})
        self.assertEqual([r for r in rows if isinstance(r, str)], ["Share"])
        self.assertNotIn("Sickness and absence", [r[0] for r in header["rules"]])
        listings.set_ticks(self.conn, lid, {"ticks": {"": False}})
        with self.assertRaises(ListingError):
            listings.package(self.conn, lid, {})

    def test_offline_copy_name_is_safe_in_a_header(self):
        lid = listings.import_listing(self.conn, self.src, 'A "b"\r\n/..\\ c\u00e9')["id"]
        self.assertEqual(listings.package_name(self.conn, lid), "trawl-A-b-..-c.html")

    def test_ticked_folders_limit_everything(self):
        self.src.write_text("Path,Size,Status\nA\\one.pdf,1,\nA\\B\\two.pdf,2,Copied\nA\\B\\C\\cv.pdf,4,\nD\\four.pdf,8,\n")
        lid = self.load()
        def names():
            return sorted(f["name"] for f in listings.files(self.conn, lid, {})["files"])
        def total():
            return sum(s["bytes"] for s in listings.summary(self.conn, lid, {})["severities"])
        listings.set_ticks(self.conn, lid, {"ticks": {"": False, "A\\B": True, "A\\B\\C": False}})
        self.assertEqual((names(), total()), (["two.pdf"], 2))
        tree = listings.folders(self.conn, lid, {})["folders"]  # an unticked folder shows what it would bring back
        self.assertEqual([(f["name"], f["bytes"], f["state"]) for f in tree], [("A", 2, "mixed"), ("D", 8, "off")])
        self.assertEqual(sum(c[4] for c in listings.cells(self.conn, lid, {})["cells"]), 2)
        a, d = tree
        self.assertEqual([f["name"] for f in listings.files(self.conn, lid, {"folder": str(d["seq"]), "direct": "1"})["files"]],
                         ["four.pdf"])  # you can still look inside it
        node = listings.folder_map(self.conn, lid, {"folder": str(a["seq"])})["node"]
        self.assertEqual((sum(node["bytes"]), node["own"], [c["name"] for c in node["children"]]), (2, None, ["B"]))
        self.assertEqual(listings.hot_folders(self.conn, lid, {})["folders"], [])
        text = b"".join(listings.export_csv(self.conn, lid, {})).decode("utf-8-sig")
        self.assertEqual([r[0] for r in csv.reader(io.StringIO(text))], ["Folder", "A\\B"])
        lid = self.load(replace=True)  # ticks survive a re-import
        self.assertEqual(names(), ["two.pdf"])
        listings.set_ticks(self.conn, lid, {"only_copied": True})
        self.assertEqual(names(), ["one.pdf", "two.pdf"])
        listings.set_ticks(self.conn, lid, {"ticks": {}})
        self.assertEqual(total(), 15)
        self.assertEqual(listings.set_ticks(self.conn, lid, {"ticks": {"a": False, "gone": False}}),
                         {"ticks": {"A": False}})
        self.assertEqual(names(), ["four.pdf"])
        with self.assertRaises(ListingError):
            listings.set_ticks(self.conn, lid, {"ticks": {"A": "yes"}})

    def test_browse_one_folder_at_a_time(self):
        self.src.write_text("Path,Size\nA\\B\\cv.pdf,4\nA\\one.pdf,1\nD\\four.pdf,8\n")
        lid = self.load()
        a = listings.folders(self.conn, lid, {})["folders"][0]
        self.assertEqual((a["name"], a["direct"], a["folders"]), ("A", 1, 1))
        hot = listings.hot_folders(self.conn, lid, {})["folders"]
        self.assertEqual([(f["path"], f["files"], f["rules"]) for f in hot], [("A\\B", 1, ["HR and staff files"])])
        inside = listings.folders(self.conn, lid, {"parent": str(a["seq"])})
        b = inside["folders"][0]
        self.assertEqual(([t["name"] for t in inside["trail"]][1:], b["path"]), (["A"], "A\\B"))
        some = listings.folders(self.conn, lid, {"show": f"{a['seq']},{b['seq']}"})["folders"]
        self.assertEqual([f["name"] for f in some], ["A", "B"])
        def names(**kw):
            return [f["name"] for f in listings.files(self.conn, lid, {"folder": str(a["seq"]), **kw})["files"]]
        self.assertEqual((names(direct="1"), sorted(names())), (["one.pdf"], ["cv.pdf", "one.pdf"]))
        with self.assertRaises(LookupError):
            listings.folders(self.conn, lid, {"parent": "999"})

    def test_sort_and_years(self):
        self.src.write_text("Path,Size,LastWriteTime\nA\\b.pdf,2,2019-05-01 10:00\nA\\a.pdf,3,02/01/2024 09:00\n"
                            "A\\c.pdf,1,\nA\\d.pdf,9,2019/02/01\n")
        lid = self.load()
        def names(**kw):
            return [f["name"] for f in listings.files(self.conn, lid, kw)["files"]]
        self.assertEqual(names(sort="name"), ["a.pdf", "b.pdf", "c.pdf", "d.pdf"])
        self.assertEqual(names(sort="size", desc="1"), ["d.pdf", "a.pdf", "b.pdf", "c.pdf"])
        self.assertEqual(names(sort="modified", desc="1")[0], "a.pdf")
        self.assertEqual(sorted(names(year="2019")), ["b.pdf", "d.pdf"])
        years = Counter()
        for year, _, _, count, _, _ in listings.cells(self.conn, lid, {})["cells"]:
            years[year] += count
        self.assertEqual(years, {"2019": 2, "2024": 1, "": 1})
        self.assertEqual(names(year="none"), ["c.pdf"])
        with self.assertRaises(ListingError):
            names(year="soon")

    def test_map_groups_small_folders(self):
        self.src.write_text("Path,Size\n" + "".join(f"A\\F{i}\\x{n}.pdf,1\n" for i in range(30) for n in range(1 + i)))
        lid = self.load()
        seq = listings.folders(self.conn, lid, {})["folders"][0]["seq"]
        node = listings.folder_map(self.conn, lid, {"folder": str(seq)})["node"]
        self.assertEqual((len(node["children"]), node["more"]["folders"], node["children"][0]["name"]), (24, 6, "F29"))
        self.assertEqual(sum(node["files"]), sum(sum(c["files"]) for c in node["children"]) + sum(node["more"]["files"]))

    def test_rescan_uses_current_patterns(self):
        lid = self.load()
        pii.create_pattern(self.conn, {"label": "Cars", "category": "X", "severity": "high", "score": 90,
                                       "keywords": ["bmw"]})
        before = listings.folders(self.conn, lid, {})["folder"]["counts"]
        listings.rescan_listing(self.conn, lid)
        self.assertEqual(len(listings.files(self.conn, lid, {"rule": "Cars"})["files"]), 1)
        after = listings.folders(self.conn, lid, {})["folder"]["counts"]  # not the totals from before the rescan
        self.assertEqual((before[0], after[0]), (1, 2))

    def test_status_uses_closest_folder_and_root_files(self):
        self.src.write_text("Path,Size\nroot.pdf,1\nA\\x.pdf,1\nA\\B\\y.pdf,1\n")
        status = self.root / "s.csv"
        status.write_text("Path,Status\nroot.pdf,Copied\n")
        lid = self.load(status_csv=status, status_folders=[("A", "Copied"), ("A\\B", "Not reached")])
        got = {f["name"]: f["status"] for f in listings.files(self.conn, lid, {})["files"]}
        self.assertEqual(got, {"root.pdf": 1, "x.pdf": 1, "y.pdf": 3})

    def test_folders_and_repeats_are_not_counted_as_files(self):
        self.src.write_text("Mode,FullName,Length\nd-----,D:\\A,\nd-----,D:\\Empty,\n-a----,D:\\A\\x.pdf,1\n"
                            "-a----,D:\\A\\x.pdf,1\n")
        lid = self.load()
        self.assertEqual(listings.get_listing(self.conn, lid)["file_count"], 1)

    def test_damaged_file_is_explained(self):
        self.src.write_bytes(gzip.compress(MFT.encode() * 50)[:-20])
        with self.assertRaisesRegex(ListingError, "damaged"):
            self.load()

    def test_very_deep_path(self):
        self.src.write_text("Path,Size\n" + "a\\" * 3000 + "cv.pdf,1\n")
        lid = self.load()
        self.assertEqual(listings.files(self.conn, lid, {})["files"][0]["severity"], 3)

    def test_export_blocks_formulas(self):
        self.src.write_text("Path,Size\nA\\=cmd(1).pdf,1\n")
        lid = self.load()
        text = b"".join(listings.export_csv(self.conn, lid, {"kind": "files"})).decode("utf-8-sig")
        self.assertEqual(list(csv.reader(io.StringIO(text)))[1][1], "'=cmd(1).pdf")

    def test_upgrade_refreshes_only_unedited_rules(self):
        rows = {p["label"]: p for p in pii.list_patterns(self.conn)}
        old = ["credit card", "old term"]
        self.conn.execute("UPDATE pii_patterns SET keywords = ? WHERE label IN ('Credit card data', 'NDA / confidentiality')",
                          (json.dumps(old),))
        self.conn.execute("UPDATE pii_patterns SET updated_at = '2999' WHERE label = 'NDA / confidentiality'")
        self.conn.execute("DELETE FROM schema_migrations WHERE id = 5")
        pii.seed_builtin_patterns(self.conn)
        now = {p["label"]: p["keywords"] for p in pii.list_patterns(self.conn)}
        self.assertEqual(now["Credit card data"], rows["Credit card data"]["keywords"])
        self.assertEqual(now["NDA / confidentiality"], old)

    def test_upgrade_leaves_a_fully_edited_set_alone(self):
        self.conn.execute("UPDATE pii_patterns SET keywords = '[\"mine\"]', updated_at = 'edit ' || id")
        self.conn.execute("DELETE FROM schema_migrations WHERE id = 5")
        pii.seed_builtin_patterns(self.conn)
        self.assertEqual({tuple(p["keywords"]) for p in pii.list_patterns(self.conn)}, {("mine",)})

    def test_old_database_gets_uk_terms_once(self):
        self.conn.execute("DELETE FROM pii_patterns WHERE label = 'Pensions'")
        self.conn.execute("DELETE FROM schema_migrations WHERE id = 5")
        self.conn.commit()
        pii.seed_builtin_patterns(self.conn)
        def has():
            return "Pensions" in {p["label"] for p in pii.list_patterns(self.conn)}
        self.assertTrue(has())
        self.conn.execute("DELETE FROM pii_patterns WHERE label = 'Pensions'")
        self.conn.commit()
        pii.seed_builtin_patterns(self.conn)
        self.assertFalse(has())


def _impatient(conn):
    conn.execute("PRAGMA busy_timeout=50")
    return conn


class HttpTests(_PiiTestBase):
    def setUp(self):
        super().setUp()
        for target, value in (("TOKEN", "k3y"), ("DATA_DIR", config.DATA_DIR), ("UPDATES_DISABLED", True)):
            patch = mock.patch.object(handlers, target, value)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(handlers.FileBrowserHandler, "log_message", lambda *a: None)
        patch.start()
        self.addCleanup(patch.stop)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handlers.FileBrowserHandler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def open_db(self):
        self.conn = get_db()
        return self.conn

    def tearDown(self):
        if hasattr(self, "conn"):
            self.conn.close()  # Windows cannot delete the database while it is open
        self.server.shutdown()
        self.server.server_close()
        super().tearDown()

    def request(self, method, path, body=None, **headers):
        c = http.client.HTTPConnection(*self.server.server_address, timeout=20)
        c.request(method, path, body, {k.replace("_", "-"): v for k, v in headers.items()})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data

    def test_key_upload_and_cross_site(self):
        self.assertEqual(self.request("GET", "/api/listings")[0].status, 401)
        self.assertEqual(self.request("GET", "/review.html")[0].status, 401)
        r, _ = self.request("GET", "//evil.example/review.html?token=k3y")
        self.assertEqual((r.status, r.getheader("Location")), (303, "/evil.example/review.html"))  # stays on this host
        r, _ = self.request("GET", "/review.html?token=k3y")
        self.assertEqual((r.status, r.getheader("Location")), (303, "/review.html"))
        cookie = r.getheader("Set-Cookie").split(";")[0]
        self.assertEqual(self.request("GET", "/review.html", Cookie=cookie)[0].getheader("Cache-Control"), "no-store")
        r, data = self.request("POST", "/api/listings?name=Up&file=m.csv", MFT.encode(), Cookie=cookie)
        self.assertEqual((r.status, json.loads(data)["files"]), (200, 2))
        self.assertEqual(list(config.DATA_DIR.iterdir()), [])  # upload not kept
        r, _ = self.request("POST", "/api/listings?name=No", b"x", Cookie=cookie, Sec_Fetch_Site="cross-site")
        self.assertEqual(r.status, 403)
        r, _ = self.request("POST", "/api/listings?name=No", b"x", Cookie=cookie, Sec_Fetch_Site="same-site")
        self.assertEqual(r.status, 403)
        r, data = self.request("POST", "/api/listings?name=Zip", b"PK\x03\x04broken", Cookie=cookie)
        self.assertEqual((r.status, "error" in json.loads(data)), (400, True))
        r, data = self.request("POST", "/api/listings?name=Bad", b"hello", Cookie=cookie)
        self.assertEqual(r.status, 400)
        self.assertEqual(self.request("POST", "/api/updates/apply", b"", Cookie=cookie)[0].status, 403)
        lid = json.loads(self.request("GET", "/api/listings", Cookie=cookie)[1])["listings"][0]["id"]
        for action in ("summary", "folders", "hot-folders", "map", "cells", "files", "reviews", "export.csv?kind=folders"):
            self.assertEqual(self.request("GET", f"/api/listing/{lid}/{action}", Cookie=cookie)[0].status, 200, action)
        self.assertEqual(self.request("GET", "/api/listing/999/summary", Cookie=cookie)[0].status, 404)
        self.assertEqual(self.request("GET", f"/api/listing/{lid}/files?limit=x", Cookie=cookie)[0].status, 400)

    def test_clearing_up(self):
        cookie = self.request("GET", "/review.html?token=k3y")[0].getheader("Set-Cookie").split(";")[0]
        ask = lambda method, path, body=None: (lambda r, d: (r.status, json.loads(d)))(*self.request(method, path, body, Cookie=cookie))
        many = "ParentPath,FileName,FileSize\n" + "".join(f".\\Dept\\Folder {i % 90},made up file number {i}.docx,{i}\n" for i in range(20000))
        big = ask("POST", "/api/listings?name=Big&file=b.csv", many.encode())[1]["id"]
        small = ask("POST", "/api/listings?name=Small&file=s.csv", MFT.encode())[1]["id"]
        for one in (big, small):
            self.assertEqual(ask("POST", f"/api/listing/{one}/ticks", b'{"ticks": {"": false}}')[0], 200)
            self.assertEqual(ask("POST", f"/api/listing/{one}/check", b'{"rule": "tool-attack", "on": true}')[0], 200)
        for name in ("upload-abcd_123", "upload-notes.json", "upload-abcdefgh.csv", "upload-inuse_00"):
            (config.DATA_DIR / name).write_bytes(b"x" * 1000)
        space_mod.uploading.add("upload-inuse_00")
        self.addCleanup(space_mod.uploading.discard, "upload-inuse_00")
        status, was = ask("GET", "/api/space")
        self.assertEqual((status, sorted(x["name"] for x in was["listings"]), was["uploads"]), (200, ["Big", "Small"], {"count": 1, "bytes": 1000}))
        self.assertEqual(self.request("GET", "/api/space")[0].status, 401)
        self.assertEqual(self.request("DELETE", "/api/space", Cookie=cookie, Sec_Fetch_Site="cross-site")[0].status, 403)

        status, now = ask("DELETE", f"/api/listing/{big}")
        self.assertEqual((status, now["shrunk"], [x["name"] for x in now["listings"]]), (200, True, ["Small"]))
        self.assertLess(now["database"], was["database"] / 2)  # given back to the disk, not only marked as free
        self.assertEqual(ask("DELETE", f"/api/listing/{big}")[0], 404)
        self.assertEqual(ask("DELETE", "/api/listing/x")[0], 400)
        self.assertEqual(ask("DELETE", f"/api/listing/{small}/files")[0], 404)
        conn = self.open_db()
        count = lambda table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        self.assertEqual((count("listing_ticks"), count("listing_checks"), count("listing_files")), (1, 1, 2))  # Small keeps its own

        conn.execute("BEGIN IMMEDIATE")  # as an import does while it saves
        with mock.patch.object(handlers, "get_db", lambda: _impatient(get_db())):
            self.assertEqual(ask("DELETE", "/api/space")[0], 409)
        conn.rollback()
        self.assertEqual(count("listings"), 1)

        terms = count("pii_patterns")
        status, now = ask("DELETE", "/api/space")
        self.assertEqual((status, now["listings"], now["uploads"]["count"]), (200, [], 0))
        for table in (*space_mod.DECISIONS, "listings", "listing_files", "listing_folders", "listing_cells", "listing_findings", "listing_forensics"):
            self.assertEqual(count(table), 0, table)
        self.assertEqual(count("pii_patterns"), terms)
        self.assertEqual(sorted(p.name for p in config.DATA_DIR.iterdir()), ["upload-abcdefgh.csv", "upload-inuse_00", "upload-notes.json"])

    def test_every_table_kept_by_name_is_cleared(self):
        conn = self.open_db()
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        by_name = {t for t in tables if any(c[1] == "listing_name" for c in conn.execute(f"PRAGMA table_info({t})"))}
        self.assertEqual(by_name, set(space_mod.DECISIONS))

    def test_label_index(self):
        self.assertEqual(self.request("GET", "/api/label-index")[0].status, 401)
        cookie = self.request("GET", "/review.html?token=k3y")[0].getheader("Set-Cookie").split(";")[0]
        own = {"label": "My own term", "category": "Mine", "severity": "low", "score": 1, "keywords": ["zz"], "region": ""}
        conn = get_db()
        pii.create_pattern(conn, pii.validate_pattern_input(own)[0])
        conn.execute("UPDATE pii_patterns SET enabled = 0 WHERE label = 'NDA / confidentiality'")
        conn.commit()
        conn.close()  # before the folder goes: Windows will not delete an open file
        r, data = self.request("GET", "/api/label-index", Cookie=cookie)
        data = json.loads(data)
        rows = {row["label"]: row for row in data["rows"]}
        self.assertEqual((r.status, data["on"], len(data["countries"])), (200, ["GB"], len(pii.regions.REGIONS)))
        self.assertEqual(rows["My own term"], {"label": "My own term", "category": "Mine", "severity": 1, "region": "", "keywords": ["zz"]})
        self.assertNotIn("NDA / confidentiality", rows)  # switched off, so it labels nothing
        self.assertEqual((rows["UK payroll forms"]["severity"], rows["UK payroll forms"]["region"]), (3, "GB"))
        self.assertEqual({row["region"] for row in data["rows"]}, {"", *pii.regions.CODES})

    def test_a_finding_is_marked_from_the_page(self):
        cookie = self.request("GET", "/review.html?token=k3y")[0].getheader("Set-Cookie").split(";")[0]
        listing = "FullName,Length,LastWriteTime\nC:\\Tools\\mimikatz.exe,10,2026-03-01 10:00:00\n"
        lid = json.loads(self.request("POST", "/api/listings?name=Up&file=m.csv", listing.encode(), Cookie=cookie)[1])["id"]
        read = lambda: json.loads(self.request("GET", f"/api/listing/{lid}/findings", Cookie=cookie)[1])
        key = read()["findings"][0]["key"]
        send = lambda body, **headers: self.request("POST", f"/api/listing/{lid}/mark", json.dumps(body), **headers)
        self.assertEqual(send({"key": key, "as": "aside"})[0].status, 401)
        r, data = send({"key": key, "as": "aside", "why": "A test"}, Cookie=cookie)
        self.assertEqual((r.status, json.loads(data)["aside"][str(key)][1]), (200, "A test"))
        self.assertEqual(list(read()["aside"]), [str(key)])
        self.assertEqual(send({"key": 5, "as": "relevant"}, Cookie=cookie)[0].status, 400)
        send({"key": key, "as": "relevant", "why": "Seen running"}, Cookie=cookie)
        got = read()
        self.assertEqual((got["relevant"][str(key)][1], got["aside"]), ("Seen running", {}))
        self.assertEqual(json.loads(send({"key": key, "as": ""}, Cookie=cookie)[1]), {"relevant": {}, "aside": {}})

    def test_offline_copy_download(self):
        cookie = self.request("GET", "/review.html?token=k3y")[0].getheader("Set-Cookie").split(";")[0]
        lid = json.loads(self.request("POST", "/api/listings?name=Up&file=m.csv", MFT.encode(), Cookie=cookie)[1])["id"]
        self.assertEqual(self.request("GET", f"/api/listing/{lid}/package.html")[0].status, 401)
        r, data = self.request("GET", f"/api/listing/{lid}/package.html", Cookie=cookie)
        self.assertEqual((r.status, r.getheader("Content-Disposition")), (200, 'attachment; filename="trawl-Up.html"'))
        self.assertEqual(r.getheader("Content-Type"), "text/html; charset=utf-8")
        packed = re.search(rb'id="pack">([A-Za-z0-9+/=]+)<', data).group(1)
        self.assertEqual(json.loads(gzip.decompress(base64.b64decode(packed)).splitlines()[0])["name"], "Up")
        self.assertEqual(self.request("GET", "/api/listing/9999/package.html", Cookie=cookie)[0].status, 404)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
