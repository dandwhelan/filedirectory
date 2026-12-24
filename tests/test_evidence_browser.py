"""Browser history: docs/evidence/browser.js and the databases docs/evidence/browser.make.js writes.

Everything is made up. SQLite itself is the judge, both ways:

- databases Python's sqlite3 writes in the browsers' own schemas (indexes, deleted rows, small and large pages,
  UTF-16, WAL mode) are read, and every row of every table must be what sqlite3 returns;
- databases the maker writes are opened by sqlite3, must pass its integrity check, and must hold the same rows.

The viewer (`look`) is held against the same: its pages, sites and tables must be what a query of sqlite3 gives.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
T = int(datetime(2026, 3, 12, 23, 40, tzinfo=timezone.utc).timestamp())
CHROME = "C/Users/j.example/AppData/Local/Google/Chrome/User Data/Default/History"
EDGE = "C/Users/s.sample/AppData/Local/Microsoft/Edge/User Data/Default/History"
OTHER = "C/Users/j.example/AppData/Local/Other/User Data/Default/History"
FIREFOX = "C/Users/j.example/AppData/Roaming/Mozilla/Firefox/Profiles/abcd1234.default-release/places.sqlite"

CHROMIUM_SCHEMA = """
CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR,visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,from_visit INTEGER,external_referrer_url TEXT,transition INTEGER DEFAULT 0 NOT NULL,segment_id INTEGER,visit_duration INTEGER DEFAULT 0 NOT NULL,incremented_omnibox_typed_score BOOLEAN DEFAULT FALSE NOT NULL,opener_visit INTEGER,originator_cache_guid TEXT,originator_visit_id INTEGER);
CREATE TABLE keyword_search_terms (keyword_id INTEGER NOT NULL,url_id INTEGER NOT NULL,term LONGVARCHAR NOT NULL,normalized_term LONGVARCHAR NOT NULL);
CREATE TABLE downloads (id INTEGER PRIMARY KEY,guid VARCHAR NOT NULL,current_path LONGVARCHAR NOT NULL,target_path LONGVARCHAR NOT NULL,start_time INTEGER NOT NULL,received_bytes INTEGER NOT NULL,total_bytes INTEGER NOT NULL,state INTEGER NOT NULL,danger_type INTEGER NOT NULL,interrupt_reason INTEGER NOT NULL,hash BLOB NOT NULL,end_time INTEGER NOT NULL,opened INTEGER NOT NULL,last_access_time INTEGER NOT NULL,transient INTEGER NOT NULL,referrer VARCHAR NOT NULL,site_url VARCHAR NOT NULL,tab_url VARCHAR NOT NULL,tab_referrer_url VARCHAR NOT NULL,http_method VARCHAR NOT NULL,by_ext_id VARCHAR NOT NULL,by_ext_name VARCHAR NOT NULL,etag VARCHAR NOT NULL,last_modified VARCHAR NOT NULL,mime_type VARCHAR(255) NOT NULL,original_mime_type VARCHAR(255) NOT NULL);
CREATE TABLE downloads_url_chains (id INTEGER NOT NULL,chain_index INTEGER NOT NULL,url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index) );
CREATE TABLE clusters_and_visits(note TEXT,visit_id INTEGER NOT NULL,cluster_id INTEGER NOT NULL,score NUMERIC DEFAULT 0 NOT NULL,PRIMARY KEY(cluster_id,visit_id))WITHOUT ROWID;
CREATE INDEX visits_url_index ON visits (url);
CREATE INDEX visits_time_index ON visits (visit_time);
CREATE INDEX urls_url_index ON urls (url);
"""
FIREFOX_SCHEMA = """
CREATE TABLE moz_places (   id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER , guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL, url_hash INTEGER DEFAULT 0 NOT NULL , description TEXT, origin_id INTEGER REFERENCES moz_origins(id));
CREATE TABLE moz_historyvisits (  id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER);
CREATE TABLE moz_origins ( id INTEGER PRIMARY KEY, prefix TEXT NOT NULL, host TEXT NOT NULL, frecency INTEGER NOT NULL, UNIQUE (prefix, host) );
CREATE TABLE moz_anno_attributes (  id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL);
CREATE TABLE moz_annos (  id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL, anno_attribute_id INTEGER, content LONGVARCHAR, flags INTEGER DEFAULT 0, expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, dateAdded INTEGER DEFAULT 0, lastModified INTEGER DEFAULT 0);
CREATE UNIQUE INDEX moz_places_guid_uniqueindex ON moz_places (guid);
CREATE INDEX moz_historyvisits_dateindex ON moz_historyvisits (visit_date);
"""


def chrome_time(t: float) -> int:
    return (int(t) + 11644473600) * 1_000_000 + 999_999  # the last microsecond of its second


def url_of(i: int) -> str:
    # Every 25th is long enough to go on in other pages, a few of them over many.
    return f"https://h{i % 30}.example.com/page/{i}" + ("?q=" + "abcdefghij" * (i * 3) if i % 25 == 0 else "")


def title_of(i: int):
    return [f"Page {i}", f"S\u00e9ance {i} \u65e5\u672c \U0001f600", "", None, "T" * 120][i % 5]


def build(path: Path, kind: str, page: int, encoding: str = "UTF-8", wal: bool = False, rows: int = 2000) -> None:
    with closing(sqlite3.connect(path)) as db:
        db.execute(f"PRAGMA page_size={page}")
        db.execute(f"PRAGMA encoding='{encoding}'")
        if wal:
            db.execute("PRAGMA journal_mode=WAL")
        db.executescript(CHROMIUM_SCHEMA if kind == "chromium" else FIREFOX_SCHEMA)
        half = rows // 2
        if kind == "chromium":
            db.execute("INSERT INTO meta VALUES('version','70')")
            db.executemany("INSERT INTO urls VALUES(?,?,?,?,?,?,0)", [(i, url_of(i), title_of(i), 2, i % 2, chrome_time(T + i)) for i in range(1, half + 1)])
            # Kept the way SQLite keeps an index: enough of them, some of them long, for a tree of several levels.
            db.executemany("INSERT INTO clusters_and_visits VALUES(?,?,?,?)", [("n" * (i * 7 % 900), i * 37 % 1009, i % 11, i / 4) for i in range(1, 801)])
            db.executemany("INSERT INTO visits VALUES(?,?,?,0,'',?,0,?,0,0,?,0)", [
                (i, i % half + 1, chrome_time(T + i * 3), [0x30000001, 0x30000000, 0x20000001 - 0x80000000, 0x30000008][i % 4], i * 1000, "guid-of-a-phone" if i % 100 == 0 else "") for i in range(1, rows + 1)])
            db.executemany("INSERT INTO keyword_search_terms VALUES(2,?,?,?)", [(i, f"Term {i}", f"term {i}") for i in range(1, 251)])
            db.executemany("INSERT INTO downloads VALUES(" + ",".join("?" * 26) + ")", [
                (i, f"guid{i}", f"C:\\Users\\j.example\\Downloads\\f{i}.tmp", f"C:\\Users\\j.example\\Downloads\\f{i} \u00e9.zip", chrome_time(T + i * 5), 4404019 if i % 4 else 1048576, 4404019,
                 1 if i % 4 else 4, [0, 0, 1, 5][i % 4], 0, b"\x01\x02" * 16, chrome_time(T + i * 5 + 2), 0, 0, 0, "", "", "https://mail.example.org/inbox", "", "", "", "", "", "", "application/zip", "application/zip") for i in range(1, 301)])
            db.executemany("INSERT INTO downloads_url_chains VALUES(?,?,?)", [(i, k, f"https://{host}.example.net/f{i}.zip") for i in range(1, 301) for k, host in enumerate(["short", "cdn"])])
            db.execute("DELETE FROM visits WHERE id % 7 = 3")
            db.execute("ALTER TABLE visits ADD COLUMN app_id TEXT")
            db.execute("UPDATE visits SET app_id='x' WHERE id > ?", (rows - 20,))
        else:
            db.executemany("INSERT INTO moz_places(id,url,title,visit_count,typed,last_visit_date,guid,url_hash) VALUES(?,?,?,1,0,?,?,?)", [(i, url_of(i), title_of(i), (T + i) * 1_000_000 + 5, f"g{i}", 47358327123126 + i) for i in range(1, half + 1)])
            db.executemany("INSERT INTO moz_historyvisits VALUES(?,0,?,?,?,0)", [(i, i % half + 1, (T + i * 3) * 1_000_000 + 999_999, [1, 2, 9, 5][i % 4]) for i in range(1, rows + 1)])
            db.executemany("INSERT INTO moz_anno_attributes VALUES(?,?)", [(3, "downloads/destinationFileURI"), (4, "downloads/metaData"), (5, "other/thing")])
            notes = []
            for i in range(1, 201):
                notes.append((i, 3, f"file:///C:/Users/j.example/Downloads/a%20b%20{i}.zip", (T + i) * 1_000_000))
                notes.append((i, 4, json.dumps({"state": 1 if i % 3 else 8, "endTime": (T + i + 4) * 1000, "fileSize": 1536}), (T + i + 4) * 1_000_000))
                notes.append((i, 5, "nothing to do with downloads", (T + i) * 1_000_000))
            db.executemany("INSERT INTO moz_annos(place_id,anno_attribute_id,content,dateAdded) VALUES(?,?,?,?)", notes)
            db.execute("DELETE FROM moz_historyvisits WHERE id % 7 = 3")
        db.commit()


def dump(path: Path) -> dict:
    """Every row of every table as SQLite reads it. Bytes are left as None: the reader does not read them."""
    out = {}
    with closing(sqlite3.connect(path)) as db:
        for (name, keyed) in db.execute("SELECT name, sql LIKE '%WITHOUT ROWID' FROM sqlite_schema WHERE type='table'").fetchall():
            got = db.execute(f'SELECT * FROM "{name}"' + ("" if keyed else " ORDER BY rowid"))
            out[name.lower()] = {"columns": [c[0].lower() for c in got.description], "rows": [[None if isinstance(v, bytes) else v for v in row] for row in got.fetchall()]}
    return out


def ready() -> bool:
    node = shutil.which("node")
    if not node:
        return False
    version = subprocess.run([node, "--version"], capture_output=True, text=True).stdout.strip().lstrip("v")
    return int(version.split(".")[0] or 0) >= 20


def node(*args) -> dict:
    done = subprocess.run(["node", str(ROOT / "tests" / "evidence_browser.js"), str(ROOT), *map(str, args)], capture_output=True, text=True, encoding="utf-8", timeout=300)
    if done.returncode:
        raise AssertionError(done.stderr[:2000])
    return json.loads(done.stdout, object_hook=lambda d: int(d["big"]) if list(d) == ["big"] else d)


@unittest.skipUnless(ready(), "Node 20 or newer is needed")
class Browser(unittest.TestCase):
    maxDiff = 2000

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.dir = Path(cls.temp.name)
        cls.built = {}
        for name, where, kind, page, encoding, wal in [
            ("chrome-4096", CHROME, "chromium", 4096, "UTF-8", False), ("edge-1024", EDGE, "chromium", 1024, "UTF-8", False), ("chrome-wal", CHROME, "chromium", 4096, "UTF-8", True),
            ("chromium-512", OTHER, "chromium", 512, "UTF-8", False), ("chrome-65536", CHROME, "chromium", 65536, "UTF-8", False), ("chrome-16le", CHROME, "chromium", 4096, "UTF-16le", False),
            ("firefox-4096", FIREFOX, "firefox", 4096, "UTF-8", False), ("firefox-1024", FIREFOX, "firefox", 1024, "UTF-8", False), ("firefox-wal", FIREFOX, "firefox", 32768, "UTF-8", True), ("firefox-16be", FIREFOX, "firefox", 1024, "UTF-16be", False),
        ]:
            path = cls.dir / name
            build(path, kind, page, encoding, wal)
            cls.built[name] = (path, where)
        cls.read = {name: got for name, got in zip(cls.built, node("read", *[f"{where}={path}" for path, where in cls.built.values()]).values())}
        cls.made_dir = cls.dir / "made"
        cls.made_dir.mkdir()
        cls.made = node("make", cls.made_dir)

    def same_rows(self, path: Path, tables: dict):
        wanted = dump(path)
        self.assertEqual(set(tables), set(wanted))
        for name, table in wanted.items():
            self.assertEqual(tables[name]["columns"], table["columns"], name)
            self.assertEqual(len(tables[name]["rows"]), len(table["rows"]), name)
            for mine, theirs in zip(tables[name]["rows"], table["rows"]):
                self.assertEqual(mine, theirs, name)

    def test_every_row_is_what_sqlite_reads(self):
        for name, (path, _) in self.built.items():
            with self.subTest(name):
                self.same_rows(path, self.read[name]["tables"])

    def test_chrome_events_are_what_sqlite_reads(self):
        for name, app in [("chrome-4096", "Chrome"), ("edge-1024", "Edge"), ("chrome-wal", "Chrome"), ("chromium-512", "Other"), ("chrome-65536", "Chrome"), ("chrome-16le", "Chrome")]:
            with self.subTest(name):
                path, _ = self.built[name]
                got = self.read[name]["result"]
                who = "s.sample" if app == "Edge" else "j.example"
                self.assertEqual(got["what"], app + " history, profile Default")
                self.assertEqual({(e["browser"], e["profile"]) for e in got["events"]}, {(app, "Default")})
                with closing(sqlite3.connect(path)) as db:
                    visits = db.execute("SELECT v.visit_time/1000000-11644473600, v.transition, v.originator_cache_guid, u.url, u.title FROM visits v JOIN urls u ON u.id=v.url ORDER BY v.visit_time, v.id").fetchall()
                    downloads = db.execute("SELECT d.start_time/1000000-11644473600, d.target_path, d.state, d.danger_type, c.url FROM downloads d JOIN downloads_url_chains c ON c.id=d.id AND c.chain_index=1 ORDER BY d.start_time").fetchall()
                    asked = db.execute("SELECT v.visit_time/1000000-11644473600, v.transition, k.term FROM visits v JOIN keyword_search_terms k ON k.url_id=v.url ORDER BY v.visit_time, v.id").fetchall()
                    total = sum(db.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("urls", "visits", "downloads", "downloads_url_chains", "keyword_search_terms"))
                mark = {"browser": app, "profile": "Default"}
                mine = [e for e in got["events"] if e["kind"] == "visit"]
                self.assertEqual(len(mine), len(visits))
                for e, (t, how, guid, url, title) in zip(mine, visits):
                    title = title or ""
                    title = title if len(title.encode("utf-16-le")) <= 160 else title[:79] + "\u2026"
                    shown = url if len(url) <= 200 else url[:199] + "\u2026"
                    typed = how & 255 == 1 and not how & 0xC0000000
                    self.assertEqual(e, {"t": t, "kind": "visit", "what": "Typed an address" if typed else "Visited a page", "who": who, "from": "History, visits", "host": url.split("/")[2],
                                         "detail": (title + " \u00b7 " if title else "") + shown + (" (on another device, copied by sync)" if guid else ""), **mark})
                mine = [e for e in got["events"] if e["kind"] == "download"]
                self.assertEqual(len(mine), len(downloads))
                for e, (t, target, state, danger, url) in zip(mine, downloads):
                    detail = "From cdn.example.net, " + ("4.4 MB" if state == 1 else "1.0 MB of 4.4 MB") + ", in " + app + ("" if state == 1 else ", not finished")
                    detail += {1: ", flagged as dangerous by the browser", 5: ", flagged as uncommon by the browser"}.get(danger, "")
                    self.assertEqual(e, {"t": t, "kind": "download", "what": "Downloaded a file", "who": who, "path": target, "detail": detail, "from": "History, downloads", "url": url, "host": "cdn.example.net",
                                         "page": "https://mail.example.org/inbox", "mime": "application/zip", **mark})
                # The same words again within five minutes, or on a page loaded again, are the same search.
                searches, last = [], {}
                for t, how, term in asked:
                    if term not in last or (t - last[term] > 300 and how & 255 != 8):
                        searches.append((t, term))
                    last[term] = t
                mine = [e for e in got["events"] if e["kind"] == "search"]
                self.assertEqual([(e["t"], e["term"]) for e in mine], searches)
                self.assertEqual({(e["what"], e["from"]) for e in mine}, {("Searched the web", "History, keyword_search_terms")})
                self.assertTrue(mine[0]["detail"].startswith(f"{mine[0]['term']} \u00b7 {mine[0]['engine']}, in {app}"))
                newest = list(dict.fromkeys(term for _, term in reversed(searches)))[:200]
                self.assertEqual([e["t"] for e in got["events"]], sorted(e["t"] for e in got["events"]))
                self.assertEqual((got["from"], got["to"], got["records"]), (visits[0][0], visits[-1][0], total))
                self.assertEqual(got["lists"], [{"title": "Searched for, in " + app, "who": who, "from": "History, keyword_search_terms and urls", "t": searches[-1][0], "rows": newest}])
                notes = " ".join(got["notes"])
                self.assertEqual("-wal" in notes, name == "chrome-wal")
                self.assertNotIn("Damage", notes)
                self.assertNotIn("cut short", notes)

    def test_firefox_events_are_what_sqlite_reads(self):
        for name in ("firefox-4096", "firefox-1024", "firefox-wal", "firefox-16be"):
            with self.subTest(name):
                got = self.read[name]["result"]
                with closing(sqlite3.connect(self.built[name][0])) as db:
                    visits = db.execute("SELECT v.visit_date/1000000, v.visit_type, p.url FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id ORDER BY v.visit_date").fetchall()
                self.assertEqual(got["what"], "Firefox history, profile default-release")
                mine = [e for e in got["events"] if e["kind"] == "visit"]
                self.assertEqual([(e["t"], e["what"], e["host"]) for e in mine], [(t, "Typed an address" if how == 2 else "Visited a page", url.split("/")[2]) for t, how, url in visits])
                self.assertEqual((got["from"], got["to"]), (visits[0][0], visits[-1][0]))
                saved = [e for e in got["events"] if e["kind"] == "download"]
                self.assertEqual(len(saved), 200)
                self.assertEqual(saved[0], {"t": T + 1, "kind": "download", "what": "Downloaded a file", "who": "j.example", "path": "C:\\Users\\j.example\\Downloads\\a b 1.zip",
                                            "detail": "From h1.example.com, 1.5 KB, in Firefox", "from": "places.sqlite, moz_annos", "url": "https://h1.example.com/page/1", "host": "h1.example.com", "browser": "Firefox", "profile": "default-release"})
                self.assertEqual(saved[2]["detail"], "From h3.example.com, 1.5 KB, in Firefox, not finished, flagged as dangerous by the browser")
                self.assertEqual(any("-wal" in n for n in got.get("notes", [])), name == "firefox-wal")
                self.assertNotIn("lists", got)

    def test_sqlite_opens_what_the_maker_writes(self):
        self.assertEqual(len(self.made), 19)
        read = node("read", *[f"{CHROME}={self.made_dir / name}" for name in self.made])
        for name in self.made:
            with self.subTest(name):
                path = self.made_dir / name
                with closing(sqlite3.connect(path)) as db:
                    self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
                    self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], "wal" if name == "wal-History" else "delete")
                self.same_rows(path, read[str(path)]["tables"])
        few = read[str(self.made_dir / "few-History")]["result"]
        self.assertEqual([(e["t"] - T, e["kind"], e["what"]) for e in few["events"]], [(-60, "visit", "Visited a page"), (-60, "search", "Searched the web"), (0, "visit", "Typed an address"), (30, "visit", "Visited a page"), (30, "search", "Searched the web"), (60, "visit", "Visited a page"),
                                                                                        (90, "visit", "Visited a page"), (100, "download", "Downloaded a file"), (200, "download", "Downloaded a file")])
        self.assertEqual(few["events"][7]["url"], "https://cdn.example.net/tool.zip")
        self.assertEqual(few["events"][8]["detail"], "From cdn.example.net, 1.0 KB of 4.1 KB, in Chrome, not finished, flagged as dangerous by the browser")
        self.assertEqual(few["lists"][0]["rows"], ["Send large files", "how to copy a whole drive"])
        fox = read[str(self.made_dir / "few-places.sqlite")]["result"]
        self.assertEqual([e["path"] for e in fox["events"] if e["kind"] == "download"], ["C:\\Users\\j.example\\Downloads\\tool #1.zip", "\\\\fs01\\share\\part.iso"])
        self.assertEqual(sum(e["what"] == "Followed a download link" for e in fox["events"]), 2)
        self.assertEqual(read[str(self.made_dir / "none-History")]["result"]["events"], [])
        with closing(sqlite3.connect(self.made_dir / "sizes.sqlite")) as db:
            self.assertEqual([r[0] for r in db.execute("SELECT a FROM v")], [0, 1, -1, 127, 128, -129, 32768, 8388608, -8388609, 2147483648, 140737488355328, 9007199254740991, 13417767600000001, -2**63, 1.5, "", None])

    def test_other_databases_are_left_alone(self):
        made = {}
        for name, sql in {
            "Login Data": "CREATE TABLE logins(origin_url VARCHAR, username_value VARCHAR, password_value BLOB); INSERT INTO logins VALUES('https://example.com','j.example',x'00')",
            "Cookies": "CREATE TABLE cookies(host_key TEXT, name TEXT, encrypted_value BLOB); INSERT INTO cookies VALUES('example.com','a',x'00')",
            "Web Data": "CREATE TABLE autofill(name VARCHAR, value VARCHAR); INSERT INTO autofill VALUES('name','J Example')",
            "History": CHROMIUM_SCHEMA + "CREATE TABLE logins(origin_url VARCHAR)",
            "places.sqlite": "CREATE TABLE moz_cookies(id INTEGER PRIMARY KEY, name TEXT)",
            "Other": "CREATE TABLE visits(id INTEGER PRIMARY KEY, place TEXT); CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT)",
        }.items():
            path = self.dir / ("not " + name)
            with closing(sqlite3.connect(path)) as db:
                db.executescript(sql)
            made[path] = name
        for path, got in node("read", *[f"C/Users/j.example/{name}={path}" for path, name in made.items()]).items():
            self.assertIsNone(got["result"], path)
        for path, name in made.items():
            views = self.look(path, f"C/Users/j.example/{name}", {})
            if name == "Other":  # no history and nothing secret: its tables, and nothing said of a browser
                self.assertEqual((views[0]["title"], [b["name"] for b in views[0]["branches"]]), ("SQLite database", ["visits", "urls"]))
            else:
                self.assertIsNone(views, name)

    def test_damage_never_hangs(self):
        got = node("damaged", *[self.built[n][0] for n in ("chrome-4096", "edge-1024", "chromium-512", "chrome-65536", "firefox-1024", "firefox-16be")])
        self.assertEqual(got["bad"], [])
        self.assertGreater(got["read"], got["tries"] / 2)
        self.assertGreater(got["opened"], got["tries"] / 2)
        self.assertLess(got["slowest"], 3000)

    def test_a_cut_file_says_so(self):
        path = self.dir / "cut"
        whole = self.built["chrome-4096"][0].read_bytes()
        path.write_bytes(whole[:len(whole) * 9 // 10])  # the long addresses come first, then the visits
        with closing(sqlite3.connect(self.built["chrome-4096"][0])) as db:
            true = {r[0]: r[1] for r in db.execute("SELECT v.visit_time/1000000-11644473600, u.url FROM visits v JOIN urls u ON u.id=v.url")}
        got = node("read", f"{CHROME}={path}")[str(path)]["result"]
        self.assertTrue(any("cut short" in n for n in got["notes"]), got["notes"])
        self.assertTrue(any("Damage" in n for n in got["notes"]), got["notes"])
        view, table = self.look(path, CHROME, {}, {"at": "tables/visits"})
        self.assertTrue(any("cut short" in n for n in view["notes"]) and any("Damage" in n for n in view["notes"]), view["notes"])
        self.assertTrue(table["notes"][0].endswith("of this table could not be read."), table["notes"])
        visits = [e for e in got["events"] if e["kind"] == "visit"]
        self.assertGreater(len(visits), 100)
        self.assertEqual(view["total"], len(visits))
        self.assertLess(len(visits), len(true))
        for e in visits:
            self.assertIn(e["host"], ("", true[e["t"]].split("/")[2]))
            self.assertEqual(e["detail"] == "The address of this page could not be read", e["host"] == "")

    def test_only_the_newest_visits_are_kept(self):
        got = node("many")
        self.assertEqual((got["events"], got["from"], got["to"], got["first"]["t"]), (100000, T, T + 100249, T + 250))
        self.assertEqual(got["notes"], ["Only the newest 100,000 visits are shown. 250 older ones were left out."])
        self.assertEqual(got["what"], "History of a Chromium browser")

    # ---- which browser, what was searched for, and what is a warning
    def test_every_browser_is_named(self):
        L, R = "C/Users/j.example/AppData/Local/", "C/Users/j.example/AppData/Roaming/"
        wanted = {
            CHROME: ("Chrome", "Default"), L + "Google/Chrome/User Data/Profile 2/History": ("Chrome", "Profile 2"), L + "Google/Chrome Beta/User Data/Default/History": ("Chrome Beta", "Default"), L + "Google/Chrome Dev/User Data/Default/History": ("Chrome Dev", "Default"),
            L + "Google/Chrome SxS/User Data/Default/History": ("Chrome Canary", "Default"), EDGE: ("Edge", "Default"), L + "Microsoft/Edge Beta/User Data/Default/History": ("Edge Beta", "Default"), L + "Microsoft/Edge Dev/User Data/Default/History": ("Edge Dev", "Default"),
            L + "Microsoft/Edge SxS/User Data/Guest Profile/History": ("Edge Canary", "Guest Profile"), L + "BraveSoftware/Brave-Browser/User Data/Default/History": ("Brave", "Default"), R + "Opera Software/Opera Stable/History": ("Opera", ""), R + "Opera Software/Opera Stable/Default/History": ("Opera", "Default"),
            R + "Opera Software/Opera GX Stable/History": ("Opera GX", ""), R + "Opera Software/Opera GX Stable/_side_profiles/9A_work/History": ("Opera GX", "9A_work"), L + "Vivaldi/User Data/Default/History": ("Vivaldi", "Default"), L + "Chromium/User Data/Default/History": ("Chromium", "Default"),
            L + "Packages/TheBrowserCompany.Arc_ttt1ap7aakyb4/LocalCache/Local/Arc/User Data/Default/History": ("Arc", "Default"), L + "Yandex/YandexBrowser/User Data/Default/History": ("Yandex Browser", "Default"), L + "Thorium/User Data/Default/History": ("Thorium", "Default"),
            L + "Perplexity/Comet/User Data/Default/History": ("Comet", "Default"), L + "Dia/User Data/Default/History": ("Dia", "Default"), L + "OpenAI/ChatGPT Atlas/User Data/Default/History": ("ChatGPT Atlas", "Default"), OTHER: ("Other", "Default"),
            L + "Example Works/Browser/User Data/Default/History": ("Example Works Browser", "Default"), L + "Example Notes/EBWebView/Default/History": ("Example Notes (its built-in Edge)", "Default"),
            L + "Google/Chrome/User Data/Snapshots/120.0.1.2/Default/History": ("Chrome", "Default (a copy from version 120.0.1.2)"), "History": ("Chromium", ""), "C/Users/j.example/Desktop/History": ("Chromium", ""),
            FIREFOX: ("Firefox", "default-release"), L + "Packages/Mozilla.Firefox_n80bbvh6b1yt2/LocalCache/Roaming/Mozilla/Firefox/Profiles/abcd1234.work/places.sqlite": ("Firefox", "work"), R + "librewolf/Profiles/abcd1234.default-default/places.sqlite": ("LibreWolf", "default-default"),
            R + "Waterfox/Profiles/abcd1234.default-release/places.sqlite": ("Waterfox", "default-release"), R + "zen/Profiles/abcd1234.Default (release)/places.sqlite": ("Zen", "Default (release)"), R + "Floorp/Profiles/abcd1234.default-release/places.sqlite": ("Floorp", "default-release"),
            R + "Moonchild Productions/Pale Moon/Profiles/abcd1234.default/places.sqlite": ("Pale Moon", "default"), R + "Mozilla/SeaMonkey/Profiles/abcd1234.default/places.sqlite": ("SeaMonkey", "default"),
            "C/Users/j.example/Desktop/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default/places.sqlite": ("Tor Browser", "profile.default"), R + "Example Fox/Profiles/abcd1234.default/places.sqlite": ("Example Fox", "default"), "places.sqlite": ("Firefox kind", ""),
        }
        (self.dir / "paths.json").write_text(json.dumps(list(wanted)), encoding="utf-8")
        got = node("names", self.dir / "paths.json")
        for (path, (browser, profile)), one in zip(wanted.items(), got):
            with self.subTest(path):
                self.assertEqual((one["browser"], one["profile"]), ([browser], [profile]))
                known = browser not in ("Chromium", "Firefox kind") or "/Chromium/" in path
                self.assertTrue(one["what"].startswith(browser + " history") if known else one["what"].startswith("History of a "), one["what"])
                self.assertEqual(one["what"].endswith(", profile " + profile), bool(profile))
        self.assertEqual(got[1]["says"], ["From files.example.com, 1 byte, in Chrome (Profile 2)", "a \u00b7 search.example.com, in Chrome (Profile 2)"])
        self.assertEqual(got[list(wanted).index("History")]["says"][0], "From files.example.com, 1 byte, in a Chromium browser")

    def test_only_a_real_warning_is_one(self):
        """Chromium's own list of what it treats as dangerous (IsDangerous in download_item_impl.cc), and 6, which is
        a warning the person passed over. The rest, 4 above all, are ordinary downloads and must say nothing."""
        got = node("read", f"{EDGE}={self.made_dir / 'danger-History'}")[str(self.made_dir / "danger-History")]["result"]["events"]
        said = {i: e["detail"].partition("in Edge")[2].lstrip(", ") for i, e in enumerate(got)}
        self.assertEqual({i for i, words in said.items() if not words}, {0, 4, 9, 10, 15, 18, 20, 22})
        self.assertEqual((said[2], said[6], said[5]), ("flagged as dangerous by the browser", "flagged as dangerous by the browser and kept anyway", "flagged as uncommon by the browser"))
        view = self.look(self.made_dir / "danger-History", EDGE, {"at": "downloads", "sort": "t", "desc": False})[0]
        self.assertEqual([row["cells"][5].lower() for row in view["rows"]], [said[i].lower() for i in range(26)])

    def test_what_was_searched_for(self):
        for name, where in (("asked-History", CHROME), ("asked-places.sqlite", FIREFOX)):
            with self.subTest(name):
                got = node("read", f"{where}={self.made_dir / name}")[str(self.made_dir / name)]["result"]
                wanted = [(10, "rclone config file", "Google"), (20, "7zip", "Bing"), (30, "a&b", "DuckDuckGo"), (60, "send large files", "intranet.example.org"), (7350, "a&b", "DuckDuckGo")]
                if name.endswith("sqlite"):  # Firefox keeps no table of searches, and does not say "gone back to"
                    wanted = [w for w in wanted if w[0] != 60] + [(86400, "rclone config file", "Google")]
                self.assertEqual([(e["t"] - T, e["term"], e["engine"]) for e in got["events"] if e["kind"] == "search"], wanted)
                self.assertEqual(got["lists"][0]["rows"], list(dict.fromkeys(term for _, term, _ in reversed(wanted))))
                view = self.look(self.made_dir / name, where, {"at": "searches"}, {"at": "searches", "filters": {"engine": ["DuckDuckGo"]}, "q": "A&B"})
                self.assertEqual([(row["cells"][0] - T, *row["cells"][1:3]) for row in view[0]["rows"]], wanted[::-1])
                self.assertEqual([row["cells"][3] for row in view[1]["rows"]], [1, 2])

    def test_nothing_secret_comes_out(self):
        for name, where in (("secret-History", CHROME), ("secret-places.sqlite", FIREFOX)):
            with self.subTest(name):
                path = self.made_dir / name
                got = node("read", f"{where}={path}")[str(path)]["result"]
                views = self.look(path, where, {"at": ""}, {"at": "downloads"}, {"at": "sites"}, *[{"at": "tables/" + table} for table in dump(path)], {"at": "", "q": "hush"}, {"at": "tables/urls", "q": "hush"})
                self.assertNotIn("HUSH", json.dumps([got, views]))
                self.assertEqual((views[-1]["total"], views[-2]["total"]), (0, 0))  # nor can it be found by searching for it
                address = {row["cells"][0] - T: next(m["value"] for m in row["more"] if m["label"] == "Address") for row in views[0]["rows"]}
                self.assertEqual([address[i] for i in range(10)], [
                    "https://j.example:(hidden)@files.example.com/a", "https://id.example.com/cb?code=(hidden)&state=ok", "https://id.example.com/cb#access_token=(hidden)&id_token=(hidden)&expires_in=60",
                    "https://id.example.com/go?next=https%3A%2F%2Ffiles.example.com%2F%3Ftoken%3D(hidden)%26page%3D2&lang=en", "https://store.example.net/a.zip?X-Amz-Date=20260312&X-Amz-Credential=(hidden)&X-Amz-Signature=(hidden)",
                    "https://app.example.com/list;jsessionid=(hidden)?sort=name", "https://app.example.com/?user%5Bpassword%5D=(hidden)&apiKey=(hidden)&sessionId=(hidden)&sig=(hidden)&auth=(hidden)",
                    "https://app.example.com/reset-password/(hidden)", "https://app.example.com/v/(hidden)", "https://app.example.com/search?q=monkey&keyword=plain&page=3"])

    # ---- the viewer
    def look(self, path, where, *asks):
        (self.dir / "asks.json").write_text(json.dumps(asks), encoding="utf-8")
        return node("look", f"{where}={path}", self.dir / "asks.json")

    def test_the_viewer_shows_what_sqlite_reads(self):
        for name in ("chrome-4096", "edge-1024", "chromium-512", "chrome-16le", "firefox-4096", "firefox-16be"):
            with self.subTest(name):
                path, where = self.built[name]
                fox = name.startswith("firefox")
                with closing(sqlite3.connect(path)) as db:
                    if fox:
                        visits = db.execute("SELECT v.visit_date/1000000, p.title, p.url, v.visit_type, p.visit_count, 0, v.id FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id ORDER BY v.visit_date DESC, v.id DESC").fetchall()
                    else:
                        visits = db.execute("SELECT v.visit_time/1000000-11644473600, u.title, u.url, v.transition, u.visit_count, v.visit_duration/1000000.0, v.id FROM visits v JOIN urls u ON u.id=v.url ORDER BY v.visit_time DESC, v.id DESC").fetchall()
                n, sites = len(visits), {}
                for t, _, url, *_ in visits:
                    s = sites.setdefault(url.split("/")[2], [0, t, t])
                    s[:] = [s[0] + 1, min(s[1], t), max(s[2], t)]
                top = {(v[0], v[2]) for v in visits if v[2].split("/")[2] == "h7.example.com"}
                day = (visits[-1][0] + 100, visits[-1][0] + 900)
                asks = [{}, {"offset": 200, "limit": 1000}, {"offset": 1200, "limit": 1000}, {"filters": {"site": ["h7.example.com"]}, "limit": 1000}, {"filters": {"from": [day[0]], "to": [day[1]]}, "limit": 1000}, {"q": "PAGE/12", "limit": 1000},
                        {"sort": "url", "desc": False, "limit": 1000}, {"sort": "url", "desc": True, "limit": 1000}, {"at": "sites", "limit": 1000}, {"at": "sites/h7.example.com", "limit": 1000}, {"at": "nowhere", "offset": -5, "limit": "x"}]
                got = self.look(path, where, *asks)
                self.assertEqual([b["at"] for b in got[0]["branches"]], ["pages", "downloads", "searches", "sites", "tables"])
                self.assertEqual(got[0]["branches"][0]["note"], f"{n:,} visits")
                self.assertEqual([c["id"] for c in got[0]["columns"]], ["t", "title", "url", "how", "count"] + ([] if fox else ["spent"]))
                rows = [row for v in got[:3] for row in v["rows"]]
                self.assertEqual((len(rows), {v["total"] for v in got[:3]}), (n, {n}))
                for row, (t, title, url, how, count, spent, number) in zip(rows, visits):
                    self.assertEqual(row["cells"][0:2] + row["cells"][4:5], [t, title or "", count])
                    self.assertEqual(row["cells"][2], url if len(url) <= 300 else url[:299] + "\u2026")
                    more = {m["label"]: m["value"] for m in row["more"]}
                    self.assertEqual(more["Address"], url if len(url) <= 8000 else url[:8000])
                    self.assertTrue(more["Read from"].endswith(f"row {number}"))
                self.assertEqual({row["cells"][3] for row in rows}, {"Followed a link", "Typed in the address bar", "Sent on by another address", "Loaded again" if fox else "Loaded again, or a tab brought back"})
                self.assertEqual({(row["cells"][0], next(m["value"] for m in row["more"] if m["label"] == "Address")) for row in got[3]["rows"]}, top)
                self.assertEqual([row["cells"][0] for row in got[4]["rows"]], [v[0] for v in visits if day[0] <= v[0] <= day[1]])
                self.assertEqual(got[5]["total"], sum("page/12" in v[2] for v in visits))
                self.assertEqual([row["cells"][2] for row in got[6]["rows"]], [u if len(u) <= 300 else u[:299] + "\u2026" for u in sorted(v[2] for v in visits)[:1000]])
                self.assertEqual([row["cells"][2] for row in got[7]["rows"]], [u if len(u) <= 300 else u[:299] + "\u2026" for u in sorted((v[2] for v in visits), reverse=True)[:1000]])
                self.assertEqual({row["cells"][0]: row["cells"][1:] for row in got[8]["rows"]}, sites)
                self.assertEqual([row["cells"][1] for row in got[8]["rows"]], sorted((s[0] for s in sites.values()), reverse=True))
                self.assertEqual([row["cells"] for row in got[9]["rows"]], [row["cells"] for row in got[3]["rows"]])
                self.assertEqual([c["name"] for c in got[9]["crumbs"]][1:], ["Sites", "h7.example.com"])
                self.assertEqual((got[10]["at"], got[10]["rows"][:5], len(got[10]["rows"])), ("", got[0]["rows"][:5], 200))
                for f in got[0]["filters"]:
                    self.assertEqual(sum(o["n"] for o in f["options"]), n, f["id"])

    def test_downloads_in_the_viewer(self):
        view, stopped = self.look(self.made_dir / "few-History", CHROME, {"at": "downloads"}, {"at": "downloads", "q": "get?ID=7"})
        self.assertEqual([c["label"] for c in view["columns"]], ["When", "File", "From", "Size", "Finished", "Warning"])
        self.assertEqual([row["cells"] for row in view["rows"]], [[T + 200, "\\\\fs01\\share\\part.iso", "cdn.example.net", 1024, "No, broken off", "Flagged as dangerous by the browser"],
                                                                  [T + 100, "C:\\Users\\j.example\\Downloads\\tool #1.zip", "cdn.example.net", 4404019, "Yes", ""]])
        more = {m["label"]: m["value"] for m in view["rows"][1]["more"]}
        self.assertEqual(more["Every address it went through, first to last"], "1. https://files.example.com/get?id=7\n2. https://cdn.example.net/tool.zip")
        self.assertEqual((more["Page it was on"], more["Page that led to it (referrer)"], more["Kind of file"]), ("https://files.example.com/", "https://files.example.com/", "application/zip"))
        self.assertEqual([row["cells"][1] for row in stopped["rows"]], ["C:\\Users\\j.example\\Downloads\\tool #1.zip"])  # found by the first address of the chain
        fox = self.look(self.made_dir / "few-places.sqlite", FIREFOX, {"at": "downloads"})[0]
        self.assertEqual([row["cells"][4] for row in fox["rows"]], ["No, paused", "Yes"])

    def test_any_table_as_it_is(self):
        for name in ("chrome-4096", "chromium-512", "firefox-1024"):
            path, where = self.built[name]
            tables = dump(path)
            views = self.look(path, where, {"at": "tables"}, *[{"at": "tables/" + t, "offset": o, "limit": 1000} for t in tables for o in (0, 1000)])
            self.assertEqual({b["at"][7:]: b["note"] for b in views[0]["branches"]}, {t: f"{len(x['rows']):,} row{'' if len(x['rows']) == 1 else 's'}" for t, x in tables.items()})
            for i, (t, table) in enumerate(tables.items()):
                with self.subTest(f"{name}, {t}"):
                    rows = [row["cells"] for v in views[1 + i * 2:3 + i * 2] for row in v["rows"]]
                    self.assertEqual([c["label"].lower() for c in views[1 + i * 2]["columns"]], table["columns"])
                    said = lambda v: "" if v is None else str(int(v)) if isinstance(v, float) and v == int(v) else str(v)
                    wanted = [[(s if len(s) <= 300 else s[:299] + "\u2026") for s in map(said, row)] for row in table["rows"][:2000]]
                    for mine, theirs in zip(rows, wanted):
                        mine = [("" if c.startswith("(") and c.endswith(" bytes)") else c) for c in mine]  # bytes are only counted
                        self.assertEqual(mine, theirs)
                    self.assertEqual(len(rows), len(wanted))

    def test_secret_columns_are_hidden(self):
        path = self.dir / "secret columns"
        with closing(sqlite3.connect(path)) as db:
            db.executescript(CHROMIUM_SCHEMA + '''CREATE TABLE sync(id INTEGER PRIMARY KEY, name TEXT, "auth token" TEXT, passwordHash BLOB, note TEXT);
                INSERT INTO sync VALUES(1,'j.example','HUSH',x'48555348','{"refresh_token":"HUSH","colour":"blue"}');
                CREATE TABLE settings(key TEXT, value TEXT); INSERT INTO settings VALUES('api_key','HUSH'),('theme','dark');
                CREATE TABLE access_tokens(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO access_tokens VALUES(1,'HUSH');''')
        top, sync, settings, shut, sorted_by = self.look(path, CHROME, {"at": "tables"}, {"at": "tables/sync"}, {"at": "tables/settings"}, {"at": "tables/access_tokens"}, {"at": "tables/settings", "sort": "value", "q": "hush"})
        self.assertNotIn("HUSH", json.dumps([top, sync, settings, shut, sorted_by]))
        self.assertNotIn("tables/access_tokens", [b["at"] for b in top["branches"]])
        self.assertTrue(any("access_tokens" in note for note in top["notes"]))
        self.assertEqual(sync["rows"][0]["cells"], ["1", "j.example", "(hidden)", "(hidden)", '{"refresh_token":"(hidden)","colour":"blue"}'])
        self.assertEqual([row["cells"] for row in settings["rows"]], [["api_key", "(hidden)"], ["theme", "dark"]])
        self.assertEqual((shut["at"], sorted_by["total"]), ("", 0))


if __name__ == "__main__":
    unittest.main()
