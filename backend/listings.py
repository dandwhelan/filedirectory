"""Whole-drive listings: import, classify, roll up, query and review."""
from __future__ import annotations

import csv
import gzip
import hashlib
import io
import sqlite3
import time
import zipfile
import zlib
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterable, Iterator

from . import pii
from .names import DETECTORS, FOLDER_DETECTORS
from .readers import FORMATS, ListingError, clean_path, read_listing

# Status of each file, as shown by other evidence. 0 means nothing ties the
# file to the copying, which is not the same as proof it was left alone.
STATUSES = {0: "Not identified as copied", 1: "Copied", 2: "Probably copied", 3: "Not reached"}
_STATUS_WORDS = {
    "": 0, "none": 0, "unknown": 0, "notidentifiedascopied": 0,
    "copied": 1, "taken": 1, "exfiltrated": 1,
    "probablycopied": 2, "probablytaken": 2, "likelycopied": 2, "likelytaken": 2,
    "notreached": 3, "nottaken": 3, "notcopied": 3,
}

# Severity of the best match. -1 is a file type that would not hold documents.
SEVERITIES = {3: "High", 2: "Medium", 1: "Low", 0: "Not sorted", -1: "System or program file"}
_SEVERITY_NUMBER = {"high": 3, "medium": 2, "low": 1}

DECISIONS = ("personal_data", "no_personal_data", "needs_content_check")


def parse_status(text: str) -> int:
    key = "".join(ch for ch in text.lower() if ch.isalpha())
    if key not in _STATUS_WORDS:
        raise ListingError(f"Unknown status '{text}'. Use Copied, Probably copied or Not reached.")
    return _STATUS_WORDS[key]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

class Classifier:
    """Picks the most sensitive match for a file and says where it came from."""

    def __init__(self, patterns: list[dict]):
        self.patterns = patterns
        self.matcher = pii.Matcher(patterns)
        self.rank = [(_SEVERITY_NUMBER.get(p["severity"], 1), p["score"]) for p in patterns]
        # path -> (matches, excepted rules, detector matches), each including
        # whatever was inherited from the folders above.
        self._folders: dict[str, tuple[dict[int, str], set[int], dict[int, str]]] = {"": ({}, set(), {})}

    def folder_info(self, path: str) -> tuple[dict[int, str], set[int], dict[int, str]]:
        todo = []
        while path not in self._folders:
            todo.append(path)
            path = path.rpartition("\\")[0]
        info = self._folders[path]
        for path in reversed(todo):
            hits, blocked, named = info
            name = path.rpartition("\\")[2]
            own_hits, own_blocked = self.matcher.scan(name)
            own_named = {i: t for i, d in enumerate(FOLDER_DETECTORS) if (t := d[4](name))}
            if own_blocked:
                blocked = blocked | own_blocked
            if own_hits or own_blocked:
                hits = {i: t for i, t in {**hits, **own_hits}.items() if i not in blocked}
            info = hits, blocked, {**named, **own_named} if own_named else named
            self._folders[path] = info
        return info

    def classify(self, folder: str, name: str) -> tuple[int, str, str, str, str, str]:
        """Return (severity, rule, category, evidence, term, other rules)."""
        if name.startswith("~$") or not pii.is_pii_relevant({"name": name}):
            return -1, "", "", "", "", ""
        stem = pii.split_ext(name)[0]
        in_folder, blocked, named = self.folder_info(folder)
        in_name, blocked_here = self.matcher.scan(stem)
        in_name = {i: t for i, t in in_name.items() if i not in blocked}
        in_folder = {i: t for i, t in in_folder.items() if i not in blocked_here}
        found = [
            (*self.rank[i], i in in_name, self.patterns[i]["label"], self.patterns[i]["category"],
             "both" if i in in_name and i in in_folder else "name" if i in in_name else "folder",
             in_name.get(i) or in_folder[i])
            for i in in_name.keys() | in_folder.keys()
        ]
        for label, category, severity, score, detect in DETECTORS:
            term = detect(stem)
            if term:
                found.append((severity, score, True, label, category, "name", term))
        for i, term in named.items():
            label, category, severity, score, _ = FOLDER_DETECTORS[i]
            found.append((severity, score, False, label, category, "folder", term))
        if not found:
            return 0, "", "", "", "", ""
        found.sort(key=lambda x: (x[0], x[1], x[2], x[3]), reverse=True)
        severity, _, _, rule, category, evidence, term = found[0]
        return severity, rule, category, evidence, term, "; ".join(f[3] for f in found[1:])


# ---------------------------------------------------------------------------
# Import
# ---------------------------------------------------------------------------

def _load_status_csv(path: Path) -> dict[str, int]:
    with open(path, encoding="utf-8-sig", newline="") as f:
        rows = csv.DictReader(f)
        if not {"Path", "Status"} <= set(rows.fieldnames or ()):
            raise ListingError("The status CSV needs 'Path' and 'Status' columns.")
        return {clean_path(r["Path"]).lower(): parse_status(r["Status"]) for r in rows}


@contextmanager
def _clear_errors() -> Iterator[None]:
    try:
        yield
    except (EOFError, zipfile.BadZipFile, zlib.error, gzip.BadGzipFile, RuntimeError, csv.Error) as exc:
        raise ListingError(f"The file is damaged or protected and cannot be read: {exc}") from None


def _status_or_none(text: str) -> int:
    """A listing may have an unrelated Status column, so other words are ignored."""
    try:
        return parse_status(text)
    except ListingError:
        return 0


def _drop_repeats(by_folder: dict[str, list[tuple]]) -> None:
    """Remove repeated lines, and folders that were listed as if they were files."""
    folders_seen = set()
    for path in by_folder:
        while path and path not in folders_seen:
            folders_seen.add(path)
            path = path.rpartition("\\")[0]
    for folder, rows in by_folder.items():
        kept = {r[0]: r for r in rows if (f"{folder}\\{r[0]}" if folder else r[0]) not in folders_seen}
        rows[:] = kept.values()


def import_listing(
    conn: sqlite3.Connection,
    source: Path,
    name: str,
    *,
    replace: bool = False,
    include_deleted: bool = False,
    status_csv: Path | None = None,
    status_folders: Iterable[tuple[str, str]] = (),
    source_name: str = "",
    progress: Callable[[str], None] = lambda _: None,
) -> dict:
    name = name.strip()
    if not name:
        raise ListingError("Give the listing a name.")
    old = conn.execute("SELECT id FROM listings WHERE name = ?", (name,)).fetchone()
    if old and not replace:
        raise ListingError(f"A listing called '{name}' already exists.")

    file_status = _load_status_csv(status_csv) if status_csv else {}
    folder_status = [(clean_path(p).lower(), parse_status(s)) for p, s in status_folders]
    folder_status.sort(key=lambda x: len(x[0]), reverse=True)  # the closest folder wins

    with _clear_errors():
        kind, entries = read_listing(source, include_deleted=include_deleted)
    progress(f"Reading {FORMATS[kind]}")
    by_folder: dict[str, list[tuple]] = defaultdict(list)
    matched_status = 0
    with _clear_errors():
        for folder, fname, size, modified, status in entries:
            rows = by_folder[folder]
            if not fname:
                continue
            number = _status_or_none(status)
            if file_status or folder_status:
                low = (f"{folder}\\{fname}" if folder else fname).lower()
                if low in file_status:
                    number = file_status[low]
                    matched_status += 1
                else:
                    for prefix, value in folder_status:
                        if low.startswith(prefix + "\\"):
                            number = value
                            break
            rows.append((fname, size, modified, number))
    if kind != "mft":
        _drop_repeats(by_folder)
    total = sum(len(v) for v in by_folder.values())
    if not total:
        raise ListingError("No files were found in that listing.")
    if matched_status < len(file_status):
        progress(f"WARNING: {len(file_status) - matched_status:,} status paths did not match a file")
    progress(f"{total:,} files read")

    # Add folders that only appear as part of a longer path.
    children: dict[str, set[str]] = defaultdict(set)
    known = {""}
    for path in list(by_folder):
        while path not in known:
            known.add(path)
            parent = path.rpartition("\\")[0]
            children[parent].add(path)
            path = parent

    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    digest = sha256_file(source)
    classifier = Classifier(pii.load_patterns(conn))
    try:
        if old:
            _delete_rows(conn, old["id"])
        listing_id = conn.execute(
            """INSERT INTO listings (name, source_file, source_sha256, imported_at, scanned_at,
                                     file_count, folder_count, total_size)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (name, source_name or source.name, digest, now, now, total, len(known) - 1,
             sum(r[1] for v in by_folder.values() for r in v)),
        ).lastrowid

        folder_rows: list[list] = []
        seq_of: dict[str, int] = {}
        # Depth-first numbering without recursion; a None marks "subtree done".
        stack: list[tuple[str, bool]] = [("", False)]
        while stack:
            path, done = stack.pop()
            if done:
                folder_rows[seq_of[path]][2] = len(folder_rows) - 1
                continue
            seq_of[path] = len(folder_rows)
            parent, _, leaf = path.rpartition("\\")
            folder_rows.append([listing_id, len(folder_rows), 0,
                                seq_of[parent] if path else None, leaf, path])
            stack.append((path, True))
            stack.extend((c, False) for c in sorted(children[path], key=str.lower, reverse=True))
        conn.executemany("INSERT INTO listing_folders (listing_id, seq, end_seq, parent_seq, name, path) VALUES (?, ?, ?, ?, ?, ?)", folder_rows)

        def file_rows() -> Iterator[tuple]:
            for path, rows in by_folder.items():
                seq = seq_of[path]
                for fname, size, modified, status in rows:
                    yield (listing_id, seq, fname, pii.split_ext(fname)[1], size, modified,
                           status, *classifier.classify(path, fname))

        progress("Sorting files by likely data type")
        conn.executemany(
            """INSERT INTO listing_files (listing_id, folder_seq, name, ext, size, modified, status,
                                          severity, rule, category, evidence, term, also)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", file_rows())
        _count(conn, listing_id)
        _apply_ticks(conn, listing_id, name)
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    progress("Done")
    return {"id": listing_id, "name": name, "format": FORMATS[kind], "files": total,
            "folders": len(known) - 1, "status_matched": matched_status}


def _count(conn: sqlite3.Connection, listing_id: int) -> None:
    conn.execute("DELETE FROM listing_cells WHERE listing_id = ?", (listing_id,))
    conn.execute(
        """INSERT INTO listing_cells
           SELECT listing_id, folder_seq, status, severity, rule, evidence, category, COUNT(*), SUM(size)
           FROM listing_files WHERE listing_id = ? GROUP BY 2, 3, 4, 5, 6""", (listing_id,))


def rescan_listing(conn: sqlite3.Connection, listing_id: int) -> dict:
    """Apply the current patterns to a stored listing."""
    paths = dict(conn.execute(
        "SELECT seq, path FROM listing_folders WHERE listing_id = ?", (listing_id,)).fetchall())
    classifier = Classifier(pii.load_patterns(conn))
    rows = conn.execute(
        "SELECT id, folder_seq, name FROM listing_files WHERE listing_id = ?", (listing_id,)).fetchall()
    try:
        conn.executemany(
            """UPDATE listing_files SET severity=?, rule=?, category=?, evidence=?, term=?, also=?
               WHERE id=?""",
            ((*classifier.classify(paths[seq], name), fid) for fid, seq, name in rows))
        _count(conn, listing_id)
        conn.execute("UPDATE listings SET scanned_at = ? WHERE id = ?",
                     (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), listing_id))
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    return {"id": listing_id, "files": len(rows)}


def _delete_rows(conn: sqlite3.Connection, listing_id: int) -> None:
    # Child tables first: cascading 1M+ rows through foreign keys is slow.
    for table in ("listing_cells", "listing_files", "listing_folders"):
        conn.execute(f"DELETE FROM {table} WHERE listing_id = ?", (listing_id,))
    conn.execute("DELETE FROM listings WHERE id = ?", (listing_id,))


# ---------------------------------------------------------------------------
# Queries. ``params`` is a plain dict of strings from the query string.
# ---------------------------------------------------------------------------

def list_listings(conn: sqlite3.Connection) -> list[dict]:
    return [dict(r) for r in conn.execute("SELECT * FROM listings ORDER BY imported_at DESC")]


def get_listing(conn: sqlite3.Connection, listing_id: int) -> dict:
    row = conn.execute("SELECT * FROM listings WHERE id = ?", (listing_id,)).fetchone()
    if not row:
        raise LookupError("Listing not found")
    return dict(row)


def _numbers(text: str | None, allowed: Iterable[int]) -> list[int] | None:
    if not text:
        return None
    try:
        values = [int(v) for v in text.split(",")]
    except ValueError:
        raise ListingError("Filter values must be numbers.") from None
    return [v for v in values if v in allowed]


def _status_sql(params: dict) -> tuple[str, list]:
    values = _numbers(params.get("status"), STATUSES)
    if values is None:
        return "", []
    return f" AND status IN ({','.join('?' * len(values))})", values


def summary(conn: sqlite3.Connection, listing_id: int, params: dict) -> dict:
    listing = get_listing(conn, listing_id)
    where, args = _status_sql(params)
    # Counts and the folder ticks are both keyed by (listing_id, folder).
    base = f"""FROM listing_cells c JOIN listing_folders d
                 ON d.listing_id = c.listing_id AND d.seq = c.folder_seq AND d.ticked = 1
               WHERE c.listing_id = ?{where}"""
    args = [listing_id, *args]

    def rows(cols: str, order: str) -> list[dict]:
        return [dict(r) for r in conn.execute(
            f"SELECT {cols}, SUM(files) AS files, SUM(bytes) AS bytes {base} GROUP BY {cols} ORDER BY {order}", args)]

    return {
        "listing": listing,
        "status_names": STATUSES,
        "severity_names": SEVERITIES,
        "statuses": [dict(r) for r in conn.execute(
            """SELECT status, SUM(files) AS files, SUM(bytes) AS bytes
               FROM listing_cells c JOIN listing_folders d
                 ON d.listing_id = c.listing_id AND d.seq = c.folder_seq AND d.ticked = 1
               WHERE c.listing_id = ? GROUP BY status ORDER BY status""", (listing_id,))],
        "ticks": get_ticks(conn, listing["name"]),
        "severities": rows("severity", "severity DESC"),
        "rules": rows("rule, category, severity, evidence", "severity DESC, files DESC"),
    }


def _latest_reviews(conn: sqlite3.Connection, listing_name: str) -> dict[str, dict]:
    return {r["path"]: dict(r) for r in conn.execute(
        """SELECT path, decision, note, reviewer, reviewed_at FROM listing_reviews
           WHERE id IN (SELECT MAX(id) FROM listing_reviews WHERE listing_name = ? GROUP BY path)""",
        (listing_name,)) if r["decision"]}


def _review_for(reviews: dict[str, dict], path: str) -> dict | None:
    """The folder's own decision, or the nearest one above it."""
    here = path
    while True:
        if here in reviews:
            return {**reviews[here], "inherited": here != path}
        if not here:
            return None
        here = here.rpartition("\\")[0]


def _fold(rows: Iterable[sqlite3.Row]) -> dict[int, dict]:
    out: dict[int, dict] = defaultdict(lambda: {"files": 0, "bytes": 0, "severity": defaultdict(int)})
    for seq, severity, files, size in rows:
        cell = out[seq]
        cell["files"] += files
        cell["bytes"] += size
        cell["severity"][severity] += files
    return out


def folders(conn: sqlite3.Connection, listing_id: int, params: dict) -> dict:
    """Child folders of one folder, with totals for everything below each.

    Unticked folders are included, because this is where they are ticked again.
    """
    listing = get_listing(conn, listing_id)
    parent = int(params.get("parent") or 0)
    where, args = _status_sql(params)
    totals = _fold(conn.execute(
        f"""SELECT k.seq, c.severity, SUM(c.files), SUM(c.bytes)
            FROM listing_folders k JOIN listing_cells c
              ON c.listing_id = k.listing_id AND c.folder_seq BETWEEN k.seq AND k.end_seq
            WHERE k.listing_id = ? AND k.parent_seq = ?{where}
            GROUP BY 1, 2""", [listing_id, parent, *args]))
    reviews = _latest_reviews(conn, listing["name"])
    out = []
    for r in conn.execute(
        """SELECT seq, end_seq, name, path FROM listing_folders
           WHERE listing_id = ? AND parent_seq = ? ORDER BY seq""", (listing_id, parent)):
        if r["seq"] in totals:
            out.append({"seq": r["seq"], "name": r["name"], "path": r["path"],
                        "has_children": r["end_seq"] > r["seq"],
                        "review": _review_for(reviews, r["path"]), **totals[r["seq"]]})
    return {"folders": out}


# ---------------------------------------------------------------------------
# Ticked folders
# ---------------------------------------------------------------------------

def get_ticks(conn: sqlite3.Connection, name: str) -> dict[str, bool]:
    return {r["path"]: bool(r["ticked"]) for r in conn.execute(
        "SELECT path, ticked FROM listing_ticks WHERE listing_name = ?", (name,))}


def _apply_ticks(conn: sqlite3.Connection, listing_id: int, name: str) -> None:
    ticks = get_ticks(conn, name)
    state = {None: ticks.get("", True)}
    changed = []
    # Parents come before their children, so each folder can copy its parent.
    for r in conn.execute(
        "SELECT seq, parent_seq, path, ticked FROM listing_folders WHERE listing_id = ? ORDER BY seq",
        (listing_id,)):
        on = state[r["seq"]] = ticks.get(r["path"], state[r["parent_seq"]])
        if on != bool(r["ticked"]):
            changed.append((int(on), listing_id, r["seq"]))
    conn.executemany("UPDATE listing_folders SET ticked = ? WHERE listing_id = ? AND seq = ?", changed)


def set_ticks(conn: sqlite3.Connection, listing_id: int, data: dict) -> dict:
    """Replace the ticked folders. ``ticks`` maps a path to true or false.

    ``only_copied`` works them out instead: folders with no copied file anywhere
    below them are unticked.
    """
    name = get_listing(conn, listing_id)["name"]
    if data.get("only_copied"):
        ticks = _ticks_for_copied(conn, listing_id)
    else:
        ticks = data.get("ticks")
        if not isinstance(ticks, dict) or not all(isinstance(v, bool) for v in ticks.values()):
            raise ListingError("'ticks' must map folder paths to true or false.")
        # Use each folder's own spelling, and drop any this listing does not have.
        real = {r["path"].lower(): r["path"] for r in conn.execute(
            "SELECT path FROM listing_folders WHERE listing_id = ?", (listing_id,))}
        real[""] = ""
        ticks = {real[p.lower()]: on for p, on in ticks.items() if p.lower() in real}
    try:
        conn.execute("DELETE FROM listing_ticks WHERE listing_name = ?", (name,))
        conn.executemany("INSERT INTO listing_ticks VALUES (?, ?, ?)",
                         ((name, path, int(on)) for path, on in ticks.items()))
        _apply_ticks(conn, listing_id, name)
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    return {"ticks": ticks}


def _ticks_for_copied(conn: sqlite3.Connection, listing_id: int) -> dict[str, bool]:
    rows = conn.execute("SELECT seq, parent_seq, path FROM listing_folders WHERE listing_id = ? ORDER BY seq DESC",
                        (listing_id,)).fetchall()
    wanted = {r[0] for r in conn.execute(
        "SELECT DISTINCT folder_seq FROM listing_cells WHERE listing_id = ? AND status IN (1, 2)", (listing_id,))}
    if not wanted:
        raise ListingError("No files in this listing are marked as copied.")
    for seq, parent, _ in rows:  # children come first, so this climbs to the top
        if seq in wanted and parent is not None:
            wanted.add(parent)
    return {path: False for seq, parent, path in rows if seq not in wanted and parent in wanted}


def hot_folders(conn: sqlite3.Connection, listing_id: int, params: dict) -> dict:
    """Folders holding the most files of one severity directly inside them."""
    listing = get_listing(conn, listing_id)
    where, args = _status_sql(params)
    severity = int(params.get("severity") or 3)
    rule = params.get("rule") or ""
    if rule:
        where += " AND rule = ?"
        args.append(rule)
    reviews = _latest_reviews(conn, listing["name"])
    rows = conn.execute(
        f"""SELECT f.folder_seq AS seq, d.path, COUNT(*) AS files, SUM(f.size) AS bytes,
                   SUM(f.evidence != 'folder') AS by_name, GROUP_CONCAT(DISTINCT f.rule) AS rules
            FROM listing_files f JOIN listing_folders d
              ON d.listing_id = f.listing_id AND d.seq = f.folder_seq AND d.ticked = 1
            WHERE f.listing_id = ? AND f.severity = ?{where}
            GROUP BY f.folder_seq ORDER BY files DESC LIMIT 200""", [listing_id, severity, *args])
    return {"folders": [{**dict(r), "review": _review_for(reviews, r["path"])} for r in rows]}


def _file_filter(conn: sqlite3.Connection, listing_id: int, params: dict) -> tuple[str, list]:
    where, args = _status_sql(params)
    where, args = f"f.listing_id = ?{where}", [listing_id, *args]
    if params.get("direct") == "1":  # one folder, as a file browser shows it
        where += " AND f.folder_seq = ?"
        args.append(int(params.get("folder") or 0))
        return where, args
    where += " AND d.ticked = 1"
    if params.get("folder"):
        row = conn.execute("SELECT end_seq FROM listing_folders WHERE listing_id = ? AND seq = ?",
                           (listing_id, int(params["folder"]))).fetchone()
        if not row:
            raise LookupError("Folder not found")
        where += " AND f.folder_seq BETWEEN ? AND ?"
        args += [int(params["folder"]), row["end_seq"]]
    severities = _numbers(params.get("severity"), SEVERITIES)
    if severities:
        where += f" AND f.severity IN ({','.join('?' * len(severities))})"
        args += severities
    if params.get("rule"):
        where += " AND f.rule = ?"
        args.append(params["rule"])
    if params.get("evidence") == "name":
        where += " AND f.evidence IN ('name', 'both')"
    elif params.get("evidence") == "folder":
        where += " AND f.evidence = 'folder'"
    if params.get("q"):
        like = "%" + params["q"].replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"
        where += " AND (f.name LIKE ? ESCAPE '!' OR d.path LIKE ? ESCAPE '!')"
        args += [like, like]
    return where, args


_FILE_SQL = """SELECT f.id, d.path AS folder, f.name, f.ext, f.size, f.modified, f.status, f.severity,
                      f.rule, f.category, f.evidence, f.term, f.also
               FROM listing_files f JOIN listing_folders d
                 ON d.listing_id = f.listing_id AND d.seq = f.folder_seq WHERE """


def files(conn: sqlite3.Connection, listing_id: int, params: dict) -> dict:
    get_listing(conn, listing_id)
    where, args = _file_filter(conn, listing_id, params)
    limit = min(500, max(1, int(params.get("limit") or 100)))
    offset = max(0, int(params.get("offset") or 0))
    rows = [dict(r) for r in conn.execute(
        f"{_FILE_SQL}{where} ORDER BY f.id LIMIT ? OFFSET ?", [*args, limit + 1, offset])]
    return {"files": rows[:limit], "has_more": len(rows) > limit, "offset": offset}


# ---------------------------------------------------------------------------
# Review decisions
# ---------------------------------------------------------------------------

def add_review(conn: sqlite3.Connection, listing_id: int, data: dict) -> dict:
    listing = get_listing(conn, listing_id)
    path = clean_path(str(data.get("path") or ""))
    decision = str(data.get("decision") or "")
    reviewer = str(data.get("reviewer") or "").strip()
    if decision and decision not in DECISIONS:
        raise ListingError("Unknown decision.")
    if not reviewer:
        raise ListingError("Enter the reviewer's name.")
    if not conn.execute("SELECT 1 FROM listing_folders WHERE listing_id = ? AND path = ?",
                        (listing_id, path)).fetchone():
        raise LookupError("Folder not found")
    conn.execute(
        """INSERT INTO listing_reviews (listing_name, path, decision, note, reviewer, reviewed_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (listing["name"], path, decision, str(data.get("note") or "").strip()[:2000], reviewer[:100],
         time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
    conn.commit()
    return {"path": path, "decision": decision}


def review_log(conn: sqlite3.Connection, listing_id: int) -> dict:
    name = get_listing(conn, listing_id)["name"]
    return {"reviews": [dict(r) for r in conn.execute(
        """SELECT path, decision, note, reviewer, reviewed_at FROM listing_reviews
           WHERE listing_name = ? ORDER BY id DESC""", (name,))]}


# ---------------------------------------------------------------------------
# CSV export
# ---------------------------------------------------------------------------

def _safe(value: object) -> object:
    """Stop Excel running a file name that starts like a formula."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def export_csv(conn: sqlite3.Connection, listing_id: int, params: dict) -> Iterator[bytes]:
    """Yield CSV text. ``kind`` is files, folders or reviews."""
    listing = get_listing(conn, listing_id)
    reviews = _latest_reviews(conn, listing["name"])
    kind = params.get("kind") or "folders"

    def decision(path: str) -> tuple[str, str, str]:
        r = _review_for(reviews, path)
        return (r["decision"].replace("_", " "), r["reviewer"], r["note"]) if r else ("", "", "")

    if kind == "files":
        header = ["Folder", "File", "Size (bytes)", "Modified", "Status", "Sensitivity", "Likely data type",
                  "Category", "Matched on", "Matched term", "Also matched", "Review", "Reviewer", "Note"]
        where, args = _file_filter(conn, listing_id, params)
        rows = ([r["folder"], r["name"], r["size"], r["modified"], STATUSES[r["status"]],
                 SEVERITIES[r["severity"]], r["rule"], r["category"], r["evidence"], r["term"], r["also"],
                 *decision(r["folder"])]
                for r in conn.execute(f"{_FILE_SQL}{where} ORDER BY f.id", args))
    elif kind == "folders":
        header = ["Folder", "Files", "Size (bytes)", "High", "Medium", "Low", "Not sorted", "System files",
                  "Likely data types", "Review", "Reviewer", "Note"]
        where, args = _status_sql(params)
        rules: dict[int, list[str]] = defaultdict(list)
        for seq, rule, n in conn.execute(
            f"""SELECT folder_seq, rule, SUM(files) FROM listing_cells
                WHERE listing_id = ? AND rule != ''{where} GROUP BY 1, 2 ORDER BY 1, 3 DESC""",
            [listing_id, *args]):
            rules[seq].append(f"{rule} ({n:,})")
        direct = _fold(conn.execute(
            f"""SELECT folder_seq, severity, SUM(files), SUM(bytes) FROM listing_cells
                WHERE listing_id = ?{where} GROUP BY 1, 2""", [listing_id, *args]))
        rows = ([r["path"], c["files"], c["bytes"], *(c["severity"][s] for s in (3, 2, 1, 0, -1)),
                 "; ".join(rules[r["seq"]]), *decision(r["path"])]
                for r in conn.execute("SELECT seq, path FROM listing_folders WHERE listing_id = ? AND ticked = 1 ORDER BY seq",
                                      (listing_id,)).fetchall()
                if (c := direct.get(r["seq"])))
    elif kind == "reviews":
        header = ["Folder", "Decision", "Note", "Reviewer", "Time (UTC)"]
        rows = ([r["path"], r["decision"].replace("_", " ") or "cleared", r["note"], r["reviewer"], r["reviewed_at"]]
                for r in review_log(conn, listing_id)["reviews"])
    else:
        raise ListingError("Unknown export type.")

    def stream() -> Iterator[bytes]:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(header)
        yield b"\xef\xbb\xbf"
        for n, row in enumerate(rows, 1):
            writer.writerow([_safe(v) for v in row])
            if n % 2000 == 0:
                yield buf.getvalue().encode("utf-8")
                buf.seek(0)
                buf.truncate()
        yield buf.getvalue().encode("utf-8")

    return stream()
