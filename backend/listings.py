"""Whole-drive listings: import, classify, roll up, query and review."""
from __future__ import annotations

import base64
import csv
import gzip
import hashlib
import io
import json
import re
import sqlite3
import time
import zipfile
import zlib
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterable, Iterator

from . import artefacts, confidence, config, contents, pii, regions
from .names import DETECTORS, FOLDER_DETECTORS, NOTES, for_regions
from .readers import FORMATS, PARTIAL, ListingError, clean_path, read_listing

# Status of each file, as shown by other evidence. 0 means nothing ties the
# file to the copying, which is not the same as proof it was left alone.
STATUSES = {0: "Not identified as copied", 1: "Copied", 2: "Probably copied", 3: "Not reached"}
_ISO_DAY = re.compile(r"\d{4}-\d\d-\d\d")
_STATUS_WORDS = {
    "": 0, "none": 0, "unknown": 0, "notidentifiedascopied": 0,
    "copied": 1, "taken": 1, "exfiltrated": 1,
    "probablycopied": 2, "probablytaken": 2, "likelycopied": 2, "likelytaken": 2,
    "notreached": 3, "nottaken": 3, "notcopied": 3,
}

# Severity of the best match. -1 is a file type that would not hold documents.
SEVERITIES = {3: "High", 2: "Medium", 1: "Low", 0: "No match", -1: "System or program file"}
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

    def __init__(self, patterns: list[dict], regions: object = None):
        """``regions`` is the country codes switched on; ``None`` runs every detector."""
        self.patterns = patterns
        self.detectors = for_regions(DETECTORS, regions)
        self.folder_detectors = for_regions(FOLDER_DETECTORS, regions)
        self.matcher = pii.Matcher(patterns)
        self.rank = [(_SEVERITY_NUMBER.get(p["severity"], 1), p["score"]) for p in patterns]
        self._what: dict[str, int] = {}  # search term -> how specific it is
        self._length: dict[str, int] = {}  # search term -> how many words it is
        # path -> (matches, excepted rules, detector matches), each including
        # whatever was inherited from the folders above, then the rules and the
        # detectors that this folder's own name matched, then the rules whose
        # term is the whole name of the folder it was found in (inherited too).
        self._folders: dict[str, tuple] = {"": ({}, set(), {}, frozenset(), frozenset(), frozenset())}

    def alone(self, name: str, term: str) -> bool:
        """Whether ``name`` is nothing but the term that matched in it: HR, Payslips, not "HR lunch"."""
        if term not in self._length:
            self._length[term] = len(pii.split_words(term))
        return len(pii.split_words(name)) == self._length[term]

    def folder_info(self, path: str) -> tuple[dict[int, str], set[int], dict[int, str], frozenset[int], frozenset[int], frozenset[int]]:
        todo = []
        while path not in self._folders:
            todo.append(path)
            path = path.rpartition("\\")[0]
        info = self._folders[path]
        for path in reversed(todo):
            hits, blocked, named, whole = *info[:3], info[5]
            name = path.rpartition("\\")[2]
            own_hits, own_blocked = self.matcher.scan(name)
            own_named = {i: t for i, d in enumerate(self.folder_detectors) if (t := d[4](name))}
            if own_blocked:
                blocked = blocked | own_blocked
            if own_hits or own_blocked:
                hits = {i: t for i, t in {**hits, **own_hits}.items() if i not in blocked}
            if own_hits:
                whole = (whole - own_hits.keys()) | {i for i, t in own_hits.items() if self.alone(name, t)}
            info = (hits, blocked, {**named, **own_named} if own_named else named,
                    frozenset(own_hits), frozenset(own_named), whole)
            self._folders[path] = info
        return info

    def what(self, term: str) -> int:
        """How specific a search term is, as confidence.specific."""
        if term not in self._what:
            self._what[term] = confidence.specific(term)
        return self._what[term]

    def classify(self, folder: str, name: str) -> tuple[int, str, str, str, str, str, int, int]:
        """Return (severity, rule, category, evidence, term, other rules, confidence, why).

        The last two are from backend/confidence.py: the match's points plus
        one, and the five answers behind them. Both are 0 when nothing matched.
        """
        if name.startswith("~$") or not pii.is_pii_relevant({"name": name}):
            return -1, "", "", "", "", "", 0, 0
        stem, ext = pii.split_ext(name)
        in_folder, blocked, named, near, near_named, whole = self.folder_info(folder)
        in_name, blocked_here = self.matcher.scan(stem)
        in_name = {i: t for i, t in in_name.items() if i not in blocked}
        in_folder = {i: t for i, t in in_folder.items() if i not in blocked_here}
        # Each ends with where it was found (2 the name, 1 this folder, 0 further up), how
        # specific it is, and whether the name it was found in is nothing but the term.
        found = [
            (*self.rank[i], i in in_name, self.patterns[i]["label"], self.patterns[i]["category"],
             "both" if i in in_name and i in in_folder else "name" if i in in_name else "folder",
             in_name.get(i) or in_folder[i], 2 if i in in_name else 1 if i in near else 0,
             self.what(in_name.get(i) or in_folder[i]),
             self.alone(stem, in_name[i]) if i in in_name else i in whole)
            for i in in_name.keys() | in_folder.keys()
        ]
        for label, category, severity, score, detect, _ in self.detectors:
            term = detect(stem)
            if term:
                found.append((severity, score, True, label, category, "name", term, 2,
                              confidence.DETECTOR_POINTS.get(label, confidence.ID_POINTS), False))
        for i, term in named.items():
            label, category, severity, score, _, _ = self.folder_detectors[i]
            found.append((severity, score, False, label, category, "folder", term, 1 if i in near_named else 0,
                          confidence.DETECTOR_POINTS.get(label, confidence.ID_POINTS), False))
        if not found:
            return 0, "", "", "", "", "", 0, 0
        found.sort(key=lambda x: (x[0], x[1], x[2], x[3]), reverse=True)
        severity, _, _, rule, category, evidence, term, where, what, alone = found[0]
        # Two countries can share a term: the same word twice is not a second opinion.
        agrees = evidence == "both" or any(f[6].lower() != term.lower() for f in found[1:])
        why = confidence.pack(where, what, ext in confidence.FITTING, agrees, alone)
        return severity, rule, category, evidence, term, "; ".join(f[3] for f in found[1:]), confidence.points(why) + 1, why


def label_index(patterns: list[dict]) -> list[dict]:
    """Every rule and detector with its group and level, for the index in the Help menu."""
    rows = [{"label": p["label"], "category": p["category"], "severity": _SEVERITY_NUMBER.get(p["severity"], 1),
             "region": p["region"], "keywords": p["keywords"]} for p in patterns]
    return rows + [{"label": label, "category": category, "severity": severity, "region": region, "note": NOTES[label]}
                   for label, category, severity, _, _, region in DETECTORS + FOLDER_DETECTORS]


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
        kind, entries = read_listing(source, include_deleted=include_deleted, traces=True)
    progress(f"Reading {FORMATS[kind]}")
    if kind == "chainsaw":
        progress(f"WARNING: {PARTIAL}")
    by_folder: dict[str, list[tuple]] = defaultdict(list)
    matched_status = 0
    spotter = artefacts.Spotter()
    with _clear_errors():
        for entry in entries:
            folder, fname, size, modified, status = entry[:5]
            if fname:
                # Investigate looks at deleted records too, listed or not.
                spotter.see(folder, fname, size, modified, entry.created, entry.changed, entry.born,
                            entry.gone, entry.zero, entry.accessed)
            if entry.gone and not include_deleted:
                continue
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
            rows.append((fname, size, modified, number, entry.accessed))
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
    classifier = Classifier(pii.load_patterns(conn), pii.get_regions(conn))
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

        # High and Medium files last opened on each day, for the strip under the timeline.
        opened: dict[str, int] = defaultdict(int)

        def file_rows() -> Iterator[tuple]:
            for path, rows in by_folder.items():
                seq = seq_of[path]
                for fname, size, modified, status, accessed in rows:
                    found = classifier.classify(path, fname)
                    if found[0] >= 2 and _ISO_DAY.fullmatch(accessed[:10]):
                        opened[accessed[:10]] += 1
                    yield (listing_id, seq, fname, pii.split_ext(fname)[1], size, modified, accessed, status, *found)

        progress("Sorting files by likely data type")
        conn.executemany(
            """INSERT INTO listing_files (listing_id, folder_seq, name, ext, size, modified, accessed, status,
                                          severity, rule, category, evidence, term, also, confidence, why)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", file_rows())
        _count(conn, listing_id)
        _apply_ticks(conn, listing_id, name)
        _store_findings(conn, listing_id, kind, spotter, by_folder, opened)
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    progress("Done")
    return {"id": listing_id, "name": name, "format": FORMATS[kind], "files": total,
            "folders": len(known) - 1, "status_matched": matched_status,
            "warnings": [PARTIAL] if kind == "chainsaw" else []}


def _count(conn: sqlite3.Connection, listing_id: int) -> None:
    conn.execute("DELETE FROM listing_cells WHERE listing_id = ?", (listing_id,))
    conn.execute(
        """INSERT INTO listing_cells (listing_id, folder_seq, status, severity, rule, evidence, category, files, bytes, confidence)
           SELECT listing_id, folder_seq, status, severity, rule, evidence, category, COUNT(*), SUM(size), confidence
           FROM listing_files WHERE listing_id = ? GROUP BY 2, 3, 4, 5, 6, 10""", (listing_id,))


def rescan_listing(conn: sqlite3.Connection, listing_id: int) -> dict:
    """Apply the current patterns to a stored listing."""
    paths = dict(conn.execute(
        "SELECT seq, path FROM listing_folders WHERE listing_id = ?", (listing_id,)).fetchall())
    classifier = Classifier(pii.load_patterns(conn), pii.get_regions(conn))
    rows = conn.execute(
        "SELECT id, folder_seq, name FROM listing_files WHERE listing_id = ?", (listing_id,)).fetchall()
    try:
        conn.executemany(
            """UPDATE listing_files SET severity=?, rule=?, category=?, evidence=?, term=?, also=?, confidence=?, why=?
               WHERE id=?""",
            ((*classifier.classify(paths[seq], name), fid) for fid, seq, name in rows))
        _count(conn, listing_id)
        conn.execute("UPDATE listings SET scanned_at = ? WHERE id = ?",
                     (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), listing_id))
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    _forget()
    return {"id": listing_id, "files": len(rows)}


def _delete_rows(conn: sqlite3.Connection, listing_id: int) -> None:
    # Child tables first: cascading 1M+ rows through foreign keys is slow.
    for table in ("listing_cells", "listing_files", "listing_folders", "listing_findings", "listing_forensics"):
        conn.execute(f"DELETE FROM {table} WHERE listing_id = ?", (listing_id,))
    conn.execute("DELETE FROM listings WHERE id = ?", (listing_id,))
    _forget()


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


# The confidence bar. ``confidence=3`` in the query string counts the matches
# with three points or more (backend/confidence.py): a match under the bar is
# counted as no match in every total, list and download. The two tables below
# are the stored ones with that applied, so the queries read the same either
# way. The stored confidence is the points plus one, and a match with none (a
# listing from before there was one) is never under the bar.

def _bar(params: dict) -> int:
    return confidence.bar(params.get("confidence"))


def _under(bar: int) -> str:
    return f"severity > 0 AND confidence BETWEEN 1 AND {bar}"


def _cells_from(bar: int) -> str:
    if not bar:
        return "listing_cells"
    under = _under(bar)
    return f"""(SELECT listing_id, folder_seq, status, CASE WHEN {under} THEN 0 ELSE severity END AS severity,
                       CASE WHEN {under} THEN '' ELSE rule END AS rule,
                       CASE WHEN {under} THEN '' ELSE evidence END AS evidence,
                       CASE WHEN {under} THEN '' ELSE category END AS category, files, bytes
                FROM listing_cells)"""


def _files_from(bar: int) -> str:
    """``under`` marks a match below the bar, and ``was_`` is what it matched."""
    if not bar:
        return "listing_files"
    under = _under(bar)
    return f"""(SELECT id, listing_id, folder_seq, name, ext, size, modified, accessed, status, confidence, why,
                       CASE WHEN {under} THEN 0 ELSE severity END AS severity,
                       CASE WHEN {under} THEN '' ELSE rule END AS rule,
                       CASE WHEN {under} THEN '' ELSE category END AS category,
                       CASE WHEN {under} THEN '' ELSE evidence END AS evidence,
                       CASE WHEN {under} THEN '' ELSE term END AS term,
                       CASE WHEN {under} THEN '' ELSE also END AS also, ({under}) AS under,
                       severity AS was_severity, rule AS was_rule, category AS was_category,
                       evidence AS was_evidence, term AS was_term
                FROM listing_files)"""


def confidence_of(conn: sqlite3.Connection, listing_id: int, params: dict) -> dict:
    """Ticked matches by their points, 0 to 6, and where the bar is.

    ``ready`` is false for a listing whose matches have none yet: its search
    terms need applying again.
    """
    get_listing(conn, listing_id)
    where, args = _status_sql(params)
    found = dict(conn.execute(
        f"""SELECT c.confidence, SUM(c.files) FROM listing_cells c JOIN listing_folders d
              ON d.listing_id = c.listing_id AND d.seq = c.folder_seq AND d.ticked = 1
            WHERE c.listing_id = ? AND c.severity > 0{where} GROUP BY 1""", [listing_id, *args]).fetchall())
    ready = 0 not in found
    return {"ready": ready, "bar": _bar(params) if ready else 0,
            "points": [found.get(n + 1, 0) for n in range(confidence.MOST + 1)],
            "why": "" if ready else "Not worked out for this listing yet. Use Re-apply search terms in the More menu."}


def summary(conn: sqlite3.Connection, listing_id: int, params: dict) -> dict:
    listing = get_listing(conn, listing_id)
    where, args = _status_sql(params)
    # Counts and the folder ticks are both keyed by (listing_id, folder).
    base = f"""FROM {_cells_from(_bar(params))} c JOIN listing_folders d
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


def _folder_range(conn: sqlite3.Connection, listing_id: int, params: dict, column: str) -> tuple[str, list]:
    """SQL for "in this folder or below it", or nothing for the whole listing."""
    if not int(params.get("folder") or 0):
        return "", []
    row = conn.execute("SELECT seq, end_seq FROM listing_folders WHERE listing_id = ? AND seq = ?",
                       (listing_id, int(params["folder"]))).fetchone()
    if not row:
        raise LookupError("Folder not found")
    return f" AND {column} BETWEEN ? AND ?", [row["seq"], row["end_seq"]]


class _Tree:
    """Every folder in a listing with its totals, everything below it included.

    ``on`` and ``off`` hold the ticked and unticked files. Each entry is ten
    numbers: files, then bytes, both in SEVERITIES order.
    """

    def __init__(self, conn: sqlite3.Connection, listing_id: int, where: str, args: list, bar: int = 1):
        self.rows = {r[0]: r[1:] for r in conn.execute(
            "SELECT seq, parent_seq, name, path, ticked FROM listing_folders WHERE listing_id = ? ORDER BY seq", (listing_id,))}
        self.on: dict[int, list[int]] = {}
        self.off: dict[int, list[int]] = {}
        self.own: dict[int, list[int]] = {}
        for seq, ticked, severity, count, size in conn.execute(
            f"""SELECT c.folder_seq, d.ticked, c.severity, SUM(c.files), SUM(c.bytes)
                FROM {_cells_from(bar)} c JOIN listing_folders d ON d.listing_id = c.listing_id AND d.seq = c.folder_seq
                WHERE c.listing_id = ?{where} GROUP BY 1, 3""", [listing_id, *args]):
            for into in (self.own, self.on if ticked else self.off):
                cell = into.setdefault(seq, [0] * 10)
                cell[3 - severity] += count
                cell[8 - severity] += size
        self.children: dict[int, list[int]] = defaultdict(list)
        for seq in sorted(self.rows, reverse=True):  # a folder always comes after its parent
            parent = self.rows[seq][0]
            if parent is None:
                continue
            for side in (self.on, self.off):
                if seq in side:
                    _add(side.setdefault(parent, [0] * 10), side[seq])
            if seq in self.on or seq in self.off:
                self.children[parent].append(seq)
        for seqs in self.children.values():
            seqs.reverse()


def _add(into: list[int], extra: list[int]) -> None:
    for i, value in enumerate(extra):
        into[i] += value


_trees: dict[tuple, _Tree] = {}
_cells_cache: dict[tuple, tuple[list, dict]] = {}


def _forget() -> None:
    """Drop the kept totals after files or rules change."""
    _trees.clear()
    _cells_cache.clear()


def _version(conn: sqlite3.Connection, listing: dict) -> tuple:
    """Changes whenever the listing's files, rules or ticks do."""
    return (conn.execute("PRAGMA database_list").fetchone()[2], listing["id"], listing["imported_at"], listing["scanned_at"],
            tuple(sorted(get_ticks(conn, listing["name"]).items())))


def _tree(conn: sqlite3.Connection, listing: dict, params: dict) -> _Tree:
    """The tree for this listing, status filter, confidence bar and set of ticks. The last two are kept."""
    where, args = _status_sql(params)
    bar = _bar(params)
    key = (_version(conn, listing), where, tuple(args), bar)
    tree = _trees.get(key) or _Tree(conn, listing["id"], where, args, bar)
    _trees.pop(key, None)
    _trees[key] = tree
    for old in list(_trees)[:-2]:
        _trees.pop(old, None)
    return tree


def folders(conn: sqlite3.Connection, listing_id: int, params: dict) -> dict:
    """One folder, the folders above it and the folders directly inside it.

    ``counts`` (in SEVERITIES order) and ``bytes`` cover the ticked files at or
    below a folder. A folder with nothing ticked has state "off" and shows what
    ticking it would bring back. ``show`` asks for a list of folders instead.
    """
    listing = get_listing(conn, listing_id)
    tree = _tree(conn, listing, params)
    reviews = _latest_reviews(conn, listing["name"])

    def describe(seq: int) -> dict:
        _, name, path, _ = tree.rows[seq]
        on, off = tree.on.get(seq), tree.off.get(seq)
        total = on or off or [0] * 10
        return {"seq": seq, "name": name, "path": path, "counts": total[:5], "bytes": sum(total[5:]),
                "state": "mixed" if on and off else "off" if off else "on",
                "direct": sum(tree.own.get(seq, ())[:5]), "folders": len(tree.children.get(seq, ())),
                "review": _review_for(reviews, path)}

    if params.get("show"):
        return {"folders": [describe(s) for s in _numbers(params["show"], tree.rows)]}
    parent = int(params.get("parent") or 0)
    if parent not in tree.rows:
        raise LookupError("Folder not found")
    trail, at = [], parent
    while at is not None:
        up, name, path, _ = tree.rows[at]
        trail.append({"seq": at, "name": name, "path": path})
        at = up
    return {"trail": trail[::-1], "folder": describe(parent), "folders": [describe(s) for s in tree.children.get(parent, ())]}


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
    inside, more = _folder_range(conn, listing_id, params, "f.folder_seq")
    where, args = where + inside, [*args, *more]
    reviews = _latest_reviews(conn, listing["name"])
    bar = _bar(params)
    rows = conn.execute(
        f"""SELECT f.folder_seq AS seq, d.path, COUNT(*) AS files, SUM(f.size) AS bytes,
                   SUM(f.evidence != 'folder') AS by_name
            FROM {_files_from(bar)} f JOIN listing_folders d
              ON d.listing_id = f.listing_id AND d.seq = f.folder_seq AND d.ticked = 1
            WHERE f.listing_id = ? AND f.severity = ?{where}
            GROUP BY f.folder_seq ORDER BY files DESC, seq LIMIT 200""", [listing_id, severity, *args]).fetchall()
    rules = defaultdict(list)  # most files first
    status, values = _status_sql(params)
    for seq, label in conn.execute(
        f"""SELECT folder_seq, rule FROM {_cells_from(bar)}
            WHERE listing_id = ? AND severity = ? AND rule != ''{status}
              AND folder_seq IN ({','.join('?' * len(rows))})
            GROUP BY 1, 2 ORDER BY SUM(files) DESC, rule""", [listing_id, severity, *values, *(r["seq"] for r in rows)]):
        rules[seq].append(label)
    return {"folders": [{**dict(r), "rules": rules[r["seq"]], "review": _review_for(reviews, r["path"])} for r in rows]}


# ---------------------------------------------------------------------------
# Numbers behind the charts
# ---------------------------------------------------------------------------

_MAP_LEVELS = 4
_MAP_CHILDREN = 24      # most folders drawn inside one folder
_MAP_SMALLEST = 0.004   # folders under this share of the view are grouped


def folder_map(conn: sqlite3.Connection, listing_id: int, params: dict) -> dict:
    """Ticked totals nested below one folder, trimmed to what can be drawn.

    ``files`` and ``bytes`` are lists in SEVERITIES order. ``own`` is the files
    directly inside a folder and ``more`` groups the subfolders too small to draw.
    """
    tree = _tree(conn, get_listing(conn, listing_id), params)
    by = slice(5, 10) if params.get("by") == "bytes" else slice(0, 5)
    focus = int(params.get("folder") or 0)
    if focus not in tree.rows:
        raise LookupError("Folder not found")
    blank = [0] * 10
    smallest = sum(tree.on.get(focus, blank)[by]) * _MAP_SMALLEST

    def node(seq: int, level: int) -> dict:
        total, own = tree.on.get(seq, blank), tree.own.get(seq) if tree.rows[seq][3] else None
        inside = [s for s in tree.children.get(seq, ()) if s in tree.on]
        out = {"seq": seq, "name": tree.rows[seq][1], "files": total[:5], "bytes": total[5:],
               "own": own and [own[:5], own[5:]], "children": [], "more": None}
        if level == _MAP_LEVELS:
            return out
        ranked = sorted(inside, key=lambda s: -sum(tree.on[s][by]))
        shown = [s for s in ranked[:_MAP_CHILDREN] if sum(tree.on[s][by]) >= smallest]
        out["children"] = [node(s, level + 1) for s in shown]
        if len(ranked) > len(shown):
            rest = [0] * 10
            for s in ranked[len(shown):]:
                _add(rest, tree.on[s])
            out["more"] = {"folders": len(ranked) - len(shown), "files": rest[:5], "bytes": rest[5:]}
        return out

    where, args = _status_sql(params)
    types = [list(r) for r in conn.execute(
        f"""SELECT c.rule, c.severity, SUM(c.files), SUM(c.bytes)
            FROM {_cells_from(_bar(params))} c JOIN listing_folders d
              ON d.listing_id = c.listing_id AND d.seq = c.folder_seq AND d.ticked = 1
            WHERE c.listing_id = ? AND c.folder_seq = ?{where} GROUP BY 1, 2 ORDER BY 3 DESC""",
        [listing_id, focus, *args])]
    return {"node": node(focus, 0), "types": types}


# The year from 2024-01-31, or from a date written 31/1/2024 or 1/31/2024.
_YEAR = "CASE WHEN f.modified GLOB '[12][0-9][0-9][0-9][-/.]*' THEN SUBSTR(f.modified, 1, 4) " + " ".join(
    f"WHEN f.modified GLOB '{'?' * a}[/.-]{'?' * b}[/.-][12][0-9][0-9][0-9]*' THEN SUBSTR(f.modified, {a + b + 3}, 4)"
    for a in (1, 2) for b in (1, 2)) + " ELSE '' END"


# Used when a file's rule has been renamed or deleted since the last scan.
_SCORE_FOR_SEVERITY = {3: 40, 2: 25, 1: 12}


def _rule_scores(conn: sqlite3.Connection) -> dict[str, int]:
    """Score of every rule and detector by label, whether or not it is switched on."""
    scores = {d[0]: d[3] for d in (*DETECTORS, *FOLDER_DETECTORS)}
    scores.update((r[0], int(r[1])) for r in conn.execute("SELECT label, score FROM pii_patterns"))
    return scores


def _likely(rows: list[list], scores: dict[str, int]) -> list[list]:
    """[category, likelihood 0-100, files, rules] for the kept rows of cells(), likeliest first.

    A file counts once, under its main rule, as it does in every other total here.
    """
    rules: dict[str, list] = {}  # rule -> [category, score, files]
    for _, severity, rule, files, _, _, category in rows:
        if rule:
            entry = rules.setdefault(rule, [category or "Other", scores.get(rule, _SCORE_FOR_SEVERITY.get(severity, 0)), 0])
            entry[2] += files
    chance = pii.likelihood(rules.values())
    out = []
    for category, percent in chance.items():
        mine = [r for r in rules.values() if r[0] == category]
        out.append([category, percent, sum(r[2] for r in mine), len(mine)])
    return sorted(out, key=lambda x: (-x[1], x[0]))


def cells(conn: sqlite3.Connection, listing_id: int, params: dict) -> dict:
    """Ticked files at or below a folder, by year last changed, sensitivity and type.

    Each row of ``cells`` is [year, severity, rule, files, bytes, files matched
    on folder name only]. ``likely`` says how likely each category of record is
    to be in the folder: [category, likelihood 0-100, files, rules]. ``forms``
    guesses what the matched files hold, from their type and size:
    [form, its name, category, the two in words, files, bytes, severity], most
    sensitive first. A category can hold rules of different levels, so each
    level has its own row.
    """
    listing = get_listing(conn, listing_id)
    where, args = _status_sql(params)
    inside, more = _folder_range(conn, listing_id, params, "f.folder_seq")
    where, args = where + inside, [*args, *more]
    bar = _bar(params)
    key = (_version(conn, listing), where, tuple(args), bar)
    if key not in _cells_cache:
        rows = conn.execute(
            f"""SELECT {_YEAR},
                       f.severity, f.rule, COUNT(*), SUM(f.size), SUM(f.evidence = 'folder'), MAX(f.category),
                       CASE WHEN f.rule = '' THEN '' ELSE {contents.form_sql()} END
                FROM {_files_from(bar)} f JOIN listing_folders d
                  ON d.listing_id = f.listing_id AND d.seq = f.folder_seq AND d.ticked = 1
                WHERE f.listing_id = ?{where} GROUP BY 1, 2, 3, 8""", [listing_id, *args]).fetchall()
        # One pass over the files gives both answers: the form only splits the rows further.
        # It is only worked out for files that matched, which keeps a large listing quick.
        kept: dict[tuple, list] = {}
        forms: dict[tuple, list] = {}
        for year, severity, rule, files, size, on_folder, category, form in rows:
            row = kept.setdefault((year, severity, rule), [year, severity, rule, 0, 0, 0, category])
            row[3] += files
            row[4] += size
            row[5] += on_folder
            if rule and category and form:
                both = forms.setdefault((form, category, severity), [0, 0, set()])
                both[0] += files
                both[1] += size
                both[2].add(rule)
        for old in list(_cells_cache)[:-63]:
            _cells_cache.pop(old, None)
        _cells_cache[key] = (list(kept.values()), forms)
    rows, forms = _cells_cache[key]
    place = {form: at for at, form in enumerate(contents.FORMS)}
    # Scores are read each time: they can change in Settings without a rescan.
    return {"cells": [r[:6] for r in rows], "likely": _likely(rows, _rule_scores(conn)),
            "forms": [[form, contents.FORMS[form][0], category, contents.phrase(form, category, rules), files, size, severity]
                      for (form, category, severity), (files, size, rules)
                      in sorted(forms.items(), key=lambda x: (-x[0][2], -x[1][0], place[x[0][0]], x[0][1]))]}


def _file_filter(conn: sqlite3.Connection, listing_id: int, params: dict) -> tuple[str, list]:
    where, args = _status_sql(params)
    where, args = f"f.listing_id = ?{where}", [listing_id, *args]
    if params.get("direct") == "1":  # one folder, as a file browser shows it
        where += " AND f.folder_seq = ?"
        args.append(int(params.get("folder") or 0))
    else:
        inside, more = _folder_range(conn, listing_id, params, "f.folder_seq")
        where += " AND d.ticked = 1" + inside
        args += more
    severities = _numbers(params.get("severity"), SEVERITIES)
    if severities:
        where += f" AND f.severity IN ({','.join('?' * len(severities))})"
        args += severities
    if params.get("rule"):
        where += " AND f.rule = ?"
        args.append(params["rule"])
    if params.get("category"):  # every rule in one group, as the likelihood counts them
        where += " AND f.category = ?"
        args.append(params["category"])
    if params.get("form"):  # what a file likely holds, from its type and size
        if params["form"] not in contents.FORMS:
            raise ListingError("Unknown kind of contents.")
        where += f" AND {contents.form_sql()} = ?"
        args.append(params["form"])
    if params.get("year") == "none":  # no date, or one that cannot be right
        where += f" AND ({_YEAR} < '1980' OR {_YEAR} > ?)"
        args.append(str(time.gmtime().tm_year + 1))
    elif params.get("year"):
        year = _numbers(params["year"], range(1000, 3000))
        if not year:
            raise ListingError("Year must be a number such as 2020.")
        where += f" AND {_YEAR} = ?"
        args.append(str(year[0]))
    kind = params.get("filetype")
    if kind:  # a group of extensions from pii.FILE_KINDS, or everything outside them
        if kind != pii.OTHER_FILE_KIND[0] and kind not in pii.FILE_KINDS:
            raise ListingError("Unknown file type.")
        wanted = sorted(pii.FILE_KINDS[kind][1] if kind in pii.FILE_KINDS
                        else frozenset().union(*(exts for _, exts in pii.FILE_KINDS.values())))
        where += f" AND f.ext {'IN' if kind in pii.FILE_KINDS else 'NOT IN'} ({','.join('?' * len(wanted))})"
        args += wanted
    if params.get("opened"):  # last opened between two days, as "2024-03-13..2024-03-14"
        first, _, last = params["opened"].partition("..")
        if not _ISO_DAY.fullmatch(first) or not _ISO_DAY.fullmatch(last or first):
            raise ListingError("Give the days as 2024-03-13..2024-03-14.")
        where += " AND f.accessed >= ? AND f.accessed < ?"
        args += [first, (last or first) + "~"]
    level = params.get("level")
    if level == "under":  # every match the bar leaves out
        where += " AND f.under" if _bar(params) else " AND 0"
    elif level:  # Strong, Fair or Weak, whether or not the bar counts it
        if level not in ("1", "2", "3"):
            raise ListingError("Unknown confidence.")
        first = {"3": confidence.STRONG_FROM, "2": confidence.FAIR_FROM, "1": 0}[level]
        last = {"3": confidence.MOST, "2": confidence.STRONG_FROM - 1, "1": confidence.FAIR_FROM - 1}[level]
        where += " AND f.confidence BETWEEN ? AND ?"
        args += [first + 1, last + 1]
    if params.get("evidence") == "name":
        where += " AND f.evidence IN ('name', 'both')"
    elif params.get("evidence") == "folder":
        where += " AND f.evidence = 'folder'"
    if params.get("q"):
        like = "%" + params["q"].replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"
        where += " AND (f.name LIKE ? ESCAPE '!' OR d.path LIKE ? ESCAPE '!')"
        args += [like, like]
    return where, args


_SORTS = {"severity": "f.severity", "name": "f.name COLLATE NOCASE", "size": "f.size", "modified": None}
_WAS = ("severity", "rule", "category", "evidence", "term")


def _file_sql(bar: int) -> str:
    return f"""SELECT f.id, f.folder_seq, d.path AS folder, f.name, f.ext, f.size, f.modified, f.accessed, f.status, f.severity,
                      f.rule, f.category, f.evidence, f.term, f.also, f.confidence, f.why
                      {''.join(f', f.was_{k}' for k in _WAS) if bar else ''}
               FROM {_files_from(bar)} f JOIN listing_folders d
                 ON d.listing_id = f.listing_id AND d.seq = f.folder_seq WHERE """


def _settle(row: dict, bar: int) -> dict:
    """A file as it is sent: ``confidence`` as its points, or None with no match,
    ``why`` as the four answers behind them, and ``below`` saying what a match
    under the bar was, or None."""
    was = {k: row.pop("was_" + k) for k in _WAS} if bar else None
    row["below"] = was if was and was["severity"] != row["severity"] else None
    row["why"] = list(confidence.unpack(row["why"])) if row["confidence"] else None
    row["confidence"] = row["confidence"] - 1 if row["confidence"] else None
    return row


def files(conn: sqlite3.Connection, listing_id: int, params: dict) -> dict:
    get_listing(conn, listing_id)
    bar = _bar(params)
    where, args = _file_filter(conn, listing_id, params)
    limit = min(500, max(1, int(params.get("limit") or 100)))
    offset = max(0, int(params.get("offset") or 0))
    order = "f.id"
    if params.get("sort") in _SORTS:
        down = "DESC" if params.get("desc") == "1" else "ASC"
        order = f"{_SORTS[params['sort']] or f'{_YEAR} {down}, f.modified'} {down}, f.id"
    rows = [_settle(dict(r), bar) for r in conn.execute(
        f"{_file_sql(bar)}{where} ORDER BY {order} LIMIT ? OFFSET ?", [*args, limit + 1, offset])]
    for r in rows:
        r["contents"] = contents.guess(r["ext"], r["size"], r["category"], r["rule"])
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
# Investigate: what backend/artefacts.py found at import
# ---------------------------------------------------------------------------

_FINDING_COLUMNS = ("rule", "folder", "name", "size", "created", "modified", "changed", "born", "accessed", "gone",
                    "flags", "at", "files", "first")


def _finding_key(*parts) -> int:
    """What a finding is known by when it is marked: a number, so it says nothing of the name.
    The same sum as ``markOf`` in docs/worker.js, over UTF-16 as JavaScript has it."""
    a, b, low = 0xDEADBEEF, 0x41C6CE57, 0xFFFFFFFF
    wide = "|".join(str(p) for p in parts).encode("utf-16-le", "surrogatepass")
    for i in range(0, len(wide), 2):
        c = wide[i] | wide[i + 1] << 8
        a, b = (a ^ c) * 2654435761 & low, (b ^ c) * 1597334677 & low
    a = ((a ^ a >> 16) * 2246822507 ^ (b ^ b >> 13) * 3266489909) & low
    b = ((b ^ b >> 16) * 2246822507 ^ (a ^ a >> 13) * 3266489909) & low
    return 4294967296 * (2097151 & b) + a


def _store_findings(conn: sqlite3.Connection, listing_id: int, kind: str, spotter: "artefacts.Spotter",
                    by_folder: dict[str, list[tuple]], opened: dict[str, int]) -> None:
    found = spotter.findings()
    conn.executemany(
        f"INSERT INTO listing_findings (listing_id, {', '.join(_FINDING_COLUMNS)}) VALUES (?{', ?' * len(_FINDING_COLUMNS)})",
        ((listing_id, *(f["when" if c == "at" else c] for c in _FINDING_COLUMNS)) for f in found))
    names = {n: f["names"] for n, f in enumerate(found) if f["names"]}
    # Files last changed on each day, for the strip under the timeline.
    days: dict[str, int] = defaultdict(int)
    for rows in by_folder.values():
        for row in rows:
            day = row[2][:10]
            if _ISO_DAY.fullmatch(day):
                days[day] += 1
    conn.execute("INSERT INTO listing_forensics (listing_id, data) VALUES (?, ?)", (listing_id, json.dumps(
        {"kind": kind, **spotter.summary(), "days": sorted(days.items()), "opened": sorted(opened.items()), "names": names},
        separators=(",", ":"))))


def findings(conn: sqlite3.Connection, listing_id: int, params: dict) -> dict:
    """Everything the Investigate view draws. ``ready`` is false for a listing imported before it existed."""
    listing = get_listing(conn, listing_id)
    row = conn.execute("SELECT data FROM listing_forensics WHERE listing_id = ?", (listing_id,)).fetchone()
    if not row:
        return {"ready": False, "why": "This listing was imported before Investigate was added. Import it again to use it."}
    about = json.loads(row["data"])
    kind = about["kind"]
    rows = conn.execute(
        f"""SELECT f.id, {', '.join('f.' + c for c in _FINDING_COLUMNS)}, d.seq AS folder_seq
            FROM listing_findings f LEFT JOIN listing_folders d ON d.listing_id = f.listing_id AND d.path = f.folder
            WHERE f.listing_id = ? ORDER BY f.id""", (listing_id,)).fetchall()
    names = about.get("names", {})  # by place in the list; a listing imported before this has none
    found = [{**{("when" if k == "at" else k): r[k] for k in ("id", *_FINDING_COLUMNS)}, "names": names.get(str(n), []),
              "folder_seq": -1 if r["folder_seq"] is None else r["folder_seq"],
              "calm": artefacts.calm(r["rule"], r["folder"], r["files"], r["flags"]),
              "key": _finding_key(r["rule"], r["folder"], r["name"], r["at"], r["gone"])} for n, r in enumerate(rows)]
    return {
        "ready": True, "format": FORMATS[kind], "utc": kind in ("mft", "chainsaw", "body"), "partial": kind == "chainsaw",
        "examined": about["examined"], "gone": about["gone"], "totals": about["totals"], "days": about["days"],
        "opened": about["opened"],
        "catalogue": artefacts.catalogue(), "findings": found,
        "checked": dict(conn.execute("SELECT rule, checked_at FROM listing_checks WHERE listing_name = ?",
                                     (listing["name"],)).fetchall()),
        **_marks(conn, listing["name"]),
    }


def _marks(conn: sqlite3.Connection, name: str) -> dict:
    """The findings marked by hand: those that are relevant, and those set aside as not relevant."""
    out: dict = {"relevant": {}, "aside": {}}
    for r in conn.execute("SELECT finding, set_at, why, relevant FROM listing_asides WHERE listing_name = ?", (name,)):
        out["relevant" if r["relevant"] else "aside"][str(r["finding"])] = [r["set_at"], r["why"]]
    return out


def set_mark(conn: sqlite3.Connection, listing_id: int, data: dict) -> dict:
    """Mark one finding "relevant" or "aside" (not relevant), with a note or without, or take its mark off."""
    name = get_listing(conn, listing_id)["name"]
    try:
        key = int(data.get("key"))
        if not 0 <= key < 2 ** 53:
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        raise ListingError("Unknown finding.") from None
    if data.get("as") not in ("relevant", "aside"):
        conn.execute("DELETE FROM listing_asides WHERE listing_name = ? AND finding = ?", (name, key))
    else:
        if key not in {_finding_key(*r) for r in conn.execute(
                "SELECT rule, folder, name, at, gone FROM listing_findings WHERE listing_id = ?", (listing_id,))}:
            raise ListingError("Unknown finding.")
        conn.execute("INSERT OR REPLACE INTO listing_asides (listing_name, finding, why, set_at, relevant) VALUES (?, ?, ?, ?, ?)",
                     (name, key, str(data.get("why") or "").strip()[:300], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                      int(data["as"] == "relevant")))
    conn.commit()
    return _marks(conn, name)


def set_check(conn: sqlite3.Connection, listing_id: int, data: dict) -> dict:
    """Mark an artefact as checked, or not, for this listing."""
    name = get_listing(conn, listing_id)["name"]
    rule = str(data.get("rule") or "")
    if rule not in {r["id"] for r in artefacts.RULES}:
        raise ListingError("Unknown artefact.")
    if data.get("on"):
        conn.execute("INSERT OR REPLACE INTO listing_checks (listing_name, rule, checked_at) VALUES (?, ?, ?)",
                     (name, rule, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
    else:
        conn.execute("DELETE FROM listing_checks WHERE listing_name = ? AND rule = ?", (name, rule))
    conn.commit()
    return {"checked": dict(conn.execute("SELECT rule, checked_at FROM listing_checks WHERE listing_name = ?",
                                         (name,)).fetchall())}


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
    bar = _bar(params)

    def decision(path: str) -> tuple[str, str, str]:
        r = _review_for(reviews, path)
        return (r["decision"].replace("_", " "), r["reviewer"], r["note"]) if r else ("", "", "")

    if kind == "files":
        # A match under the bar is written as no match, and its confidence says it was left out.
        header = ["Folder", "File", "Size (bytes)", "Modified", "Status", "Sensitivity", "Likely data type",
                  "Category", "Matched on", "Matched term", "Also matched", "Confidence", "Review", "Reviewer", "Note"]
        where, args = _file_filter(conn, listing_id, params)
        rows = ([r["folder"], r["name"], r["size"], r["modified"], STATUSES[r["status"]],
                 SEVERITIES[r["severity"]], r["rule"], r["category"], r["evidence"], r["term"], r["also"],
                 (confidence.words(r["confidence"] - 1) if r["confidence"] else "")
                 + (" (not counted)" if bar and r["was_severity"] != r["severity"] else ""),
                 *decision(r["folder"])]
                for r in conn.execute(f"{_file_sql(bar)}{where} ORDER BY f.id", args))
    elif kind == "folders":
        header = ["Folder", "Files", "Size (bytes)", "High", "Medium", "Low", "No match", "System files",
                  "Likely data types", "Review", "Reviewer", "Note"]
        where, args = _status_sql(params)
        rules: dict[int, list[str]] = defaultdict(list)
        for seq, rule, n in conn.execute(
            f"""SELECT folder_seq, rule, SUM(files) FROM {_cells_from(bar)}
                WHERE listing_id = ? AND rule != ''{where} GROUP BY 1, 2 ORDER BY 1, 3 DESC""",
            [listing_id, *args]):
            rules[seq].append(f"{rule} ({n:,})")
        direct = _fold(conn.execute(
            f"""SELECT folder_seq, severity, SUM(files), SUM(bytes) FROM {_cells_from(bar)}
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


# ---------------------------------------------------------------------------
# Offline copy
# ---------------------------------------------------------------------------
# One HTML file holding the file browser and a listing's results, to open with
# no server. web/offline.html is the page, made by tools/build_static.py, and
# the results go in where it says PACK_MARK. docs/worker.js reads them back,
# and writes the same lines for the browser-only version.

PACK_MARK = "@@PACK@@"
_EVIDENCE_NUMBER = {"": 0, "name": 1, "folder": 2, "both": 3}


def _one_line(value: object) -> bytes:
    """JSON on one line. Non-ASCII is escaped, so no character can end the line early."""
    return json.dumps(value, separators=(",", ":")).encode("ascii") + b"\n"


def package_lines(conn: sqlite3.Connection, listing_id: int, params: dict) -> Iterator[bytes]:
    """The ticked folders of a listing as the lines of an offline copy.

    Line 1 is the header. Each folder is then its path as a JSON string,
    followed by a line per file: [name, size, modified, status, severity,
    rule, evidence, term, also, why], with empty values left off the end.
    ``rule`` counts from 1 into the header's rules, and ``why`` is the points
    from backend/confidence.py. Every match is written as it was found: the
    header's ``bar`` is where the confidence bar stood, and the copy opens there.
    It is only in the header when every match has a confidence.
    """
    listing = get_listing(conn, listing_id)
    where, args = _status_sql(params)
    where = where.replace(" status ", " f.status ")
    source = f"""FROM listing_files f JOIN listing_folders d
                   ON d.listing_id = f.listing_id AND d.seq = f.folder_seq AND d.ticked = 1
                 WHERE f.listing_id = ?{where}"""
    # Checked before the first line goes out, so nothing is sent for an empty copy.
    if not conn.execute(f"SELECT 1 {source} LIMIT 1", [listing_id, *args]).fetchone():
        raise ListingError("There are no ticked files to put in an offline copy.")
    scores = _rule_scores(conn)
    rules, place = [], {}
    for rule, category, severity in conn.execute(
            f"SELECT f.rule, MAX(f.category), MAX(f.severity) {source} AND f.rule != '' GROUP BY f.rule ORDER BY f.rule",
            [listing_id, *args]):
        rules.append([rule, category or "Other", severity, scores.get(rule, _SCORE_FOR_SEVERITY.get(severity, 0))])
        place[rule] = len(rules)
    kept = {r[0] for r in conn.execute("SELECT path FROM listing_folders WHERE listing_id = ? AND ticked = 1", (listing_id,))}
    reviews = {path: {k: r[k] for k in ("decision", "note", "reviewer", "reviewed_at")}
               for path, r in _latest_reviews(conn, listing["name"]).items() if path in kept}
    names = {code: name for code, name, _ in regions.REGIONS}
    sure = confidence_of(conn, listing_id, params)
    yield _one_line({
        "trawl": 1, "name": listing["name"], "made": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source": listing["source_file"], "countries": [names[c] for c in pii.get_regions(conn) if c in names],
        "rules": rules, "reviews": reviews, **({"bar": sure["bar"]} if sure["ready"] else {})})

    folder = None
    for path, name, size, modified, status, severity, rule, evidence, term, also, why in conn.execute(
            f"""SELECT d.path, f.name, f.size, f.modified, f.status, f.severity, f.rule, f.evidence, f.term, f.also, f.why
                {source} ORDER BY d.seq, f.id""", [listing_id, *args]):
        if path != folder:
            folder = path
            yield _one_line(path)
        row = [name, size, modified, status, severity, place.get(rule, 0), _EVIDENCE_NUMBER.get(evidence, 0), term, also, why]
        while len(row) > 1 and not row[-1]:
            row.pop()
        yield _one_line(row)


def package_name(conn: sqlite3.Connection, listing_id: int) -> str:
    """A file name for the download that is safe in a header."""
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", get_listing(conn, listing_id)["name"]).strip("-.")[:60]
    return f"trawl-{name or 'listing'}.html"


def package(conn: sqlite3.Connection, listing_id: int, params: dict) -> Iterator[bytes]:
    """Yield the offline copy: the page, with the gzipped lines inside it as base64."""
    page = config.WEB_DIR / "offline.html"
    if not page.is_file():
        raise ListingError("web/offline.html is missing. Run: python tools/build_static.py")
    # read_text gives LF line ends whatever the checkout, which the page's own
    # security policy was worked out from.
    head, mark, tail = page.read_text(encoding="utf-8").partition(PACK_MARK)
    if not mark:
        raise ListingError("web/offline.html is not an offline page. Run: python tools/build_static.py")
    lines = package_lines(conn, listing_id, params)
    first = next(lines)  # so an empty or unknown listing fails before anything is sent

    def stream() -> Iterator[bytes]:
        yield head.encode("utf-8")
        squeeze = zlib.compressobj(6, zlib.DEFLATED, 31)  # 31: gzip
        waiting = b""
        buf = [squeeze.compress(first)]
        size = len(buf[0])
        for line in lines:
            piece = squeeze.compress(line)
            if piece:
                buf.append(piece)
                size += len(piece)
            if size >= 48_000:
                data = waiting + b"".join(buf)
                cut = len(data) - len(data) % 3  # base64 in whole groups of three bytes
                yield base64.b64encode(data[:cut])
                waiting, buf, size = data[cut:], [], 0
        yield base64.b64encode(waiting + b"".join(buf) + squeeze.flush())
        yield tail.encode("utf-8")

    return stream()
