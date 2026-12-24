"""Read a file listing in whatever form it arrives.

Every reader yields ``Entry`` tuples. The format is worked out from the
content, not the file extension, because clients rename things.

Supported: MFTECmd $MFT CSV, Chainsaw's CSV of flagged $MFT records, any CSV
with a path column, the app's JSON export, ``dir /s`` output, a bodyfile (UAC, The Sleuth Kit's ``fls -m``, MFTECmd)
and plain text with one path per line. Any of them may be zipped or gzipped.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import re
import zipfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, NamedTuple

csv.field_size_limit(10**8)

MAX_UNPACKED_BYTES = 20 * 1024**3


class ListingError(ValueError):
    """The file cannot be read as a listing. The message is shown to the user."""


class Entry(NamedTuple):
    folder: str      # backslash-separated, no leading or trailing separator
    name: str        # empty for a folder row
    size: int
    modified: str
    status: str      # "" unless the source carries a Status column
    # What Investigate in Trawl DFIR Kit uses, where the source has it.
    created: str = ""
    changed: str = ""    # when the $MFT record itself last changed
    born: str = ""       # when the name was written: the $FILE_NAME created time
    gone: bool = False   # a deleted record
    zero: bool = False   # the created time has no fraction of a second
    accessed: str = ""   # last opened, where the system kept it up to date


FORMATS = {
    "mft": "MFTECmd $MFT CSV",
    "chainsaw": "Chainsaw $MFT CSV",
    "csv": "CSV file list",
    "json": "JSON export",
    "dir": "dir /s output",
    "body": "Bodyfile",
    "text": "Text list of paths",
}

# Chainsaw writes two paths: "path" is the $MFT it read, "FileNamePath" the file.
_PATH_COLUMNS = ("fullname", "fullpath", "filenamepath", "path", "filepath", "networkpath")
_FOLDER_COLUMNS = ("directory", "directoryname", "folder", "folderpath", "parentpath")
_NAME_COLUMNS = ("name", "filename")
_SIZE_COLUMNS = ("length", "size", "filesize", "sizebytes", "bytes")
_DATE_COLUMNS = ("lastwritetime", "lastwritetimeutc", "modified", "lastmodified",
                 "lastmodified0x10", "datemodified", "modifiedutc", "standardinfolastmodified0x10")
_MFT_COLUMNS = ("SequenceNumber", "ParentEntryNumber", "FileSize", "IsDirectory", "IsAds", "LastModified0x10")
_ISDIR_COLUMNS = ("psiscontainer", "isdirectory", "isdir", "isadirectory")
_DELETED_COLUMNS = ("isdeleted",)
_CREATED_COLUMNS = ("creationtime", "creationtimeutc", "created", "datecreated", "created0x10")
_BORN_COLUMNS = ("filenamecreated0x30", "created0x30")
_CHANGED_COLUMNS = ("lastrecordchange0x10", "changetime", "ctime")
_ACCESSED_COLUMNS = ("lastaccesstime", "lastaccesstimeutc", "lastaccess0x10", "standardinfolastaccess0x10",
                     "accessed", "lastaccessed", "dateaccessed", "atime")
# Only the records its rules flagged, so not every file on the drive.
_CHAINSAW_COLUMNS = ("filenamepath", "detections")
PARTIAL = "This lists only the records Chainsaw flagged, not every file on the drive."
_ISO_DATE = re.compile(r"^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)")

_DIR_HEADER = re.compile(r"^\s*(?:Directory of|Verzeichnis von|R\u00e9pertoire de)\s+(.+?)\s*$")
_DIR_ROW = re.compile(
    r"^(\d{1,4}[/.\-]\d{1,2}[/.\-]\d{1,4})\s+(\d{1,2}:\d{2}(?:\s?[AaPp][Mm])?)\s+"
    r"(<[A-Z]+>|\d[\d,.\u00a0\u202f]*)\s+(.+?)\s*$"
)

# hash|name|inode|mode|user|group|size|opened|modified|changed|created, the times in Unix seconds. A name can hold
# the separator, so the fields after it are counted from the end.
_BODY_ROW = re.compile(r"^[0-9A-Fa-f]*\|(.+)\|[^|]*\|([^|]*)\|\d*\|\d*\|(\d+)"
                       r"\|(-?\d+)(?:\.\d+)?\|(-?\d+)(?:\.\d+)?\|(-?\d+)(?:\.\d+)?\|(-?\d+)(?:\.\d+)?$", re.ASCII)
_BODY_GONE = re.compile(r" \(deleted(?:-realloc)?\)$")


def clean_path(path: str) -> str:
    """Normalise separators and drop the ``.\\`` root that MFTECmd writes."""
    parts = [p for p in re.split(r"[\\/]+", path.strip('"\r\n')) if p and p != "."]
    return "\\".join(parts)


def _split(path: str) -> tuple[str, str]:
    folder, _, name = clean_path(path).rpartition("\\")
    return folder, name


def _when(value: str) -> str:
    """A date as written, or an ISO date and time without its T, fraction and zone."""
    iso = _ISO_DATE.match(value.strip())
    return f"{iso[1]} {iso[2]}" if iso else value[:22].strip()


def _int(value: str) -> int:
    """Read a size written with or without thousands separators."""
    digits = re.sub(r"\D", "", re.sub(r"[.,]\d{1,2}$", "", value.strip()))
    return int(digits) if digits else 0


# ---------------------------------------------------------------------------
# Opening
# ---------------------------------------------------------------------------

def _encoding(head: bytes) -> str:
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"  # PowerShell 5 ">" and Out-File
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    try:
        head.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError as exc:
        # A multi-byte character may be cut off at the end of the sample.
        if exc.start >= len(head) - 3:
            return "utf-8"
    # cmd.exe redirects in the console code page; 850 is the UK default.
    return "cp850" if b"Directory of" in head else "cp1252"


class _Capped(io.RawIOBase):
    """Stops a small gzip that unpacks to something enormous."""

    def __init__(self, source):
        self._source, self._left = source, MAX_UNPACKED_BYTES

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        data = self._source.read(len(buffer))
        self._left -= len(data)
        if self._left < 0:
            raise ListingError("The unpacked file is too large.")
        buffer[:len(data)] = data
        return len(data)


@contextmanager
def _open_binary(path: Path):
    with open(path, "rb") as probe:
        magic = probe.read(4)
    if magic[:2] == b"\x1f\x8b":
        with gzip.open(path, "rb") as f:
            yield io.BufferedReader(_Capped(f))
    elif magic == b"PK\x03\x04":
        with zipfile.ZipFile(path) as z:
            members = [m for m in z.infolist() if not m.is_dir()]
            if any(m.filename.startswith("xl/") for m in members):
                raise ListingError("Save the spreadsheet as CSV first.")
            if len(members) != 1:
                raise ListingError(
                    f"The zip holds {len(members)} files. Zip one listing at a time.")
            if members[0].file_size > MAX_UNPACKED_BYTES:
                raise ListingError("The zipped file is too large.")
            with z.open(members[0]) as f:
                yield f
    else:
        with open(path, "rb") as f:
            yield f


@contextmanager
def open_text(path: Path):
    with _open_binary(path) as f:
        head = f.read(262144)
    encoding = _encoding(head)
    with _open_binary(path) as f:
        # A stray bad byte in one name must not lose the whole listing.
        yield io.TextIOWrapper(f, encoding=encoding, errors="replace", newline="")


# ---------------------------------------------------------------------------
# Working out the format
# ---------------------------------------------------------------------------

def _columns(line: str) -> tuple[str, dict[str, int]]:
    delimiter = max(",;\t|", key=line.count)
    row = next(csv.reader([line], delimiter=delimiter), [])
    return delimiter, {re.sub(r"[^a-z0-9]", "", c.lower()): i for i, c in reversed(list(enumerate(row)))}


def _pick(columns: dict[str, int], names: tuple[str, ...]) -> int | None:
    return next((columns[n] for n in names if n in columns), None)


def detect(path: Path) -> str:
    with open_text(path) as f:
        head = f.read(65536)
    if not head.strip():
        raise ListingError("The file is empty.")
    if head.lstrip()[0] in "{[":
        return "json"
    lines = [ln for ln in head.splitlines() if ln.strip() and not ln.startswith("#TYPE")]
    if not lines:
        raise ListingError("No files were found in that listing.")
    if sum(1 for ln in lines if _BODY_ROW.match(ln)) * 2 > len(lines):
        return "body"
    _, columns = _columns(lines[0])
    if {"entrynumber", "parentpath", "filename", "inuse"} <= columns.keys():
        missing = [c for c in _MFT_COLUMNS if c not in lines[0]]
        if missing:
            raise ListingError(f"This looks like an MFTECmd CSV but has no {', '.join(missing)} column.")
        return "mft"
    if all(c in columns for c in _CHAINSAW_COLUMNS):
        return "chainsaw"
    if len(columns) > 1 or lines[0].strip().strip('"').lower() in _PATH_COLUMNS:
        if _pick(columns, _PATH_COLUMNS) is not None or (
            _pick(columns, _FOLDER_COLUMNS) is not None and _pick(columns, _NAME_COLUMNS) is not None
        ):
            return "csv"
    if any(_DIR_HEADER.match(ln) for ln in lines):
        return "dir"
    if any(re.match(r"^Mode\s+LastWriteTime\s+Length\s+Name", ln) for ln in lines):
        raise ListingError(
            "This is PowerShell's screen output, which cuts long names short. "
            "Ask for the CSV version: see 'How to get a listing'.")
    if any(re.match(r"^[\s\u2502|]*[\u251c\u2514+\\][\u2500-]{3}", ln) for ln in lines):
        raise ListingError(
            "This is 'tree' output, which has no sizes or full paths. "
            "Use one of the commands in 'How to get a listing'.")
    with_path = sum(1 for ln in lines if "\\" in ln or "/" in ln)
    if with_path * 2 >= len(lines):
        return "text"
    raise ListingError("Could not work out the format. Expected a CSV, JSON, dir /s output or a list of paths.")


# ---------------------------------------------------------------------------
# Readers
# ---------------------------------------------------------------------------

def _read_mft(path: Path, include_deleted: bool, traces: bool = False) -> Iterator[Entry]:
    """With ``traces``, deleted files are given too, marked ``gone``, for Investigate in Trawl DFIR Kit."""
    seen: set[tuple[str, str, str, str]] = set()
    with open_text(path) as f:
        for r in csv.DictReader(f):
            gone = r["InUse"] != "True"
            if r["IsAds"] == "True" or (gone and not (include_deleted or traces)):
                continue
            folder = clean_path(r["ParentPath"])
            name = r["FileName"]
            # One record can be listed twice (long and short name rows).
            key = (r["EntryNumber"], r["SequenceNumber"], r["ParentEntryNumber"], name)
            if key in seen:
                continue
            seen.add(key)
            if r["IsDirectory"] == "True":
                if name != "." and (include_deleted or not gone):
                    yield Entry(f"{folder}\\{name}" if folder else name, "", 0, "", "")
                continue
            # MFTECmd leaves a 0x30 time empty when it is the same as the 0x10 one.
            created = r.get("Created0x10") or ""
            yield Entry(folder, name, int(r["FileSize"] or 0), r["LastModified0x10"][:19], "",
                        created[:19], (r.get("LastRecordChange0x10") or "")[:19],
                        (r.get("Created0x30") or created)[:19], gone,
                        len(created) > 20 and not created[20:].strip("0"), (r.get("LastAccess0x10") or "")[:19])


def _read_csv(path: Path, include_deleted: bool = False, traces: bool = False) -> Iterator[Entry]:
    with open_text(path) as f:
        header = f.readline()
        while header and (not header.strip() or header.startswith("#TYPE")):
            header = f.readline()
        delimiter, cols = _columns(header)
        full = _pick(cols, _PATH_COLUMNS)
        folder_col, name_col = _pick(cols, _FOLDER_COLUMNS), _pick(cols, _NAME_COLUMNS)
        size_col, date_col = _pick(cols, _SIZE_COLUMNS), _pick(cols, _DATE_COLUMNS)
        dir_col, attr_col, status_col = _pick(cols, _ISDIR_COLUMNS), cols.get("attributes"), cols.get("status")
        mode_col, deleted_col = cols.get("mode"), _pick(cols, _DELETED_COLUMNS)
        created_col, born_col = _pick(cols, _CREATED_COLUMNS), _pick(cols, _BORN_COLUMNS)
        changed_col, accessed_col = _pick(cols, _CHANGED_COLUMNS), _pick(cols, _ACCESSED_COLUMNS)

        def cell(row: list[str], i: int | None) -> str:
            return row[i] if i is not None and i < len(row) else ""

        for row in csv.reader(f, delimiter=delimiter):
            if full is not None:
                folder, name = _split(cell(row, full))
            else:
                folder, name = clean_path(cell(row, folder_col)), cell(row, name_col)
            gone = cell(row, deleted_col).lower() in ("true", "1", "yes")
            if not name or (gone and not (include_deleted or traces)):
                continue
            is_dir = cell(row, dir_col).lower() in ("true", "1", "yes")
            is_dir = is_dir or "Directory" in cell(row, attr_col) or cell(row, mode_col).startswith("d")
            if is_dir:
                if include_deleted or not gone:
                    yield Entry(f"{folder}\\{name}" if folder else name, "", 0, "", "")
            else:
                yield Entry(folder, name, _int(cell(row, size_col)), _when(cell(row, date_col)), cell(row, status_col),
                            _when(cell(row, created_col)), _when(cell(row, changed_col)),
                            _when(cell(row, born_col)), gone, False, _when(cell(row, accessed_col)))


def _read_json(path: Path) -> Iterator[Entry]:
    with open_text(path) as f:
        try:
            data = json.load(f)
        except ValueError as exc:
            raise ListingError(f"Not valid JSON: {exc}") from None
    children = data.get("children") if isinstance(data, dict) else data
    if not isinstance(children, list):
        raise ListingError("The JSON needs a 'children' list, or to be a list of files.")
    stack = [("", c) for c in reversed(children)]
    while stack:
        parent, node = stack.pop()
        if isinstance(node, str):
            node = {"path": node}
        if not isinstance(node, dict):
            raise ListingError("Every item in the JSON must be an object or a path.")
        # ConvertTo-Json from PowerShell gives FullName / Length.
        raw = str(node.get("path") or node.get("FullName") or "")
        name = str(node.get("name") or node.get("Name") or "")
        full = clean_path(raw) or (f"{parent}\\{name}" if parent else name)
        if not full:
            continue
        kids = node.get("children") or []
        if node.get("is_dir") or node.get("PSIsContainer") or kids:
            yield Entry(full, "", 0, "", "")
            stack.extend((full, c) for c in reversed(kids))
        else:
            folder, leaf = _split(full)
            yield Entry(folder, leaf, _int(str(node.get("size") or node.get("Length") or 0)),
                        str(node.get("modified") or "")[:19], str(node.get("status") or ""))


def _read_dir(path: Path) -> Iterator[Entry]:
    folder = None
    with open_text(path) as f:
        for line in f:
            line = line.rstrip("\r\n")
            head = _DIR_HEADER.match(line)
            if head:
                folder = clean_path(head.group(1))
                yield Entry(folder, "", 0, "", "")
                continue
            row = _DIR_ROW.match(line)
            if not row or folder is None:
                continue
            date, clock, size, name = row.groups()
            if size.startswith("<"):
                if size == "<DIR>" and name not in (".", ".."):
                    yield Entry(f"{folder}\\{name}", "", 0, "", "")
                continue
            # The date is kept as written: day/month order depends on the server.
            yield Entry(folder, name, int(re.sub(r"\D", "", size)), f"{date} {clock}", "")


def _unix_time(value: str) -> str:
    seconds = int(value)
    if not 0 < seconds < 253402300800:
        return ""
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def body_name(name: str, mode: str) -> str:
    """The path in a bodyfile's row. On Linux a backslash is part of a name, not a separator, so it is written %5C."""
    if mode.startswith("l"):  # a link is "name -> target", and UAC leaves a quote after the name
        name = name.split("' -> " if "' -> " in name else " -> ")[0]
    if name.startswith("/"):
        name = re.sub(r"\\(['\"\\])", r"\1", name).replace("\\", "%5C")
    return clean_path(name)


def _read_body(path: Path, include_deleted: bool = False, traces: bool = False) -> Iterator[Entry]:
    with open_text(path) as f:
        for line in f:
            row = _BODY_ROW.match(line.rstrip("\r\n"))
            if not row:
                continue
            name, mode, size, accessed, modified, changed, created = row.groups()
            if name.endswith(" ($FILE_NAME)"):
                continue  # the same file again, with its other set of times
            whole = _BODY_GONE.sub("", name)
            gone = whole != name
            full = body_name(whole, mode)
            if not full or (gone and not (include_deleted or traces)):
                continue
            if mode.startswith("d"):
                if include_deleted or not gone:
                    yield Entry(full, "", 0, "", "")
                continue
            folder, _, leaf = full.rpartition("\\")
            yield Entry(folder, leaf, int(size), _unix_time(modified), "", _unix_time(created), _unix_time(changed),
                        "", gone, False, _unix_time(accessed))


def _read_text(path: Path) -> Iterator[Entry]:
    """One path per line. A path that is the parent of another is a folder."""
    with open_text(path) as f:
        paths = [p for p in (clean_path(line.strip(" \t\r\n")) for line in f) if p]
    parents: set[str] = set()
    for p in paths:
        folder = p.rpartition("\\")[0]
        while folder and folder not in parents:
            parents.add(folder)
            folder = folder.rpartition("\\")[0]
    for p in paths:
        if p in parents:
            yield Entry(p, "", 0, "", "")
        else:
            folder, _, name = p.rpartition("\\")
            yield Entry(folder, name, 0, "", "")


def read_listing(path: Path, *, include_deleted: bool = False, traces: bool = False) -> tuple[str, Iterator[Entry]]:
    kind = detect(path)
    if kind == "mft":
        return kind, _read_mft(path, include_deleted, traces)
    if kind in ("csv", "chainsaw"):
        return kind, _read_csv(path, include_deleted, traces)
    if kind == "body":
        return kind, _read_body(path, include_deleted, traces)
    return kind, {"json": _read_json, "dir": _read_dir, "text": _read_text}[kind](path)
