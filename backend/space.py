"""What Trawl keeps on this computer, and clearing it.

An archive is read as it is and never unpacked to disk. What stays is the
database: a row for every file of a listing, and what was decided about it.
"""
from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from . import config, listings

# Kept by a listing's name, so that importing it again finds them. They go when it is deleted.
# Only Trawl DFIR Kit fills the last two.
DECISIONS = ("listing_ticks", "listing_reviews", "listing_checks", "listing_asides")
# The copy of an upload while it is read. The name is tempfile's, so a file somebody put in data/ is never one.
UPLOAD = re.compile(r"upload-[a-z0-9_]{8}")
uploading: set[str] = set()  # being read now


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _database() -> int:
    return sum(_size(Path(str(config.DB_PATH) + end)) for end in ("", "-wal", "-shm"))


def _left_over() -> list[Path]:
    """Uploads that were cut off, by a crash or a power cut."""
    return [p for p in config.DATA_DIR.glob("upload-*") if UPLOAD.fullmatch(p.name) and p.name not in uploading and p.is_file()]


def used(conn: sqlite3.Connection) -> dict:
    left = _left_over()
    exports = [p for end in ("*.json", "*.json.deleted") for p in config.DATA_DIR.glob(end)]
    return {
        "database": _database(), "where": str(config.DB_PATH),
        "listings": [{"id": r["id"], "name": r["name"], "files": r["file_count"], "imported_at": r["imported_at"]}
                     for r in listings.list_listings(conn)],
        "uploads": {"count": len(left), "bytes": sum(map(_size, left))},
        "exports": {"count": len(exports), "bytes": sum(map(_size, exports))},
    }


def _shrink(conn: sqlite3.Connection) -> bool:
    """Give the space of deleted rows back to the disk: SQLite keeps it for later otherwise."""
    try:
        conn.execute("PRAGMA mmap_size=0")  # Windows cannot shorten a file that is mapped
        conn.execute("PRAGMA temp_store=FILE")  # the copy VACUUM makes can be too big for memory
        conn.execute("VACUUM")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
    except sqlite3.OperationalError:  # something else is using it, or the disk is full
        return False
    pages = conn.execute("PRAGMA page_count").fetchone()[0] * conn.execute("PRAGMA page_size").fetchone()[0]
    return _database() <= pages + 65536  # and the small index beside it


def _delete(conn: sqlite3.Connection, rows: list[tuple[int, str]], everything: bool = False) -> bool:
    try:
        for listing_id, name in rows:
            listings._delete_rows(conn, listing_id)
            for table in DECISIONS:
                conn.execute(f"DELETE FROM {table} WHERE listing_name = ?", (name,))
        if everything:  # and those of listings that are already gone
            for table in DECISIONS:
                conn.execute(f"DELETE FROM {table}")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    listings._forget()
    return _shrink(conn)


def delete_listing(conn: sqlite3.Connection, listing_id: int) -> dict:
    """Delete one listing for good, with every decision made on it."""
    name = listings.get_listing(conn, listing_id)["name"]
    shrunk = _delete(conn, [(listing_id, name)])
    return {"shrunk": shrunk, **used(conn)}


def delete_uploads(conn: sqlite3.Connection) -> dict:
    for path in _left_over():
        try:
            path.unlink()
        except OSError:  # still open somewhere
            pass
    return {"shrunk": True, **used(conn)}


def delete_all(conn: sqlite3.Connection) -> dict:
    """Every listing, every decision and every cut-off upload. JSON exports and search terms stay."""
    shrunk = _delete(conn, [(r["id"], r["name"]) for r in listings.list_listings(conn)], everything=True)
    return {**delete_uploads(conn), "shrunk": shrunk}
