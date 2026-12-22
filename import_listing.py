#!/usr/bin/env python3
"""Import a file listing from the command line. Best for large $MFT exports.

    python import_listing.py mft.csv --name "File server D"
    python import_listing.py mft.csv --name "File server D" \
        --status-csv copied.csv --status-folder "Share\\Finance=Probably copied"
"""
import argparse
import sys
from pathlib import Path

from backend import config
from backend.db import get_db, init_db
from backend.listings import import_listing, list_listings, rescan_listing
from backend.pii import seed_builtin_patterns
from backend.readers import ListingError


def main() -> int:
    ap = argparse.ArgumentParser(description="Import a file listing (MFTECmd CSV, CSV, JSON, dir /s, text).")
    ap.add_argument("source", type=Path, nargs="?", help="the listing; may be zipped")
    ap.add_argument("--name", help="name shown in the app")
    ap.add_argument("--replace", action="store_true", help="replace a listing of the same name; reviews are kept")
    ap.add_argument("--include-deleted", action="store_true", help="$MFT only: also read deleted records")
    ap.add_argument("--status-csv", type=Path, help="CSV with Path and Status columns")
    ap.add_argument("--status-folder", action="append", default=[], metavar="FOLDER=STATUS")
    ap.add_argument("--rescan", action="store_true", help="re-apply the patterns to every stored listing")
    args = ap.parse_args()

    init_db()
    conn = get_db()
    try:
        seed_builtin_patterns(conn)
        if args.rescan:
            for item in list_listings(conn):
                print(rescan_listing(conn, item["id"]))
            return 0
        if not args.source or not args.name:
            ap.error("a source file and --name are required")
        pairs = [tuple(s.rsplit("=", 1)) for s in args.status_folder]
        if any(len(p) != 2 for p in pairs):
            ap.error("--status-folder must look like FOLDER=STATUS")
        print(import_listing(conn, args.source, args.name, replace=args.replace,
                             include_deleted=args.include_deleted, status_csv=args.status_csv,
                             status_folders=pairs, progress=lambda m: print(m, flush=True)))
        print(f"Database: {config.DB_PATH}")
        return 0
    except (ListingError, OSError) as exc:
        print(f"Import failed: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
