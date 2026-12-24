"""SQLite connection, schema, and tiny additive migration runner."""
from __future__ import annotations

import sqlite3

from . import config


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(config.DB_PATH), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=10000")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA cache_size=-8000")       # 8 MB page cache
    conn.execute("PRAGMA mmap_size=67108864")      # 64 MB memory-mapped I/O
    conn.execute("PRAGMA temp_store=MEMORY")       # temp tables in RAM
    conn.execute("PRAGMA synchronous=NORMAL")      # faster writes (safe with WAL)
    return conn


# Base schema (idempotent via IF NOT EXISTS).
BASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS exports (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    filename    TEXT    NOT NULL UNIQUE,
    company     TEXT    NOT NULL DEFAULT '',
    folder      TEXT    NOT NULL DEFAULT '',
    description TEXT    NOT NULL DEFAULT '',
    imported_at TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL,
    file_count  INTEGER NOT NULL DEFAULT 0,
    dir_count   INTEGER NOT NULL DEFAULT 0,
    total_size  INTEGER NOT NULL DEFAULT 0,
    pii_score   INTEGER NOT NULL DEFAULT 0,
    pii_band    TEXT    NOT NULL DEFAULT 'Low',
    raw_json    TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    export_id INTEGER NOT NULL REFERENCES exports(id) ON DELETE CASCADE,
    name      TEXT    NOT NULL DEFAULT '',
    path      TEXT    NOT NULL DEFAULT '',
    is_dir    INTEGER NOT NULL DEFAULT 0,
    size      INTEGER NOT NULL DEFAULT 0,
    parent_id INTEGER REFERENCES nodes(id) ON DELETE CASCADE,
    depth     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS pii_signals (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    export_id     INTEGER NOT NULL REFERENCES exports(id) ON DELETE CASCADE,
    node_id       INTEGER REFERENCES nodes(id) ON DELETE CASCADE,
    pattern_label TEXT NOT NULL,
    category      TEXT NOT NULL,
    severity      TEXT NOT NULL,
    score         INTEGER NOT NULL DEFAULT 0,
    location      TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_nodes_export ON nodes(export_id);
CREATE INDEX IF NOT EXISTS idx_nodes_parent ON nodes(parent_id);
CREATE INDEX IF NOT EXISTS idx_nodes_export_parent ON nodes(export_id, parent_id);
CREATE INDEX IF NOT EXISTS idx_nodes_export_isdir ON nodes(export_id, is_dir);
CREATE INDEX IF NOT EXISTS idx_pii_export ON pii_signals(export_id);
CREATE INDEX IF NOT EXISTS idx_nodes_path ON nodes(path);

CREATE TABLE IF NOT EXISTS schema_migrations (
    id         INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);
"""


def _column_exists(conn: sqlite3.Connection, table: str, column: str) -> bool:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return any(r["name"] == column for r in rows)


def _applied(conn: sqlite3.Connection, mig_id: int) -> bool:
    row = conn.execute(
        "SELECT 1 FROM schema_migrations WHERE id = ?", (mig_id,)
    ).fetchone()
    return row is not None


def _mark_applied(conn: sqlite3.Connection, mig_id: int) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO schema_migrations (id, applied_at) "
        "VALUES (?, datetime('now'))",
        (mig_id,),
    )


def _migrate(conn: sqlite3.Connection) -> None:
    """Apply additive migrations. Each migration is id-tracked and idempotent."""

    # 001: add source_sha256 + source_mtime columns for startup-skip logic.
    if not _applied(conn, 1):
        if not _column_exists(conn, "exports", "source_sha256"):
            conn.execute(
                "ALTER TABLE exports ADD COLUMN source_sha256 TEXT NOT NULL DEFAULT ''"
            )
        if not _column_exists(conn, "exports", "source_mtime"):
            conn.execute(
                "ALTER TABLE exports ADD COLUMN source_mtime REAL NOT NULL DEFAULT 0"
            )
        _mark_applied(conn, 1)

    # 002: pii_patterns table for editable pattern CRUD.
    if not _applied(conn, 2):
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS pii_patterns (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                label      TEXT NOT NULL,
                category   TEXT NOT NULL,
                severity   TEXT NOT NULL,
                score      INTEGER NOT NULL DEFAULT 0,
                keywords   TEXT NOT NULL,
                enabled    INTEGER NOT NULL DEFAULT 1,
                is_builtin INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pii_patterns_enabled
                ON pii_patterns(enabled);
            """
        )
        _mark_applied(conn, 2)

    # 003: soft delete for exports — adds deleted_at timestamp + index.
    if not _applied(conn, 3):
        if not _column_exists(conn, "exports", "deleted_at"):
            conn.execute(
                "ALTER TABLE exports ADD COLUMN deleted_at TEXT NOT NULL DEFAULT ''"
            )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_exports_deleted_at ON exports(deleted_at)"
        )
        _mark_applied(conn, 3)

    # 004: whole-drive listings ($MFT or CSV). One row per file, no JSON blob.
    # Folders are numbered depth first, so a folder and everything below it is
    # the range seq..end_seq.
    if not _applied(conn, 4):
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS listings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                source_file TEXT NOT NULL,
                source_sha256 TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                scanned_at TEXT NOT NULL DEFAULT '',
                file_count INTEGER NOT NULL DEFAULT 0,
                folder_count INTEGER NOT NULL DEFAULT 0,
                total_size INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS listing_folders (
                listing_id INTEGER NOT NULL REFERENCES listings(id) ON DELETE CASCADE,
                seq INTEGER NOT NULL,
                end_seq INTEGER NOT NULL,
                parent_seq INTEGER,
                name TEXT NOT NULL,
                path TEXT NOT NULL,
                ticked INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (listing_id, seq)
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS idx_lfolders_parent
                ON listing_folders(listing_id, parent_seq);
            CREATE INDEX IF NOT EXISTS idx_lfolders_path
                ON listing_folders(listing_id, path);
            CREATE TABLE IF NOT EXISTS listing_files (
                id INTEGER PRIMARY KEY,
                listing_id INTEGER NOT NULL REFERENCES listings(id) ON DELETE CASCADE,
                folder_seq INTEGER NOT NULL,
                name TEXT NOT NULL,
                ext TEXT NOT NULL,
                size INTEGER NOT NULL,
                modified TEXT NOT NULL,
                status INTEGER NOT NULL DEFAULT 0,
                severity INTEGER NOT NULL DEFAULT 0,
                rule TEXT NOT NULL DEFAULT '',
                category TEXT NOT NULL DEFAULT '',
                evidence TEXT NOT NULL DEFAULT '',
                term TEXT NOT NULL DEFAULT '',
                also TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_lfiles_folder
                ON listing_files(listing_id, folder_seq);
            CREATE INDEX IF NOT EXISTS idx_lfiles_rule
                ON listing_files(listing_id, rule, status);
            -- Counts for the files directly inside each folder. Every total in
            -- the app is a sum over these, so ticking folders stays quick.
            CREATE TABLE IF NOT EXISTS listing_cells (
                listing_id INTEGER NOT NULL REFERENCES listings(id) ON DELETE CASCADE,
                folder_seq INTEGER NOT NULL,
                status INTEGER NOT NULL,
                severity INTEGER NOT NULL,
                rule TEXT NOT NULL,
                evidence TEXT NOT NULL,
                category TEXT NOT NULL,
                files INTEGER NOT NULL,
                bytes INTEGER NOT NULL,
                PRIMARY KEY (listing_id, folder_seq, status, severity, rule, evidence)
            ) WITHOUT ROWID;
            -- Ticked and unticked folders. A folder follows the closest one
            -- above it that is listed here. No rows means everything is ticked.
            CREATE TABLE IF NOT EXISTS listing_ticks (
                listing_name TEXT NOT NULL,
                path TEXT NOT NULL,
                ticked INTEGER NOT NULL,
                PRIMARY KEY (listing_name, path)
            ) WITHOUT ROWID;
            -- Decisions are kept by path and never overwritten: the newest row
            -- wins and the older rows are the audit trail.
            CREATE TABLE IF NOT EXISTS listing_reviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                listing_name TEXT NOT NULL,
                path TEXT NOT NULL,
                decision TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                reviewer TEXT NOT NULL,
                reviewed_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_lreviews
                ON listing_reviews(listing_name, path, id);
            """
        )
        _mark_applied(conn, 4)

    # 005 is the one-off UK pattern top-up in pii.seed_builtin_patterns.

    # 006: a country for each rule ("" is general English, always on) and a
    # small key/value table for the chosen countries and the scoring weights.
    if not _applied(conn, 6):
        if not _column_exists(conn, "pii_patterns", "region"):
            conn.execute("ALTER TABLE pii_patterns ADD COLUMN region TEXT NOT NULL DEFAULT ''")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID"
        )
        _mark_applied(conn, 6)

    # 007 is the one-off country pack top-up in pii.seed_builtin_patterns.

    # 008, 010 and 011 are for Investigate, which only Trawl DFIR Kit has. Trawl PII Check makes the same tables,
    # so a database opens in either.

    # 008: Investigate. What the artefact rules found at import, a summary of
    # that import, and the artefacts a reviewer has marked as checked. Checks
    # are kept by listing name, like ticks, so they outlive a fresh import.
    if not _applied(conn, 8):
        # Last opened, for every file, so files opened in a chosen period can be found.
        if not _column_exists(conn, "listing_files", "accessed"):
            conn.execute("ALTER TABLE listing_files ADD COLUMN accessed TEXT NOT NULL DEFAULT ''")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS listing_findings (
                id INTEGER PRIMARY KEY,
                listing_id INTEGER NOT NULL REFERENCES listings(id) ON DELETE CASCADE,
                rule TEXT NOT NULL,
                folder TEXT NOT NULL,
                name TEXT NOT NULL,
                size INTEGER NOT NULL,
                created TEXT NOT NULL DEFAULT '',
                modified TEXT NOT NULL DEFAULT '',
                changed TEXT NOT NULL DEFAULT '',
                born TEXT NOT NULL DEFAULT '',
                accessed TEXT NOT NULL DEFAULT '',
                gone INTEGER NOT NULL DEFAULT 0,
                flags TEXT NOT NULL DEFAULT '',
                at TEXT NOT NULL DEFAULT '',
                files INTEGER NOT NULL DEFAULT 1,
                first TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_lfindings ON listing_findings(listing_id);
            CREATE TABLE IF NOT EXISTS listing_forensics (
                listing_id INTEGER PRIMARY KEY REFERENCES listings(id) ON DELETE CASCADE,
                data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS listing_checks (
                listing_name TEXT NOT NULL,
                rule TEXT NOT NULL,
                checked_at TEXT NOT NULL,
                PRIMARY KEY (listing_name, rule)
            ) WITHOUT ROWID;
            """
        )
        _mark_applied(conn, 8)

    # 009: how sure each match is (backend/confidence.py). listing_cells is
    # totals worked out from listing_files, and the confidence has to be part
    # of its key, so it is made again and filled from the files. Nothing is
    # lost. A listing from before has no confidence until its search terms are
    # applied again.
    if not _applied(conn, 9):
        for column in ("confidence", "why"):
            if not _column_exists(conn, "listing_files", column):
                conn.execute(f"ALTER TABLE listing_files ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0")
        if not _column_exists(conn, "listing_cells", "confidence"):
            conn.executescript(
                """
                DROP TABLE listing_cells;
                CREATE TABLE listing_cells (
                    listing_id INTEGER NOT NULL REFERENCES listings(id) ON DELETE CASCADE,
                    folder_seq INTEGER NOT NULL,
                    status INTEGER NOT NULL,
                    severity INTEGER NOT NULL,
                    rule TEXT NOT NULL,
                    evidence TEXT NOT NULL,
                    category TEXT NOT NULL,
                    files INTEGER NOT NULL,
                    bytes INTEGER NOT NULL,
                    confidence INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (listing_id, folder_seq, status, severity, rule, evidence, confidence)
                ) WITHOUT ROWID;
                INSERT INTO listing_cells (listing_id, folder_seq, status, severity, rule, evidence, category, files, bytes, confidence)
                SELECT listing_id, folder_seq, status, severity, rule, evidence, category, COUNT(*), SUM(size), confidence
                FROM listing_files GROUP BY 1, 2, 3, 4, 5, 6, 10;
                """
            )
        _mark_applied(conn, 9)

    # 010: findings a reviewer has set aside as not relevant, kept by the
    # listing's name as listing_checks is. ``finding`` is listings._finding_key.
    if not _applied(conn, 10):
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS listing_asides (
                listing_name TEXT NOT NULL,
                finding INTEGER NOT NULL,
                why TEXT NOT NULL DEFAULT '',
                set_at TEXT NOT NULL,
                PRIMARY KEY (listing_name, finding)
            ) WITHOUT ROWID
            """
        )
        _mark_applied(conn, 10)

    # 011: the same table also keeps the findings marked relevant, and ``why``
    # is then the note on one. A finding has one mark or none.
    if not _applied(conn, 11):
        conn.execute("ALTER TABLE listing_asides ADD COLUMN relevant INTEGER NOT NULL DEFAULT 0")
        _mark_applied(conn, 11)

    conn.commit()


def init_db() -> None:
    config.DB_DIR.mkdir(parents=True, exist_ok=True)
    conn = get_db()
    try:
        conn.executescript(BASE_SCHEMA)
        conn.commit()
        _migrate(conn)
    finally:
        conn.close()
