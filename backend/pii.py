"""PII pattern engine.

Patterns live in the ``pii_patterns`` table and can be edited via the Settings
UI. On first boot, the table is seeded from ``BUILTIN_PATTERNS`` below. A small
in-process cache holds the enabled patterns and invalidates itself when a
pattern is created/updated/deleted.
"""
from __future__ import annotations

import json
import math
import re
import sqlite3
import time
import threading
import unicodedata

from . import regions


# ---------------------------------------------------------------------------
# Builtin defaults (seeded into DB on first run, also used by "Reset").
# ---------------------------------------------------------------------------

CORE_PATTERNS: list[dict] = [
    # Legal agreements
    {"label": "Contract or agreement", "category": "Legal agreements", "severity": "high", "score": 35,
     "keywords": ["contract", "agreement", "msa", "sow", "statement of work", "order form", "master service"]},
    {"label": "NDA / confidentiality", "category": "Legal agreements", "severity": "high", "score": 42,
     "keywords": ["nda", "non-disclosure", "non disclosure", "confidentiality agreement", "mutual nda"]},
    {"label": "Terms of service / policy", "category": "Legal agreements", "severity": "medium", "score": 18,
     "keywords": ["terms of service", "tos", "privacy policy", "acceptable use", "eula", "license agreement"]},

    # Government ID
    {"label": "Passport or travel identity", "category": "Government ID", "severity": "high", "score": 40,
     "keywords": ["passport", "travel document", "resident permit", "visa application", "work visa", "immigration"]},
    {"label": "Driver license records", "category": "Government ID", "severity": "high", "score": 38,
     "keywords": ["driver license", "drivers license", "driving licence", "vehicle registration"]},
    {"label": "National ID / SSN", "category": "Government ID", "severity": "high", "score": 44,
     "keywords": ["social security", "national id", "tax id", "tin number"]},
    {"label": "Birth certificate", "category": "Government ID", "severity": "high", "score": 40,
     "keywords": ["birth certificate", "birth record", "certificate of birth"]},

    # Personal identifiers
    {"label": "Date of birth records", "category": "Personal identifiers", "severity": "high", "score": 30,
     "keywords": ["date of birth", "dob", "birthdate", "birth date"]},
    {"label": "Biometric data", "category": "Personal identifiers", "severity": "high", "score": 45,
     "keywords": ["biometric", "fingerprint", "retina", "facial recognition", "face scan", "voice print"]},
    {"label": "Photo identification", "category": "Personal identifiers", "severity": "medium", "score": 24,
     "keywords": ["photo id", "headshot", "id photo", "badge photo", "mugshot"]},

    # Contact info
    {"label": "Contact / address records", "category": "Contact information", "severity": "medium", "score": 20,
     "keywords": ["address book", "contact list", "phone directory", "mailing list", "emergency contact", "home address"]},
    {"label": "Email lists", "category": "Contact information", "severity": "medium", "score": 18,
     "keywords": ["email list", "email directory", "distribution list", "mailing list", "subscriber"]},

    # Tax & payroll
    {"label": "Tax forms and identifiers", "category": "Tax & payroll", "severity": "high", "score": 36,
     "keywords": ["tax return", "tax form"]},
    {"label": "Payroll / compensation records", "category": "Tax & payroll", "severity": "medium", "score": 24,
     "keywords": ["compensation", "direct deposit", "overtime"]},

    # Financial accounts
    {"label": "Banking / payment instructions", "category": "Financial accounts", "severity": "high", "score": 34,
     "keywords": ["iban", "swift code", "wire transfer", "payment instruction", "bank account detail"]},
    {"label": "Credit card data", "category": "Financial accounts", "severity": "high", "score": 42,
     "keywords": ["card number", "cvv", "cardholder", "pci"]},
    {"label": "Invoice / billing records", "category": "Financial accounts", "severity": "low", "score": 16,
     "keywords": ["invoice", "billing", "purchase order", "receipt", "accounts payable", "accounts receivable"]},
    {"label": "Expense / reimbursement", "category": "Financial accounts", "severity": "low", "score": 12,
     "keywords": ["expense report", "reimbursement", "travel expense", "per diem"]},
    {"label": "Equity / stock grants", "category": "Financial accounts", "severity": "medium", "score": 22,
     "keywords": ["stock grant", "equity grant", "share scheme", "rsu", "stock option", "vesting", "espp", "cap table"]},

    # Health data
    {"label": "Medical / health records", "category": "Health data", "severity": "high", "score": 32,
     "keywords": ["medical", "health record", "patient", "diagnosis", "prescription"]},
    {"label": "Insurance claims", "category": "Health data", "severity": "high", "score": 28,
     "keywords": ["insurance claim", "health insurance", "dental", "vision insurance", "benefits enrollment"]},

    # Employment / HR
    {"label": "Performance reviews", "category": "Employment records", "severity": "medium", "score": 20,
     "keywords": ["performance review", "annual review", "evaluation", "appraisal", "feedback", "pip", "performance improvement"]},
    {"label": "Termination / disciplinary", "category": "Employment records", "severity": "high", "score": 30,
     "keywords": ["termination letter", "termination of employment", "disciplinary", "separation agreement", "severance", "exit interview", "dismissal"]},
    {"label": "Offer letters / employment", "category": "Employment records", "severity": "medium", "score": 22,
     "keywords": ["offer letter", "employment agreement", "hire letter", "onboarding", "work authorization"]},
    {"label": "Background checks", "category": "Sensitive personnel", "severity": "medium", "score": 26,
     "keywords": ["background check", "criminal record", "fingerprint", "screening", "drug test", "reference check"]},

    # Education
    {"label": "Education / student records", "category": "Education records", "severity": "medium", "score": 20,
     "keywords": ["transcript", "student record", "diploma", "enrollment", "academic record", "gpa"]},

    # IT / Security
    {"label": "Credentials / secret tokens", "category": "Credentials & secrets", "severity": "high", "score": 36,
     "keywords": ["api key", "api_key", "secret", "token", "passwd", "password", "private key", "ssh key", "credential"]},
    {"label": "Certificates / keystores", "category": "Credentials & secrets", "severity": "medium", "score": 24,
     "keywords": ["ssl certificate", "client certificate", "keystore", "truststore", "pem", "pfx", "p12", "ssl cert"]},
    {"label": "Audit / access logs", "category": "IT security", "severity": "medium", "score": 18,
     "keywords": ["audit log", "access log", "auth log", "login history", "access control list", "permissions report"]},
]


# UK terms. Kept as a separate list so databases seeded before these existed
# can be topped up once without touching patterns the user has edited.
UK_PATTERNS: list[dict] = [
    {"label": "UK payroll forms", "category": "Tax & payroll", "severity": "high", "score": 40,
     "keywords": ["p45", "p46", "p60", "p11d", "p11", "p32", "starter checklist"]},
    {"label": "PAYE / HMRC records", "category": "Tax & payroll", "severity": "medium", "score": 28,
     "keywords": ["paye", "hmrc", "tax code", "utr", "self assessment", "student loan"]},
    {"label": "Pay, salaries and timesheets", "category": "Tax & payroll", "severity": "high", "score": 34,
     "keywords": ["payslip", "pay slip", "payroll", "salary", "salaries", "wage", "pay review", "pay rise",
                  "holiday pay", "timesheet", "time sheet"]},
    {"label": "Commission and bonus", "category": "Tax & payroll", "severity": "medium", "score": 25,
     "keywords": ["commission", "bonus", "bonuses", "pay plan", "payplan",
                  "-bonus credit", "-bonus debit", "-bonus rec", "-bonus reconciliation", "-bonus estimate"]},
    {"label": "Pensions", "category": "Tax & payroll", "severity": "high", "score": 32,
     "keywords": ["pension", "auto enrolment", "automatic enrolment"]},
    {"label": "National Insurance", "category": "Government ID", "severity": "high", "score": 44,
     "keywords": ["national insurance", "ni number", "nino"]},
    {"label": "UK driving licence", "category": "Government ID", "severity": "high", "score": 38,
     "keywords": ["driving licence", "driver licence", "drivers licence", "licence check", "dvla licence"]},
    {"label": "Right to work / DBS", "category": "Government ID", "severity": "high", "score": 40,
     "keywords": ["right to work", "dbs check", "dbs certificate", "crb check", "share code", "biometric residence",
                  "proof of identity", "proof of id", "photo id", "proof of address"]},
    {"label": "Sickness and absence", "category": "Health data", "severity": "high", "score": 42,
     "keywords": ["sick", "sickness", "ssp", "smp", "sick note", "sicknote", "fit note", "fitnote", "occupational health",
                  "maternity", "paternity", "absence", "return to work"]},
    {"label": "Accidents and injuries", "category": "Health data", "severity": "high", "score": 38,
     "keywords": ["accident", "riddor", "personal injury"]},
    {"label": "Disability and NHS", "category": "Health data", "severity": "high", "score": 40,
     "keywords": ["nhs", "disability", "blue badge", "reasonable adjustment", "gp letter"]},
    {"label": "Motability scheme", "category": "Health data", "severity": "medium", "score": 27,
     "keywords": ["motability"]},
    {"label": "Special category data", "category": "Personal identifiers", "severity": "high", "score": 42,
     "keywords": ["ethnicity", "ethnic origin", "religion", "trade union", "equal opportunities",
                  "sexual orientation", "safeguarding"]},
    {"label": "Grievance, disciplinary, redundancy", "category": "Employment records", "severity": "high", "score": 43,
     "keywords": ["grievance", "disciplinary", "redundancy", "redundancies", "tupe", "settlement agreement",
                  "employment tribunal", "tribunal", "acas", "dismissal", "whistleblowing"]},
    {"label": "HR and staff files", "category": "Employment records", "severity": "high", "score": 36,
     "keywords": ["human resources", "hr", "personnel", "current employees", "past employees", "employee file",
                  "staff file", "staff list", "leavers", "new starter", "curriculum vitae", "cv", "cvs",
                  "-cv joint", "-cv boot", "-12 hr", "-24 hr", "-48 hr", "-72 hr",
                  "contract of employment", "next of kin", "job application", "interview notes", "probation"]},
    {"label": "General staff records", "category": "Employment records", "severity": "medium", "score": 21,
     "keywords": ["staff", "employee", "mileage"]},
    {"label": "Holiday and leave", "category": "Employment records", "severity": "medium", "score": 20,
     "keywords": ["holiday", "annual leave"]},
    {"label": "Vehicle keeper records", "category": "Customer records", "severity": "medium", "score": 26,
     "keywords": ["v5", "v5c", "log book", "logbook", "registered keeper", "sorn",
                  "-accts v5", "-accounts v5", "-budget v5", "-forecast v5", "-draft v5"]},
    {"label": "Customers and debtors", "category": "Customer records", "severity": "medium", "score": 26,
     "keywords": ["customer", "debtor", "aged debt", "sales ledger", "deposit", "refund",
                  "part exchange", "finance settlement", "settlement letter", "settlement figure"]},
    {"label": "Customer finance and credit checks", "category": "Customer records", "severity": "high", "score": 36,
     "keywords": ["finance agreement", "hire purchase", "pcp", "credit application", "credit check",
                  "credit search", "experian", "equifax", "proof of income"]},
    {"label": "Bank and card records", "category": "Financial accounts", "severity": "medium", "score": 24,
     "keywords": ["bank", "banking", "cheque", "sort code", "chaps", "direct debit", "standing order", "barclaycard",
                  "loan", "bank detail", "bank mandate"]},
    {"label": "Card payments and receipts", "category": "Financial accounts", "severity": "medium", "score": 22,
     "keywords": ["credit card", "debit card", "-company credit card", "-company debit card",
                  "-virtual credit card"]},
    {"label": "Company card spending", "category": "Business records", "severity": "low", "score": 17,
     "keywords": ["company credit card", "company debit card", "virtual credit card", "corporate card",
                  "purchasing card"]},
    {"label": "Life event and legal status", "category": "Government ID", "severity": "high", "score": 40,
     "keywords": ["marriage certificate", "death certificate", "deed poll", "probate", "power of attorney"]},
    {"label": "Accounting system data", "category": "Financial accounts", "severity": "medium", "score": 22,
     "keywords": ["sage", "quickbooks", "xero"]},
    {"label": "Debt recovery and court", "category": "Legal agreements", "severity": "high", "score": 32,
     "keywords": ["ccj", "county court", "court order", "bailiff", "attachment of earnings", "litigation",
                  "solicitor", "small claim"]},
    {"label": "Data protection requests", "category": "Personal identifiers", "severity": "high", "score": 34,
     "keywords": ["subject access", "dsar", "gdpr request", "data breach"]},
    {"label": "Recordings and CCTV", "category": "Personal identifiers", "severity": "medium", "score": 26,
     "keywords": ["cctv footage", "cctv recording", "call recording", "hr recording", "voicemail"]},
    {"label": "Supplier and ledger records", "category": "Business records", "severity": "low", "score": 10,
     "keywords": ["supplier", "purchase ledger", "nominal ledger", "remittance", "statement", "credit note",
                  "self billed", "self billing", "inv", "invs", "bacs", "proforma", "vat return", "bonus credit note", "bonus rec", "bonus reconciliation",
                  "utility bill"]},
]

# Terms the core list held before country packs existed. They are now in the
# United States pack (or, for "sin number" and "national insurance", the Canada
# pack and the UK list). Used once, to trim core rules nobody has edited.
_MOVED_FROM_CORE: dict[str, list[str]] = {
    "Driver license records": ["dmv"],
    "National ID / SSN": ["ssn", "national insurance", "sin number", "ein number"],
    "Tax forms and identifiers": ["w-2", "w2", "w-9", "w9", "1099", "irs"],
    "Banking / payment instructions": ["routing number", "ach payment"],
    "Medical / health records": ["phi", "hipaa"],
    "Insurance claims": ["cobra election"],
    "Offer letters / employment": ["i-9", "e-verify"],
    "Education / student records": ["ferpa"],
}


def _in_region(patterns: list[dict], region: str) -> list[dict]:
    return [{**p, "region": region} for p in patterns]


# A keyword that starts with "-" is an exception: "-bonus credit" stops the
# rule matching any name that contains "bonus credit".
#
# Every rule carries a region: "" is general English and always on, anything
# else is a country code from regions.REGIONS that Settings switches on or off.
BUILTIN_PATTERNS: list[dict] = (
    _in_region(CORE_PATTERNS, "")
    + [{**p, "region": "GB" if p["label"] in regions.UK_ONLY_LABELS else ""} for p in UK_PATTERNS]
    + [p for code, pack in regions.PACKS.items() for p in _in_region(pack, code)]
)


def default_patterns() -> list[dict]:
    """The builtin rules a new install matches with: general plus the default countries."""
    return [p for p in BUILTIN_PATTERNS if not p["region"] or p["region"] in regions.DEFAULT_REGIONS]


# File extensions relevant for PII scanning (business/document files).
# Source code, config, and dev artifacts are excluded.
PII_RELEVANT_EXTENSIONS = {
    # Documents
    "pdf", "doc", "docx", "txt", "rtf", "odt", "pages", "wpd",
    # Presentations
    "ppt", "pptx", "odp", "key",
    # Spreadsheets
    "xls", "xlsx", "xlsm", "xlsb", "xlt", "xltx", "csv", "ods", "numbers", "tsv",
    # Print output, forms, web pages and drawings saved by office systems
    "docm", "dot", "dotx", "prn", "pub", "one", "vsd", "vsdx", "htm", "html", "mht", "xps", "oft", "vcf", "ics",
    # Images
    "jpg", "jpeg", "png", "gif", "bmp", "tiff", "tif", "svg", "webp", "heic", "raw", "ico",
    # Archives
    "zip", "rar", "7z", "tar", "gz", "bz2",
    # Email
    "eml", "msg", "pst", "mbox", "ost",
    # Database files
    "mdb", "accdb", "sql", "db", "sqlite", "dbf", "bak", "mdf", "dta", "qbw",
    # Media
    "mp3", "mp4", "avi", "mov", "wav", "wmv", "flv", "mkv", "m4a", "aac", "wma", "amr",
}


# The same extensions in the groups the file browser's "File type" filter
# offers: key -> (label, extensions). Anything else is "other".
FILE_KINDS: dict[str, tuple[str, frozenset[str]]] = {
    "documents": ("Documents and slides", frozenset(
        "pdf doc docx docm dot dotx txt rtf odt pages wpd prn pub one vsd vsdx htm html mht xps "
        "ppt pptx odp key".split())),
    "spreadsheets": ("Spreadsheets", frozenset("xls xlsx xlsm xlsb xlt xltx csv ods numbers tsv".split())),
    "email": ("Email and contacts", frozenset("eml msg pst mbox ost oft vcf ics".split())),
    "images": ("Pictures and scans", frozenset(
        "jpg jpeg png gif bmp tiff tif svg webp heic raw ico".split())),
    "archives": ("Zip and archives", frozenset("zip rar 7z tar gz bz2".split())),
    "databases": ("Databases and backups", frozenset("mdb accdb sql db sqlite dbf bak mdf dta qbw".split())),
    "media": ("Audio and video", frozenset(
        "mp3 mp4 avi mov wav wmv flv mkv m4a aac wma amr".split())),
}
OTHER_FILE_KIND = ("other", "Everything else")


ALLOWED_SEVERITIES = ("high", "medium", "low")


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------

# Rows in schema_migrations; see backend/db.py.
_UK_SEED_MIGRATION = 5
_REGION_SEED_MIGRATION = 7


def _insert_patterns(conn: sqlite3.Connection, patterns: list[dict]) -> None:
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    conn.executemany(
        """INSERT INTO pii_patterns
           (label, category, severity, score, keywords, region, enabled, is_builtin, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?)""",
        [(p["label"], p["category"], p["severity"], p["score"], json.dumps(p["keywords"]),
          p.get("region", ""), now)
         for p in patterns],
    )


def _seeded(conn: sqlite3.Connection, migration: int) -> bool:
    return bool(conn.execute("SELECT 1 FROM schema_migrations WHERE id = ?", (migration,)).fetchone())


def _add_uk_terms(conn: sqlite3.Connection) -> None:
    # Bring core rules up to date too, but only those never edited: seeded
    # rows share one timestamp, and any edit or toggle gives a row its own.
    seeded = conn.execute(
        """SELECT updated_at FROM pii_patterns WHERE is_builtin = 1
           GROUP BY updated_at HAVING COUNT(*) > 1 ORDER BY COUNT(*) DESC, updated_at LIMIT 1"""
    ).fetchone()
    if seeded:
        conn.executemany(
            """UPDATE pii_patterns SET severity = ?, score = ?, keywords = ?
               WHERE label = ? AND is_builtin = 1 AND updated_at = ?""",
            [(p["severity"], p["score"], json.dumps(p["keywords"]), p["label"], seeded[0])
             for p in CORE_PATTERNS],
        )
    have = {r[0] for r in conn.execute("SELECT label FROM pii_patterns")}
    _insert_patterns(conn, [p for p in UK_PATTERNS if p["label"] not in have])


def _add_country_packs(conn: sqlite3.Connection) -> None:
    """Give an older database its regions without touching rules the user edited."""
    conn.executemany(
        "UPDATE pii_patterns SET region = 'GB' WHERE label = ? AND is_builtin = 1 AND region = ''",
        [(label,) for label in sorted(regions.UK_ONLY_LABELS)],
    )
    # US terms leave a core rule only if it still holds exactly what was seeded.
    core = {p["label"]: p["keywords"] for p in CORE_PATTERNS}
    for label, moved in _MOVED_FROM_CORE.items():
        rows = conn.execute(
            "SELECT id, keywords FROM pii_patterns WHERE label = ? AND is_builtin = 1", (label,)
        ).fetchall()
        for row_id, raw in rows:
            try:
                have = json.loads(raw)
            except (ValueError, TypeError):
                continue
            if isinstance(have, list) and all(isinstance(k, str) for k in have) \
                    and set(have) == set(core[label]) | set(moved):
                conn.execute("UPDATE pii_patterns SET keywords = ? WHERE id = ?",
                             (json.dumps(core[label]), row_id))
    labels = {r[0] for r in conn.execute("SELECT label FROM pii_patterns")}
    _insert_patterns(conn, [p for p in BUILTIN_PATTERNS if p["region"] and p["label"] not in labels])


def seed_builtin_patterns(conn: sqlite3.Connection) -> None:
    """Seed an empty table, or top up an older database once per change."""
    count = conn.execute("SELECT COUNT(*) FROM pii_patterns").fetchone()[0]
    if count == 0:
        _insert_patterns(conn, BUILTIN_PATTERNS)
    else:
        if not _seeded(conn, _UK_SEED_MIGRATION):
            _add_uk_terms(conn)
        if not _seeded(conn, _REGION_SEED_MIGRATION):
            _add_country_packs(conn)
    conn.executemany(
        "INSERT OR IGNORE INTO schema_migrations (id, applied_at) VALUES (?, datetime('now'))",
        [(_UK_SEED_MIGRATION,), (_REGION_SEED_MIGRATION,)],
    )
    conn.commit()
    invalidate_cache()


def reset_to_builtins(conn: sqlite3.Connection) -> None:
    """Wipe pii_patterns and reseed from BUILTIN_PATTERNS. Chosen countries are kept."""
    conn.execute("DELETE FROM pii_patterns")
    conn.commit()
    seed_builtin_patterns(conn)
    invalidate_cache()


# ---------------------------------------------------------------------------
# Settings: which countries are on, and the weights behind the score
# ---------------------------------------------------------------------------

# score = intensity * (rule scores / files) + breadth * categories
#         + min(density_cap, density * matches / files), capped at 100.
DEFAULT_SCORING: dict[str, float] = {
    "intensity": 8,
    "breadth": 4,
    "density": 40,
    "density_cap": 20,
    "high_band": 70,
    "medium_band": 35,
}
_SCORING_LIMITS = {
    "intensity": (0, 100), "breadth": (0, 50), "density": (0, 200), "density_cap": (0, 100),
    "high_band": (1, 100), "medium_band": (0, 99),
}


def get_setting(conn: sqlite3.Connection, key: str) -> object:
    row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
    if not row:
        return None
    try:
        return json.loads(row[0])
    except (ValueError, TypeError):
        return None


def save_setting(conn: sqlite3.Connection, key: str, value: object) -> None:
    conn.execute(
        """INSERT INTO app_settings (key, value) VALUES (?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value""",
        (key, json.dumps(value)),
    )
    conn.commit()


def get_regions(conn: sqlite3.Connection) -> list[str]:
    """Country codes whose rules take part in matching."""
    saved = get_setting(conn, "regions")
    return regions.clean_codes(saved if isinstance(saved, list) else regions.DEFAULT_REGIONS)


def set_regions(conn: sqlite3.Connection, codes: object) -> list[str]:
    clean = regions.clean_codes(codes)
    save_setting(conn, "regions", clean)
    invalidate_cache()
    return clean


def list_regions(conn: sqlite3.Connection) -> list[dict]:
    """Every country with whether it is on and how many rules it has."""
    on = set(get_regions(conn))
    counts = {r[0]: r[1] for r in conn.execute("SELECT region, COUNT(*) FROM pii_patterns GROUP BY region")}
    return [{"code": code, "name": name, "continent": continent, "enabled": code in on,
             "patterns": counts.get(code, 0)} for code, name, continent in regions.REGIONS]


def validate_scoring(data: object) -> tuple[dict | None, str | None]:
    if not isinstance(data, dict):
        return None, "scoring must be an object"
    out: dict[str, float] = {}
    for key, default in DEFAULT_SCORING.items():
        value = data.get(key, default)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
            return None, f"{key} must be a number"
        low, high = _SCORING_LIMITS[key]
        if not low <= value <= high:
            return None, f"{key} must be between {low} and {high}"
        out[key] = value
    if out["medium_band"] >= out["high_band"]:
        return None, "medium_band must be lower than high_band"
    return out, None


def get_scoring(conn: sqlite3.Connection) -> dict:
    """The weights in use: the saved ones if they are still valid, else the defaults."""
    clean, _ = validate_scoring(get_setting(conn, "scoring"))
    return clean or dict(DEFAULT_SCORING)


def set_scoring(conn: sqlite3.Connection, scoring: dict) -> None:
    save_setting(conn, "scoring", scoring)


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------

_cache_lock = threading.Lock()
_cached_patterns: list[dict] | None = None


def invalidate_cache() -> None:
    global _cached_patterns
    with _cache_lock:
        _cached_patterns = None


def _keywords(raw: object) -> list:
    try:
        keywords = json.loads(raw)  # type: ignore[arg-type]
    except (ValueError, TypeError):
        return []
    return keywords if isinstance(keywords, list) else []


def load_patterns(conn: sqlite3.Connection) -> list[dict]:
    """Load the rules that are enabled and whose country is on. Cached in-process."""
    global _cached_patterns
    with _cache_lock:
        if _cached_patterns is not None:
            return _cached_patterns

        on = get_regions(conn)
        rows = conn.execute(
            f"""SELECT id, label, category, severity, score, keywords, region, enabled, is_builtin
                FROM pii_patterns
                WHERE enabled = 1 AND (region = '' OR region IN ({','.join('?' * len(on)) or "''"}))""",
            on,
        ).fetchall()

        _cached_patterns = [{
            "id": r["id"],
            "label": r["label"],
            "category": r["category"],
            "severity": r["severity"],
            "score": int(r["score"]),
            "keywords": _keywords(r["keywords"]),
            "region": r["region"],
            "is_builtin": bool(r["is_builtin"]),
        } for r in rows]
        return _cached_patterns


def list_patterns(conn: sqlite3.Connection) -> list[dict]:
    """Return all patterns (enabled + disabled, every country) for the Settings UI."""
    rows = conn.execute(
        """SELECT id, label, category, severity, score, keywords, region, enabled, is_builtin,
                  updated_at
           FROM pii_patterns
           ORDER BY category ASC, label ASC"""
    ).fetchall()
    return [{
        "id": r["id"],
        "label": r["label"],
        "category": r["category"],
        "severity": r["severity"],
        "score": int(r["score"]),
        "keywords": _keywords(r["keywords"]),
        "region": r["region"],
        "enabled": bool(r["enabled"]),
        "is_builtin": bool(r["is_builtin"]),
        "updated_at": r["updated_at"],
    } for r in rows]


def validate_pattern_input(data: dict) -> tuple[dict | None, str | None]:
    """Normalize and validate a pattern dict from the API.

    ``region`` is only in the result when the caller sent one, so an update
    that leaves it out keeps the rule's country.
    """
    label = str(data.get("label", "")).strip()
    category = str(data.get("category", "")).strip()
    severity = str(data.get("severity", "")).strip().lower()
    try:
        score = int(data.get("score", 0))
    except (TypeError, ValueError):
        return None, "score must be an integer"
    keywords = data.get("keywords", [])

    if not label:
        return None, "label is required"
    if not category:
        return None, "category is required"
    if severity not in ALLOWED_SEVERITIES:
        return None, f"severity must be one of {ALLOWED_SEVERITIES}"
    if score < 0 or score > 100:
        return None, "score must be between 0 and 100"
    if not isinstance(keywords, list):
        return None, "keywords must be an array of strings"
    clean_kw: list[str] = []
    for kw in keywords:
        if not isinstance(kw, str):
            return None, "keywords must be strings"
        s = kw.strip()
        if s:
            clean_kw.append(s)
    if not clean_kw:
        return None, "at least one keyword is required"

    clean = {
        "label": label,
        "category": category,
        "severity": severity,
        "score": score,
        "keywords": clean_kw,
    }
    if "region" in data:
        region = str(data["region"] or "").strip().upper()
        if region and region not in regions.CODES:
            return None, "region must be empty or a known country code"
        clean["region"] = region
    return clean, None


def create_pattern(conn: sqlite3.Connection, data: dict) -> int:
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    cur = conn.execute(
        """INSERT INTO pii_patterns
           (label, category, severity, score, keywords, region, enabled, is_builtin, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?)""",
        (data["label"], data["category"], data["severity"], data["score"],
         json.dumps(data["keywords"]), data.get("region", ""), now),
    )
    conn.commit()
    invalidate_cache()
    return int(cur.lastrowid)


def update_pattern(conn: sqlite3.Connection, pattern_id: int, data: dict,
                   enabled: bool | None = None) -> bool:
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    existing = conn.execute(
        "SELECT id FROM pii_patterns WHERE id = ?", (pattern_id,)
    ).fetchone()
    if not existing:
        return False
    conn.execute(
        """UPDATE pii_patterns
           SET label=?, category=?, severity=?, score=?, keywords=?,
               region=COALESCE(?, region), enabled=COALESCE(?, enabled), updated_at=?
           WHERE id=?""",
        (data["label"], data["category"], data["severity"], data["score"],
         json.dumps(data["keywords"]), data.get("region"),
         None if enabled is None else (1 if enabled else 0), now, pattern_id),
    )
    conn.commit()
    invalidate_cache()
    return True


def set_enabled(conn: sqlite3.Connection, pattern_id: int, enabled: bool) -> bool:
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    cur = conn.execute(
        "UPDATE pii_patterns SET enabled=?, updated_at=? WHERE id=?",
        (1 if enabled else 0, now, pattern_id),
    )
    conn.commit()
    invalidate_cache()
    return cur.rowcount > 0


def delete_pattern(conn: sqlite3.Connection, pattern_id: int) -> bool:
    cur = conn.execute("DELETE FROM pii_patterns WHERE id = ?", (pattern_id,))
    conn.commit()
    invalidate_cache()
    return cur.rowcount > 0


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def split_ext(name: str) -> tuple[str, str]:
    """Split a file name into (stem, extension).

    "Rota 12.05.24" has no extension: the end of a date, or anything with a
    space in it, is part of the name.
    """
    stem, dot, ext = name.rpartition(".")
    if not stem or not dot or not ext.isalnum() or ext.isdigit() or len(ext) > 12:
        return name, ""
    return stem, ext.lower()


def is_pii_relevant(node: dict) -> bool:
    """Return True if a node should be considered for PII scanning."""
    if node.get("is_dir"):
        return True  # Always scan directory names
    ext = split_ext(node.get("name", ""))[1]
    return not ext or ext in PII_RELEVANT_EXTENSIONS  # none: could be anything


_APOSTROPHE = re.compile(r"['\u2019]")
_LETTERS_THEN_DIGIT = re.compile(r"([^\W\d_]{3,})(?=\d)")
_DIGIT_THEN_LETTERS = re.compile(r"(\d)(?=[^\W\d_]{3,})")
_CODE_THEN_YEAR = re.compile(r"(?<![^\W_])([A-Za-z]{2})(?=(?:19|20)\d\d(?!\d))")
_CAMEL = re.compile(r"([a-z])(?=[A-Z])")
_WORD = re.compile(r"[^\W_]+")

# Current-style UK number plate. Removed before matching, because the last
# three letters can spell a keyword (AB12 CCJ).
VRM = re.compile(r"(?<![A-Za-z0-9])[A-HJ-PR-Y][A-HJ-PR-Y][0-9]{2} ?"
                 r"(?!YTD|VAT|INV|REC|PAY|JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)"
                 r"[A-HJ-PR-Z]{3}(?![A-Za-z0-9])")


def fold(text: str) -> str:
    """Drop accents, so "nómina" and "nomina" are one word. Plain ASCII is returned as it is."""
    if text.isascii():
        return text
    text = unicodedata.normalize("NFD", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Mn")
    return text.replace("\u00df", "ss").replace("\u1e9e", "SS")


# German file names often spell an umlaut out: Kuendigung for Kündigung.
_UMLAUTS = str.maketrans({"\u00e4": "ae", "\u00f6": "oe", "\u00fc": "ue",
                          "\u00c4": "Ae", "\u00d6": "Oe", "\u00dc": "Ue"})


def _spellings(keyword: str) -> list[list[str]]:
    """The words of a keyword, and of its spelt-out form if it has umlauts."""
    out = [split_words(keyword)]
    spelt = unicodedata.normalize("NFC", keyword).translate(_UMLAUTS)
    if spelt != keyword:
        words = split_words(spelt)
        if words != out[0]:
            out.append(words)
    return out


def split_words(text: str) -> list[str]:
    """Split a file name into lower-case words without accents.

    Underscores, dashes and dots separate words, and so does the join between
    a word and a number: ``Payslip_JAN2024`` -> payslip, jan, 2024. Short codes
    such as P45, P11D and V5C stay whole.
    """
    text = fold(text)
    text = _APOSTROPHE.sub("", text)
    text = _CODE_THEN_YEAR.sub(r"\1 ", text)  # CV2024, HR2023
    text = _LETTERS_THEN_DIGIT.sub(r"\1 ", text)
    text = _DIGIT_THEN_LETTERS.sub(r"\1 ", text)
    return _WORD.findall(text.lower())


def keyword_weight(keyword: str) -> int:
    """How specific a search term is: 2 a phrase or a code with a digit in it
    (P45), 1 one word of six letters or more, 0 one short word (bank, cv).

    Used to pick the keyword to report when a rule matches more than once, and
    as part of the confidence in a match (backend/confidence.py).
    """
    words = split_words(keyword)
    if len(words) > 1 or any(ch in "0123456789" for ch in keyword):
        return 2
    return 1 if words and len(words[0]) >= 6 else 0


class Matcher:
    """Looks up whole words and phrases, so cost does not grow with the rules."""

    def __init__(self, patterns: list[dict]):
        # phrase -> [(pattern index, keyword, is an exception, keyword_weight)]
        self._index: dict[str, list[tuple[int, str, bool, int]]] = {}
        self._max_words = 1
        for i, pat in enumerate(patterns):
            for kw in pat["keywords"]:
                if not isinstance(kw, str):
                    continue
                for words in _spellings(kw):
                    if not words:
                        continue
                    self._max_words = max(self._max_words, len(words))
                    forms = [" ".join(words)]
                    last = words[-1]
                    if (len(last) >= 4 and last.isalpha() and last[-1] != "s") or (
                        not last.isalpha() and not last.isdigit()
                    ):
                        forms.append(forms[0] + "s")  # invoice -> invoices, P60 -> P60s
                    weight = keyword_weight(kw)
                    for form in forms:
                        self._index.setdefault(form, []).append((i, kw, kw.startswith("-"), weight))

    def scan(self, text: str) -> tuple[dict[int, str], set[int]]:
        """Return ({pattern index: keyword that matched}, {excepted patterns}).

        When a rule matches on more than one keyword, the most specific is
        kept ("bank statement", not "bank"), and of two alike the first.
        """
        hits: dict[int, str] = {}
        blocked: set[int] = set()
        weights: dict[int, int] = {}
        text = VRM.sub(" ", text)
        self._scan(split_words(text), hits, blocked, weights)
        camel = _CAMEL.sub(r"\1 ", text)
        if camel != text:
            self._scan(split_words(camel), hits, blocked, weights)
        for i in blocked:
            hits.pop(i, None)
        return hits, blocked

    def find(self, text: str) -> dict[int, str]:
        return self.scan(text)[0]

    def _scan(self, words: list[str], hits: dict[int, str], blocked: set[int], weights: dict[int, int]) -> None:
        index = self._index
        for start in range(len(words)):
            phrase = ""
            for word in words[start:start + self._max_words]:
                phrase = f"{phrase} {word}" if phrase else word
                for i, kw, exception, weight in index.get(phrase, ()):
                    if exception:
                        blocked.add(i)
                    elif weight > weights.get(i, -1):
                        hits[i] = kw
                        weights[i] = weight


def _one_per_country_term(hits: dict[int, str], patterns: list[dict]) -> list[int]:
    """Rules to count for one file.

    Two countries can share a term (P45 in the UK and Ireland, RH in France
    and Brazil). With both switched on it is still one piece of evidence, so
    only the higher-scoring rule counts. General rules are never dropped.
    """
    best: dict[tuple[str, str], int] = {}
    keep: list[int] = []
    for i, keyword in hits.items():
        pat = patterns[i]
        if not pat.get("region"):
            keep.append(i)
            continue
        key = (pat["category"], " ".join(split_words(keyword)))
        if key not in best or (pat["score"], -i) > (patterns[best[key]]["score"], -best[key]):
            best[key] = i
    return sorted(keep + list(best.values()))


def _total(raw: float, categories: int, matches: int, nodes: int, scoring: dict | None) -> dict:
    """The three parts of a score, the total and its band."""
    w = {**DEFAULT_SCORING, **(scoring or {})}
    nodes = max(int(nodes), 1)
    intensity = round(raw / nodes * w["intensity"])
    breadth = round(categories * w["breadth"])
    density_bonus = round(min(w["density_cap"], matches / nodes * w["density"]))
    score = min(100, intensity + breadth + density_bonus)
    band = "High" if score >= w["high_band"] else "Medium" if score >= w["medium_band"] else "Low"
    return {"intensity": intensity, "breadth": breadth, "density_bonus": density_bonus,
            "score": score, "band": band, "weights": w}


def compute_pii(nodes_flat: list[dict], patterns: list[dict],
                scoring: dict | None = None) -> tuple[list[dict], int, str]:
    """Run PII detection. Returns (signals, normalized_score, band).

    Each signal includes a ``node_path`` so callers can resolve the matching
    ``nodes`` row after insert and backfill the ``node_id`` foreign key. A
    single (node, pattern) pair never produces more than one signal even when
    multiple keywords from the same pattern match the concatenated name+path.
    ``scoring`` holds the weights from Settings; the defaults apply without it.
    """
    relevant_nodes = [n for n in nodes_flat if is_pii_relevant(n)]
    signals: list[dict] = []
    matcher = Matcher(patterns)
    for node in relevant_nodes:
        # Each path part is matched alone so a phrase cannot span two folders.
        hits = matcher.find(node.get("name") or "")
        for part in re.split(r"[\\/]", node.get("path") or ""):
            hits.update(matcher.find(part))
        for i in _one_per_country_term(hits, patterns):
            pat = patterns[i]
            signals.append({
                "pattern_label": pat["label"],
                "category": pat["category"],
                "severity": pat["severity"],
                "score": pat["score"],
                "location": node.get("path") or node.get("name") or "(unknown)",
                "node_path": node.get("path") or "",
                "node_name": node.get("name") or "",
            })

    total = _total(sum(s["score"] for s in signals), len({s["category"] for s in signals}),
                   len(signals), len(relevant_nodes), scoring)
    return signals, total["score"], total["band"]


def category_likelihood(signals: list[dict]) -> dict[str, int]:
    """How likely each kind of record is really there, 0 to 100.

    A rule's score is read as the chance, out of 100, that one match on it is
    the real thing. More matches on a rule raise that chance slowly (ten times
    the files adds one more "vote"), and separate rules in the same category
    combine as independent evidence. It is an estimate from names alone.
    """
    rules: dict[tuple[str, str], list[int]] = {}
    for s in signals:
        entry = rules.setdefault((s.get("category") or "Other", s.get("pattern_label") or ""), [0, 0])
        entry[0] = max(entry[0], int(s.get("score", 0)))
        entry[1] += 1
    return likelihood((category, score, matches) for (category, _), (score, matches) in rules.items())


def likelihood(rules) -> dict[str, int]:
    """Likelihood per category from (category, rule score, number of matches), one per rule.

    docs/worker.js does the same sum for a folder, so halves round up in both.
    """
    miss: dict[str, float] = {}
    for category, score, matches in rules:
        if matches < 1:
            continue
        chance = min(max(score, 0), 99) / 100
        miss[category] = miss.get(category, 1.0) * (1 - chance) ** (1 + math.log10(matches))
    return {category: int(100 * (1 - m) + 0.5) for category, m in miss.items()}


def explain_score(signals: list[dict], total_relevant_nodes: int,
                  scoring: dict | None = None) -> dict:
    """Break down a PII score into its three contributing terms.

    Returns the same arithmetic ``compute_pii`` performs, plus a
    per-category and per-severity tally so the UI can render a useful
    "why does this export score X?" panel.
    """
    total_raw = sum(int(s.get("score", 0)) for s in signals)
    categories = sorted({s.get("category", "") for s in signals if s.get("category")})
    total_nodes = max(int(total_relevant_nodes), 1)
    total = _total(total_raw, len(categories), len(signals), total_nodes, scoring)
    w = total["weights"]
    likelihood = category_likelihood(signals)

    by_category: dict[str, dict] = {}
    by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    rules: dict[str, set[str]] = {}
    for s in signals:
        cat = s.get("category") or "Other"
        bucket = by_category.setdefault(cat, {"category": cat, "count": 0, "raw_score": 0})
        bucket["count"] += 1
        bucket["raw_score"] += int(s.get("score", 0))
        rules.setdefault(cat, set()).add(s.get("pattern_label") or "")
        sev = (s.get("severity") or "").lower()
        if sev in by_severity:
            by_severity[sev] += 1
    for cat, bucket in by_category.items():
        bucket["rules"] = len(rules[cat])
        bucket["likelihood"] = likelihood.get(cat, 0)

    return {
        "score": total["score"],
        "band": total["band"],
        "signal_count": len(signals),
        "relevant_node_count": total_nodes,
        "components": {
            "intensity": total["intensity"],
            "breadth": total["breadth"],
            "density_bonus": total["density_bonus"],
        },
        "weights": w,
        "raw_total": total_raw,
        "category_count": len(categories),
        "by_category": sorted(
            by_category.values(), key=lambda x: x["raw_score"], reverse=True
        ),
        "by_severity": by_severity,
        "formula": (f"score = min(100, round(raw_total/nodes * {w['intensity']:g}) + round(categories * {w['breadth']:g})"
                    f" + round(min({w['density_cap']:g}, signals/nodes * {w['density']:g})))"),
    }
