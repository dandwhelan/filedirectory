"""PII pattern engine.

Patterns live in the ``pii_patterns`` table and can be edited via the Settings
UI. On first boot, the table is seeded from ``BUILTIN_PATTERNS`` below. A small
in-process cache holds the enabled patterns and invalidates itself when a
pattern is created/updated/deleted.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
import threading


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
     "keywords": ["driver license", "drivers license", "driving licence", "dmv", "vehicle registration"]},
    {"label": "National ID / SSN", "category": "Government ID", "severity": "high", "score": 44,
     "keywords": ["ssn", "social security", "national id", "national insurance", "sin number", "tax id", "ein number", "tin number"]},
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
     "keywords": ["w-2", "w2", "w-9", "w9", "1099", "tax return", "irs", "tax form"]},
    {"label": "Payroll / compensation records", "category": "Tax & payroll", "severity": "medium", "score": 24,
     "keywords": ["compensation", "direct deposit", "overtime"]},

    # Financial accounts
    {"label": "Banking / payment instructions", "category": "Financial accounts", "severity": "high", "score": 34,
     "keywords": ["routing number", "iban", "swift code", "wire transfer", "payment instruction", "ach payment",
                  "bank account detail"]},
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
     "keywords": ["medical", "health record", "patient", "diagnosis", "prescription", "phi", "hipaa"]},
    {"label": "Insurance claims", "category": "Health data", "severity": "high", "score": 28,
     "keywords": ["insurance claim", "health insurance", "dental", "vision insurance", "benefits enrollment", "cobra election"]},

    # Employment / HR
    {"label": "Performance reviews", "category": "Employment records", "severity": "medium", "score": 20,
     "keywords": ["performance review", "annual review", "evaluation", "appraisal", "feedback", "pip", "performance improvement"]},
    {"label": "Termination / disciplinary", "category": "Employment records", "severity": "high", "score": 30,
     "keywords": ["termination letter", "termination of employment", "disciplinary", "separation agreement", "severance", "exit interview", "dismissal"]},
    {"label": "Offer letters / employment", "category": "Employment records", "severity": "medium", "score": 22,
     "keywords": ["offer letter", "employment agreement", "hire letter", "onboarding", "i-9", "work authorization", "e-verify"]},
    {"label": "Background checks", "category": "Sensitive personnel", "severity": "medium", "score": 26,
     "keywords": ["background check", "criminal record", "fingerprint", "screening", "drug test", "reference check"]},

    # Education
    {"label": "Education / student records", "category": "Education records", "severity": "medium", "score": 20,
     "keywords": ["transcript", "student record", "ferpa", "diploma", "enrollment", "academic record", "gpa"]},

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

# A keyword that starts with "-" is an exception: "-bonus credit" stops the
# rule matching any name that contains "bonus credit".
BUILTIN_PATTERNS: list[dict] = CORE_PATTERNS + UK_PATTERNS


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


ALLOWED_SEVERITIES = ("high", "medium", "low")


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------

_UK_SEED_MIGRATION = 5  # row in schema_migrations; see backend/db.py


def _insert_patterns(conn: sqlite3.Connection, patterns: list[dict]) -> None:
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    conn.executemany(
        """INSERT INTO pii_patterns
           (label, category, severity, score, keywords, enabled, is_builtin, updated_at)
           VALUES (?, ?, ?, ?, ?, 1, 1, ?)""",
        [(p["label"], p["category"], p["severity"], p["score"], json.dumps(p["keywords"]), now)
         for p in patterns],
    )


def seed_builtin_patterns(conn: sqlite3.Connection) -> None:
    """Seed an empty table, or add the UK terms once to an older database."""
    count = conn.execute("SELECT COUNT(*) FROM pii_patterns").fetchone()[0]
    if count == 0:
        _insert_patterns(conn, BUILTIN_PATTERNS)
    elif not conn.execute(
        "SELECT 1 FROM schema_migrations WHERE id = ?", (_UK_SEED_MIGRATION,)
    ).fetchone():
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
        have = {r["label"] for r in conn.execute("SELECT label FROM pii_patterns")}
        _insert_patterns(conn, [p for p in UK_PATTERNS if p["label"] not in have])
    conn.execute(
        "INSERT OR IGNORE INTO schema_migrations (id, applied_at) VALUES (?, datetime('now'))",
        (_UK_SEED_MIGRATION,),
    )
    conn.commit()
    invalidate_cache()


def reset_to_builtins(conn: sqlite3.Connection) -> None:
    """Wipe pii_patterns and reseed from BUILTIN_PATTERNS."""
    conn.execute("DELETE FROM pii_patterns")
    conn.commit()
    seed_builtin_patterns(conn)
    invalidate_cache()


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------

_cache_lock = threading.Lock()
_cached_patterns: list[dict] | None = None


def invalidate_cache() -> None:
    global _cached_patterns
    with _cache_lock:
        _cached_patterns = None


def load_patterns(conn: sqlite3.Connection) -> list[dict]:
    """Load enabled patterns. Cached in-process."""
    global _cached_patterns
    with _cache_lock:
        if _cached_patterns is not None:
            return _cached_patterns

        rows = conn.execute(
            """SELECT id, label, category, severity, score, keywords, enabled, is_builtin
               FROM pii_patterns WHERE enabled = 1"""
        ).fetchall()

        compiled: list[dict] = []
        for r in rows:
            try:
                keywords = json.loads(r["keywords"])
                if not isinstance(keywords, list):
                    keywords = []
            except (ValueError, TypeError):
                keywords = []
            compiled.append({
                "id": r["id"],
                "label": r["label"],
                "category": r["category"],
                "severity": r["severity"],
                "score": int(r["score"]),
                "keywords": keywords,
                "is_builtin": bool(r["is_builtin"]),
            })
        _cached_patterns = compiled
        return compiled


def list_patterns(conn: sqlite3.Connection) -> list[dict]:
    """Return all patterns (enabled + disabled) for the Settings UI."""
    rows = conn.execute(
        """SELECT id, label, category, severity, score, keywords, enabled, is_builtin,
                  updated_at
           FROM pii_patterns
           ORDER BY category ASC, label ASC"""
    ).fetchall()
    out = []
    for r in rows:
        try:
            keywords = json.loads(r["keywords"])
        except (ValueError, TypeError):
            keywords = []
        out.append({
            "id": r["id"],
            "label": r["label"],
            "category": r["category"],
            "severity": r["severity"],
            "score": int(r["score"]),
            "keywords": keywords,
            "enabled": bool(r["enabled"]),
            "is_builtin": bool(r["is_builtin"]),
            "updated_at": r["updated_at"],
        })
    return out


def validate_pattern_input(data: dict) -> tuple[dict | None, str | None]:
    """Normalize and validate a pattern dict from the API."""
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

    return {
        "label": label,
        "category": category,
        "severity": severity,
        "score": score,
        "keywords": clean_kw,
    }, None


def create_pattern(conn: sqlite3.Connection, data: dict) -> int:
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    cur = conn.execute(
        """INSERT INTO pii_patterns
           (label, category, severity, score, keywords, enabled, is_builtin, updated_at)
           VALUES (?, ?, ?, ?, ?, 1, 0, ?)""",
        (data["label"], data["category"], data["severity"], data["score"],
         json.dumps(data["keywords"]), now),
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
    if enabled is None:
        conn.execute(
            """UPDATE pii_patterns
               SET label=?, category=?, severity=?, score=?, keywords=?, updated_at=?
               WHERE id=?""",
            (data["label"], data["category"], data["severity"], data["score"],
             json.dumps(data["keywords"]), now, pattern_id),
        )
    else:
        conn.execute(
            """UPDATE pii_patterns
               SET label=?, category=?, severity=?, score=?, keywords=?, enabled=?,
                   updated_at=?
               WHERE id=?""",
            (data["label"], data["category"], data["severity"], data["score"],
             json.dumps(data["keywords"]), 1 if enabled else 0, now, pattern_id),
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


def split_words(text: str) -> list[str]:
    """Split a file name into lower-case words.

    Underscores, dashes and dots separate words, and so does the join between
    a word and a number: ``Payslip_JAN2024`` -> payslip, jan, 2024. Short codes
    such as P45, P11D and V5C stay whole.
    """
    text = _APOSTROPHE.sub("", text)
    text = _CODE_THEN_YEAR.sub(r"\1 ", text)  # CV2024, HR2023
    text = _LETTERS_THEN_DIGIT.sub(r"\1 ", text)
    text = _DIGIT_THEN_LETTERS.sub(r"\1 ", text)
    return _WORD.findall(text.lower())


class Matcher:
    """Looks up whole words and phrases, so cost does not grow with the rules."""

    def __init__(self, patterns: list[dict]):
        # phrase -> [(pattern index, keyword, is an exception)]
        self._index: dict[str, list[tuple[int, str, bool]]] = {}
        self._max_words = 1
        for i, pat in enumerate(patterns):
            for kw in pat["keywords"]:
                if not isinstance(kw, str):
                    continue
                words = split_words(kw)
                if not words:
                    continue
                self._max_words = max(self._max_words, len(words))
                forms = [" ".join(words)]
                last = words[-1]
                if (len(last) >= 4 and last.isalpha() and last[-1] != "s") or (
                    not last.isalpha() and not last.isdigit()
                ):
                    forms.append(forms[0] + "s")  # invoice -> invoices, P60 -> P60s
                for form in forms:
                    self._index.setdefault(form, []).append((i, kw, kw.startswith("-")))

    def scan(self, text: str) -> tuple[dict[int, str], set[int]]:
        """Return ({pattern index: keyword that matched}, {excepted patterns})."""
        hits: dict[int, str] = {}
        blocked: set[int] = set()
        text = VRM.sub(" ", text)
        self._scan(split_words(text), hits, blocked)
        camel = _CAMEL.sub(r"\1 ", text)
        if camel != text:
            self._scan(split_words(camel), hits, blocked)
        for i in blocked:
            hits.pop(i, None)
        return hits, blocked

    def find(self, text: str) -> dict[int, str]:
        return self.scan(text)[0]

    def _scan(self, words: list[str], hits: dict[int, str], blocked: set[int]) -> None:
        index = self._index
        for start in range(len(words)):
            phrase = ""
            for word in words[start:start + self._max_words]:
                phrase = f"{phrase} {word}" if phrase else word
                for i, kw, exception in index.get(phrase, ()):
                    if exception:
                        blocked.add(i)
                    else:
                        hits.setdefault(i, kw)


def compute_pii(nodes_flat: list[dict],
                patterns: list[dict]) -> tuple[list[dict], int, str]:
    """Run PII detection. Returns (signals, normalized_score, band).

    Each signal includes a ``node_path`` so callers can resolve the matching
    ``nodes`` row after insert and backfill the ``node_id`` foreign key. A
    single (node, pattern) pair never produces more than one signal even when
    multiple keywords from the same pattern match the concatenated name+path.
    """
    relevant_nodes = [n for n in nodes_flat if is_pii_relevant(n)]
    signals: list[dict] = []
    matcher = Matcher(patterns)
    for node in relevant_nodes:
        # Each path part is matched alone so a phrase cannot span two folders.
        hits = matcher.find(node.get("name") or "")
        for part in re.split(r"[\\/]", node.get("path") or ""):
            hits.update(matcher.find(part))
        for i in sorted(hits):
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

    total_raw = sum(s["score"] for s in signals)
    categories = set(s["category"] for s in signals)
    total_nodes = max(len(relevant_nodes), 1)

    # Density bonus: many PII hits in small tree = much higher risk
    density = len(signals) / total_nodes
    density_bonus = min(20, round(density * 40))

    normalized = min(100, round(
        (total_raw / total_nodes) * 8
        + len(categories) * 4
        + density_bonus
    ))

    if normalized >= 70:
        band = "High"
    elif normalized >= 35:
        band = "Medium"
    else:
        band = "Low"

    return signals, normalized, band


def explain_score(signals: list[dict], total_relevant_nodes: int) -> dict:
    """Break down a PII score into its three contributing terms.

    Returns the same arithmetic ``compute_pii`` performs, plus a
    per-category and per-severity tally so the UI can render a useful
    "why does this export score X?" panel.
    """
    total_raw = sum(int(s.get("score", 0)) for s in signals)
    categories = sorted({s.get("category", "") for s in signals if s.get("category")})
    total_nodes = max(int(total_relevant_nodes), 1)

    density = len(signals) / total_nodes
    density_bonus = min(20, round(density * 40))
    intensity = round((total_raw / total_nodes) * 8)
    breadth = len(categories) * 4
    final_score = min(100, intensity + breadth + density_bonus)

    by_category: dict[str, dict] = {}
    by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    for s in signals:
        cat = s.get("category") or "Other"
        bucket = by_category.setdefault(cat, {"category": cat, "count": 0, "raw_score": 0})
        bucket["count"] += 1
        bucket["raw_score"] += int(s.get("score", 0))
        sev = (s.get("severity") or "").lower()
        if sev in by_severity:
            by_severity[sev] += 1

    if final_score >= 70:
        band = "High"
    elif final_score >= 35:
        band = "Medium"
    else:
        band = "Low"

    return {
        "score": final_score,
        "band": band,
        "signal_count": len(signals),
        "relevant_node_count": total_nodes,
        "components": {
            "intensity": intensity,
            "breadth": breadth,
            "density_bonus": density_bonus,
        },
        "raw_total": total_raw,
        "category_count": len(categories),
        "by_category": sorted(
            by_category.values(), key=lambda x: x["raw_score"], reverse=True
        ),
        "by_severity": by_severity,
        "formula": "score = min(100, round(raw_total/nodes * 8) + categories * 4 + min(20, round(signals/nodes * 40)))",
    }
