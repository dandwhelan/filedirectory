"""A guess at what is inside a file, from its type, its size and the group its name matched.

No file is opened, and the sizes are rough working figures, so every answer is
worded as a guess. ``tools/build_static.py`` copies these tables into the rules
for the browser-only version, where ``docs/worker.js`` does the same sums.
"""
from __future__ import annotations

KB, MB, GB = 1000, 1000 ** 2, 1000 ** 3

# The kinds of content a folder's files are counted under, in the order they are listed.
# Each has a name and the word that joins it to what the name suggests:
# "Photos and scans showing ID documents".
FORMS: dict[str, tuple[str, str]] = {
    "picture": ("Photos and scans", "showing"),
    "scanned": ("Documents with scans or pictures", "showing"),
    "text": ("Text documents", "about"),
    "rows": ("Large sheets", "about"),
    "sheet": ("Small sheets", "about"),
    "slides": ("Slides", "about"),
    "email": ("Single emails", "about"),
    "mailbox": ("Mailboxes", "holding"),
    "bundle": ("Zip bundles", "holding"),
    "database": ("Databases and backups", "holding"),
    "sound": ("Sound recordings", "about"),
    "video": ("Videos", "showing"),
    "contacts": ("Contact lists", "matched as"),
    "icon": ("Icons and thumbnails", "matched as"),
}

# Each row: the extensions, then (smaller than this many bytes, form, what one
# such file likely is, how that sentence joins on to what the name suggests).
# None as the size means "any larger file".
_SMALL_SHEET = "A small sheet: a few hundred rows at most, or a template"
_BIG_SHEET = "A very large sheet: hundreds of thousands of rows, or many pictures pasted in"
BANDS: tuple[tuple[str, tuple[tuple[int | None, str, str, str], ...]], ...] = (
    ("jpg jpeg png heic tif tiff bmp gif webp raw", (
        (30 * KB, "icon", "A small picture such as an icon, logo or thumbnail. Too small for a readable scan", ""),
        (300 * KB, "picture", "A picture, screenshot or small scan", "showing"),
        (None, "picture", "A photo or scan", "showing"))),
    ("pdf", (
        (150 * KB, "text", "A few pages of text", "about"),
        (1 * MB, "text", "Several pages of text, or one or two scanned pages", "about"),
        (20 * MB, "scanned", "Scanned pages, or a document with pictures", "showing"),
        (None, "scanned", "A long scanned document, or one with many pictures", "showing"))),
    # These are stored compressed, so text alone stays small. A large one has pictures in it.
    ("docx docm dotx odt pages", (
        (100 * KB, "text", "Text with no pictures, or only very small ones", "about"),
        (1 * MB, "text", "Text with a few small pictures, such as a logo", "about"),
        (None, "scanned", "A document with pictures or scans pasted in", "showing"))),
    # The older types are not compressed, so the same text takes more room.
    ("doc dot rtf wpd", (
        (500 * KB, "text", "Text with no pictures, or only small ones", "about"),
        (3 * MB, "text", "Text, perhaps with a few pictures", "about"),
        (None, "scanned", "A document with pictures or scans pasted in", "showing"))),
    ("txt", (
        (1 * MB, "text", "Plain text", "about"),
        (None, "text", "A lot of plain text, such as a log or an export", "about"))),
    ("xlsx xlsm xlsb ods numbers", (
        (50 * KB, "sheet", _SMALL_SHEET, "about"),
        (1 * MB, "rows", "Thousands of rows", "about"),
        (10 * MB, "rows", "Tens of thousands of rows, or pictures pasted in", "about"),
        (None, "rows", _BIG_SHEET, "about"))),
    ("xls xlt", (
        (150 * KB, "sheet", _SMALL_SHEET, "about"),
        (3 * MB, "rows", "Thousands of rows", "about"),
        (30 * MB, "rows", "Tens of thousands of rows, or pictures pasted in", "about"),
        (None, "rows", _BIG_SHEET, "about"))),
    ("csv tsv", (
        (20 * KB, "sheet", "Up to a few hundred rows", "about"),
        (2 * MB, "rows", "Thousands of rows", "about"),
        (100 * MB, "rows", "Tens or hundreds of thousands of rows", "about"),
        (None, "rows", "Millions of rows", "about"))),
    ("ppt pptx pps ppsx odp key", (
        (20 * MB, "slides", "Slides, usually with pictures", "about"),
        (None, "slides", "Slides with many pictures or video", "about"))),
    ("msg eml", (
        (150 * KB, "email", "One email, with no attachment or a small one", "about"),
        (None, "email", "One email with attachments", "about"))),
    ("pst ost mbox", (
        (1 * GB, "mailbox", "A mailbox: many emails and their attachments", "holding"),
        (None, "mailbox", "A large mailbox: likely thousands of emails and their attachments", "holding"))),
    ("vcf", (
        (3 * KB, "contacts", "One contact", ""),
        (None, "contacts", "A list of contacts", ""))),
    ("zip rar 7z tar gz bz2", (
        (None, "bundle", "A bundle of other files. What is inside it is not in this listing", "holding"),)),
    ("mdb accdb db sqlite dbf mdf bak sql dta qbw", (
        (1 * MB, "database", "A small database or backup", "holding"),
        (100 * MB, "database", "A database or backup with many records", "holding"),
        (None, "database", "A large database or backup, likely many thousands of records", "holding"))),
    ("mp3 m4a aac wma wav amr", (
        (1 * MB, "sound", "A short sound clip", "about"),
        (None, "sound", "A sound recording, such as a call, a meeting or a voice note", "about"))),
    ("mp4 avi mov wmv flv mkv", (
        (10 * MB, "video", "A short video clip", "showing"),
        (None, "video", "A video recording", "showing"))),
)

# Plain words for the groups the built-in rules and detectors use. Any other
# group, such as one typed in Settings, is quoted as it is written.
SUBJECTS: dict[str, str] = {
    "Government ID": "ID documents", "Personal identifiers": "personal details",
    "Contact information": "contact details", "Tax & payroll": "pay or tax details",
    "Financial accounts": "bank or card details", "Health data": "health details",
    "Employment records": "staff records", "Sensitive personnel": "sensitive staff matters",
    "Education records": "education records", "Customer records": "customer details",
    "Credentials & secrets": "passwords or keys", "IT security": "IT security details",
    "Legal agreements": "agreements", "Business records": "business records",
    "Named people": "a named person\u2019s details", "Vehicle records": "vehicle details",
}

# A few rules are about something other than their group's words. An ordinary
# invoice is in "Financial accounts", but it is not bank or card details.
# Keyed by the rule's label, so a rule renamed in Settings falls back to its group.
RULE_SUBJECTS: dict[str, str] = {
    "Invoice / billing records": "invoices", "Expense / reimbursement": "expenses",
    "Equity / stock grants": "share awards", "Accounting system data": "accounts data",
    "Terms of service / policy": "terms and policies", "Debt recovery and court": "debts and court matters",
    "Vehicle keeper records": "vehicle keeper details", "Motability scheme": "the Motability scheme",
    "Recordings and CCTV": "CCTV and call recordings",
}

_BY_EXT = {ext: bands for exts, bands in BANDS for ext in exts.split()}


def band(ext: str, size: int | None) -> tuple[str, str, str] | None:
    """(form, sentence, joining word) for a file, or None when there is nothing to go on.

    ``ext`` is as ``pii.split_ext`` gives it. A listing with no sizes holds 0.
    """
    bands = _BY_EXT.get(ext or "")
    if not bands or not size or size <= 0:
        return None
    for below, form, text, join in bands:
        if below is None or size < below:
            return form, text, join
    return None


def subject(category: str, rule: str = "") -> str:
    """What a file's name suggests, in plain words: its rule's own words, or else its group's."""
    return RULE_SUBJECTS.get(rule) or SUBJECTS.get(category) or (f"\u201c{category}\u201d" if category else "")


def subjects(category: str, rules) -> str:
    """The same for files of several rules in one group: "invoices and expenses".

    Rules with words of their own come first, in the order of ``RULE_SUBJECTS``,
    then the group's words if any other rule is there.
    """
    words = [text for rule, text in RULE_SUBJECTS.items() if rule in rules]
    if not words or any(rule not in RULE_SUBJECTS for rule in rules):
        words.append(subject(category))
    words = [w for w in dict.fromkeys(words) if w]
    return ", ".join(words[:-1]) + " and " + words[-1] if len(words) > 1 else "".join(words)


def guess(ext: str, size: int | None, category: str, rule: str = "") -> str:
    """One file: "A photo or scan. Possibly showing ID documents." or ""."""
    found = band(ext, size)
    if not found:
        return ""
    _, text, join = found
    about = subject(category, rule) if join else ""
    return text + "." + (f" Possibly {join} {about}." if about else "")


def phrase(form: str, category: str, rules=()) -> str:
    """Many files of one form and group: "Photos and scans showing ID documents"."""
    name, join = FORMS[form]
    about = subjects(category, rules)
    return f"{name} {join} {about}" if about else name


def form_sql(ext: str = "f.ext", size: str = "f.size") -> str:
    """SQL for a file's form, '' when it has none. The same answer as ``band``."""
    parts = []
    for exts, bands in BANDS:
        inner = " ".join(f"WHEN {size} < {below} THEN '{form}'" if below is not None else f"ELSE '{form}'"
                         for below, form, _, _ in bands)
        if len(bands) == 1:
            inner = f"'{bands[0][1]}'"
        else:
            inner = f"CASE {inner} END"
        quoted = ",".join(f"'{e}'" for e in exts.split())
        parts.append(f"WHEN {ext} IN ({quoted}) THEN {inner}")
    return f"(CASE WHEN {size} <= 0 THEN '' {' '.join(parts)} ELSE '' END)"


def table() -> dict:
    """The tables as JSON, for the browser-only version."""
    return {
        "forms": {key: list(value) for key, value in FORMS.items()},
        "bands": [[exts.split(), [list(b) for b in bands]] for exts, bands in BANDS],
        "subjects": SUBJECTS,
        "rules": RULE_SUBJECTS,
    }
