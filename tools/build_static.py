#!/usr/bin/env python3
"""Write the files that are made from others, so each thing lives in one place.

    python tools/build_static.py          # rewrite them
    python tools/build_static.py --check  # exit 1 if any is out of date

docs/patterns.js comes from backend/pii.py, backend/names.py, and the column
names and statuses in backend/readers.py and backend/listings.py. The file
browser in web/ is copied to docs/ (the website) and frontend/public/.

The page that offline copies are made from is put together here too: the file
browser, the worker and tools/offline/, all in one HTML file. The server reads
it as web/offline.html. The website cannot fetch a file, so it gets the same
page as text in docs/offline.js.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "docs" / "patterns.js"
sys.path.insert(0, str(ROOT))

from backend import artefacts, confidence, contents, listings, names, pii, readers, regions  # noqa: E402

# Python's Unicode classes written out for a JavaScript "u" regex.
_LETTER = r"[\p{L}\p{Nl}\p{No}]"          # Python [^\W\d_]
_TRANSLATE = (
    (r"[^\W\d_'\u2019-]", _LETTER),       # ' - are already outside \w
    (r"[^\W\d_]", _LETTER),
    (r"[^\W_]", r"[\p{L}\p{N}]"),
    (r"[\w.+-]", r"[\p{L}\p{N}_.+\-]"),
    (r"[\w-]", r"[\p{L}\p{N}_\-]"),
    (r"[\w.]", r"[\p{L}\p{N}_.]"),
    (r"\d", r"\p{Nd}"),
)

# Detector label -> (name of the JavaScript check, a sample, what it returns).
_DETECTOR_KINDS = {
    "NI number in file name": ("nino", "AB123456C", "NI number"),
    "Email address in file name": ("email", "a@example.org", "email address"),
    "Person's name in file name": ("person", "Jane Example", "Jane Example"),
    "Vehicle registration in file name": ("vrm", "AB12 CDE", "registration"),
    "Folder named after a person": ("person", "Jane Example", "Jane Example"),
    "Folder named after a vehicle": ("vrm", "AB12 CDE", "registration"),
    # National ID numbers: the JavaScript check is the regex of the same name.
    "US Social Security number in file name": ("ssn", "123-45-6789", "SSN"),
    "Indian PAN in file name": ("pan", "ABCPE1234F", "PAN"),
    "Brazilian CPF in file name": ("cpf", "123.456.789-09", "CPF"),
    "Spanish NIE in file name": ("nie", "X1234567L", "NIE"),
    "Italian codice fiscale in file name": ("codiceFiscale", "RSSMRA85T10A562S", "codice fiscale"),
    "German social insurance number in file name": ("svNummer", "12150385A123", "Sozialversicherungsnummer"),
}


def js_regex(compiled: re.Pattern, flags: str = "") -> list[str]:
    source = compiled.pattern
    for old, new in _TRANSLATE:
        source = source.replace(old, new)
    if re.search(r"\\[wWbB]", source):
        raise SystemExit(f"build_static.py cannot translate this pattern: {compiled.pattern}")
    if compiled.flags & re.IGNORECASE:
        flags += "i"
    return [source, flags + "u"]


def detectors(table: tuple) -> list[dict]:
    out = []
    for label, category, severity, score, check, region in table:
        if label not in _DETECTOR_KINDS:
            raise SystemExit(f"New detector '{label}': add it to build_static.py and docs/worker.js.")
        kind, sample, expected = _DETECTOR_KINDS[label]
        if check(sample) != expected:
            raise SystemExit(f"Detector '{label}' has changed: update build_static.py and docs/worker.js.")
        out.append({"kind": kind, "label": label, "category": category,
                    "severity": severity, "score": score, "term": expected, "region": region,
                    "note": names.NOTES[label]})
    return out


def rules() -> dict:
    return {
        "patterns": [{"label": p["label"], "category": p["category"],
                      "severity": listings._SEVERITY_NUMBER.get(p["severity"], 1),
                      "score": p["score"], "keywords": p["keywords"], "region": p["region"]}
                     for p in pii.BUILTIN_PATTERNS],
        # Rules and detectors with a region only run when that country is ticked.
        "regions": [list(r) for r in regions.REGIONS],
        "defaultRegions": list(regions.DEFAULT_REGIONS),
        "extensions": sorted(pii.PII_RELEVANT_EXTENSIONS),
        "fileKinds": {key: sorted(exts) for key, (_, exts) in pii.FILE_KINDS.items()},
        # What a file likely holds, from its type and size.
        "contents": contents.table(),
        # How sure a match is: the points behind the confidence bar.
        "confidence": confidence.table(),
        "artefacts": artefacts.table(),
        "firstNames": sorted(names.FIRST_NAMES),
        "notSurnames": sorted(names._NOT_SURNAMES),
        "detectors": detectors(names.DETECTORS),
        "folderDetectors": detectors(names.FOLDER_DETECTORS),
        "regex": {
            "apostrophe": js_regex(pii._APOSTROPHE, "g"),
            "lettersThenDigit": js_regex(pii._LETTERS_THEN_DIGIT, "g"),
            "digitThenLetters": js_regex(pii._DIGIT_THEN_LETTERS, "g"),
            "codeThenYear": js_regex(pii._CODE_THEN_YEAR, "g"),
            "camel": js_regex(pii._CAMEL, "g"),
            "word": js_regex(pii._WORD, "g"),
            "nameWord": js_regex(names._WORD, "g"),
            "vrm": js_regex(pii.VRM),
            "nino": js_regex(names._NINO),
            "email": js_regex(names._EMAIL),
            "ssn": js_regex(names._SSN),
            "pan": js_regex(names._PAN),
            "cpf": js_regex(names._CPF),
            "nie": js_regex(names._NIE),
            "codiceFiscale": js_regex(names._CODICE_FISCALE),
            "svNummer": js_regex(names._SV_NUMMER),
            "dirHeader": js_regex(readers._DIR_HEADER),
            "dirRow": js_regex(readers._DIR_ROW),
        },
        "columns": {
            "path": readers._PATH_COLUMNS, "folder": readers._FOLDER_COLUMNS,
            "name": readers._NAME_COLUMNS, "size": readers._SIZE_COLUMNS,
            "date": readers._DATE_COLUMNS, "isDir": readers._ISDIR_COLUMNS,
            "deleted": readers._DELETED_COLUMNS, "chainsaw": readers._CHAINSAW_COLUMNS,
            "created": readers._CREATED_COLUMNS, "born": readers._BORN_COLUMNS,
            "changed": readers._CHANGED_COLUMNS, "accessed": readers._ACCESSED_COLUMNS,
            "mft": readers._MFT_COLUMNS,
        },
        "severities": {str(k): v for k, v in listings.SEVERITIES.items()},
        "statuses": {str(k): v for k, v in listings.STATUSES.items()},
        "statusWords": listings._STATUS_WORDS,
    }


def render(table: dict | None = None) -> str:
    body = ",\n".join(f"{json.dumps(k)}: {json.dumps(v)}" for k, v in (table or rules()).items())
    return ("// Generated by tools/build_static.py from the Python source. Do not edit.\n"
            '"use strict";\n'
            f"window.JEB_RULES = {{\n{body}\n}};\n")


# ---------------------------------------------------------------- offline copies

OFFLINE = ROOT / "tools" / "offline"
# What worker.js needs to start. An offline copy brings its own rules, already
# applied, so the keyword lists and name lists stay out of it. "index" is only
# for the Help menu: the built-in rules with their levels.
_KEPT_RULES = ("regex", "fileKinds", "contents", "confidence", "severities", "statuses", "statusWords")
_EMPTY_RULES = {"patterns": [], "detectors": [], "folderDetectors": [], "extensions": [], "firstNames": [],
                "notSurnames": [], "columns": {}, "regions": [], "defaultRegions": []}


def _sha(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii") + "'"


def offline_page() -> str:
    """The single HTML file an offline copy is made from, with a mark where the results go.

    Its security policy names each script and the style sheet by hash, so
    nothing else can run in it, and allows no requests at all.
    """
    web = ROOT / "web"
    full = rules()
    style = (web / "explorer.css").read_text(encoding="utf-8")
    scripts = [
        (web / "visuals.js").read_text(encoding="utf-8"),
        (web / "explorer.js").read_text(encoding="utf-8"),
        render({**{k: full[k] for k in _KEPT_RULES}, **_EMPTY_RULES,
                "index": {"rows": listings.label_index(pii.BUILTIN_PATTERNS), "countries": full["regions"]}}),
        (ROOT / "docs" / "worker.js").read_text(encoding="utf-8"),
        (OFFLINE / "viewer.js").read_text(encoding="utf-8"),
    ]
    look = (web / "look.js").read_text(encoding="utf-8")  # in the head, so the first thing drawn is the right colour
    for text in (style, look, *scripts):
        # Any of these would end the element early, or change how it is read.
        if re.search(r"</(script|style)|<!--|<script", text, re.IGNORECASE) or listings.PACK_MARK in text:
            raise SystemExit("A file that goes into the offline page holds </script, </style, <script, <!-- or the pack mark.")
    policy = (f"default-src 'none'; script-src {' '.join(_sha(s) for s in (look, *scripts))}; style-src {_sha(style)}; "
              "worker-src blob:; connect-src 'none'; img-src 'none'; form-action 'none'; base-uri 'none'")
    page = (OFFLINE / "shell.html").read_text(encoding="utf-8")
    for mark, text in (("{{CSP}}", policy), ("{{STYLE}}", style), ("{{LOOK}}", look),
                       ("{{SCRIPTS}}", "\n".join(f"<script>{s}</script>" for s in scripts))):
        if page.count(mark) != 1:
            raise SystemExit(f"tools/offline/shell.html must hold {mark} once.")
        page = page.replace(mark, text)
    if page.count(listings.PACK_MARK) != 1:
        raise SystemExit(f"tools/offline/shell.html must hold {listings.PACK_MARK} once.")
    return page


def offline_js(page: str) -> str:
    head, _, tail = page.partition(listings.PACK_MARK)
    return ("// Generated by tools/build_static.py. Do not edit.\n"
            "// The page an offline copy is made from, either side of where the results go.\n"
            '"use strict";\n'
            f"window.JEB_OFFLINE = {json.dumps([head, tail])};\n")


# The file browser is written once, in web/, and copied to where it is served.
SHARED = ("look.js", "visuals.js", "explorer.js", "explorer.css", "learn.js")
LOCAL = ("review.html", "review.js")
# Only the website reads collections, so only it shows the Toolkit.
SITE = ("toolkit.js", "toolkit.css")


def shades(css: str) -> str:
    """The colours at the top of explorer.css, for the local app's own page."""
    part = re.search(r":root, \[data-look=.*?(?=/\* end of shades \*/)", css, re.S)
    if not part:
        raise SystemExit("explorer.css must start with its shades, up to a line that says end of shades.")
    return "/* Generated by tools/build_static.py from web/explorer.css. Do not edit. */\n" + part[0]


def outputs() -> dict[Path, str]:
    """Every generated file and what it should hold."""
    web = ROOT / "web"
    files = {OUTPUT: render()}
    for name in SHARED + SITE:
        files[OUTPUT.parent / name] = (web / name).read_text(encoding="utf-8")
    # "npm run build" empties web/ and fills it from frontend/public/, so everything in web/ has to be there too.
    for name in SHARED + SITE + LOCAL:
        files[ROOT / "frontend" / "public" / name] = (web / name).read_text(encoding="utf-8")
    # What the collector picks up, and its words for turning something off, as its own lists have them, for the
    # Evidence page. The page shows a turn-off command only when it is one of these.
    picks, stays = (json.loads((ROOT / "collector" / name).read_text(encoding="utf-8")) for name in ("targets.json", "persist.json"))
    off = [text for _, text, _ in stays["kinds"].values()] + [stays["words"]["unsafe"]]
    files[OUTPUT.parent / "targets.js"] = ("// Generated by tools/build_static.py from collector/targets.json and persist.json. Do not edit.\n"
                                           f'"use strict";\nwindow.TRAWL_TARGETS = {json.dumps(picks, ensure_ascii=False)};\n'
                                           f'window.TRAWL_OFF = {json.dumps(sorted(set(off)), ensure_ascii=False)};\n')
    files[ROOT / "frontend" / "src" / "shades.css"] = shades((web / "explorer.css").read_text(encoding="utf-8"))
    page = offline_page()
    files[web / "offline.html"] = page
    files[ROOT / "frontend" / "public" / "offline.html"] = page
    files[OUTPUT.parent / "offline.js"] = offline_js(page)
    return files


def out_of_date() -> list[Path]:
    # read_text turns CRLF into LF, so a Windows checkout still compares equal.
    return [p for p, text in outputs().items() if not p.is_file() or p.read_text(encoding="utf-8") != text]


def main(argv: list[str]) -> int:
    old = out_of_date()
    if "--check" in argv:
        for path in old:
            print(f"{path.relative_to(ROOT)} is out of date. Run: python tools/build_static.py", file=sys.stderr)
        return 1 if old else 0
    for path in old:
        path.parent.mkdir(exist_ok=True)
        path.write_text(outputs()[path], encoding="utf-8", newline="\n")
        print(f"Wrote {path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
