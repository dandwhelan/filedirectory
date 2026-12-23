"""How sure a match is.

A match says a word in a file's name, or in a folder above it, points to a kind
of record. It does not say how good that evidence is: "bank" in a folder five
levels up is weaker than "bank statement" in the name of a PDF. Five things are
weighed, and the points add up to a confidence from 0 to 6 (never more):

  where     2  the file's own name
            1  the folder the file is in
            0  a folder further up
  what      3  an ID number or an email address
            2  a phrase, a code with a digit in it (P45), or a number plate
            1  one word of six letters or more, or a person's name
            0  one short word (bank, cv, hr)
  type      1  a document, spreadsheet, email or picture
  agreement 1  a second rule matched too, or the name and a folder say the same
  alone     1  the name is nothing but the term: a folder called HR, not
               "HR lunch menu" (rules only, not detectors)

5 and 6 are called Strong, 3 and 4 Fair, and 0 to 2 Weak. The confidence bar
is the fewest points a match needs to be counted.

A file keeps its points plus one as ``confidence``, so 0 can mean "no match, or
not worked out", and the five answers packed into ``why`` so the page can say
what counted. ``docs/worker.js`` does the same sums: change both.
"""

from __future__ import annotations

from . import pii

MOST = 6
LEVELS = {3: "Strong", 2: "Fair", 1: "Weak"}
STRONG_FROM, FAIR_FROM = 5, 3

# What a detector's match is worth. One that is not listed finds an ID number
# or an email address, which is hard to hit by accident.
DETECTOR_POINTS = {
    "Person's name in file name": 1,
    "Folder named after a person": 1,
    "Vehicle registration in file name": 2,
    "Folder named after a vehicle": 2,
}
ID_POINTS = 3

# The kinds of file a record is usually kept in (keys of pii.FILE_KINDS).
FITTING_KINDS = ("documents", "spreadsheets", "email", "images")
FITTING = frozenset().union(*(pii.FILE_KINDS[kind][1] for kind in FITTING_KINDS))


# Points for a rule's search term: 2 a phrase or a code, 1 a long word, 0 a short one.
specific = pii.keyword_weight


def pack(where: int, what: int, fits: bool, agrees: bool, alone: bool = False) -> int:
    """The five answers as one small number, to keep with a file."""
    return where | what << 2 | bool(fits) << 4 | bool(agrees) << 5 | bool(alone) << 6


def unpack(why: int) -> tuple[int, int, int, int, int]:
    return why & 3, why >> 2 & 3, why >> 4 & 1, why >> 5 & 1, why >> 6 & 1


def points(why: int) -> int:
    return min(MOST, sum(unpack(why)))


def level(points: int) -> int:
    """3 Strong, 2 Fair or 1 Weak."""
    return 3 if points >= STRONG_FROM else 2 if points >= FAIR_FROM else 1


def words(points: int) -> str:
    """As a download says it: "Fair, 4 of 6"."""
    return f"{LEVELS[level(points)]}, {points} of {MOST}"


def bar(value: object) -> int:
    """The fewest points that count, from a query string: 0 counts every match."""
    text = str(value or "")
    return int(text) if text.isdigit() and int(text) <= MOST else 0


def table() -> dict:
    """What docs/worker.js needs to do the same sums."""
    return {"most": MOST, "strongFrom": STRONG_FROM, "fairFrom": FAIR_FROM, "detectors": DETECTOR_POINTS,
            "id": ID_POINTS, "fits": sorted(FITTING)}
