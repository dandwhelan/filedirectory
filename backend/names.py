"""Spot people, vehicles and ID numbers written into a file name.

This is a heuristic. It knows common UK first names only, so it misses
unusual names and will sometimes flag a business that is named after a person.
"""
from __future__ import annotations

import re

from .pii import VRM

# First names that are also everyday words, months, places or car makes
# (Will, May, Bill, Grant, Chelsea, Mercedes, Reg...) are left out on purpose.
FIRST_NAMES = frozenset("""
aaron abbie abdul abigail adam adrian aidan aimee alan alastair albert alex alexander alexandra alfie alfred ali
alice alicia alison alistair allan allison amanda amber amelia amy andrea andrew andy angela angus anita ann anna
anne annette annie anthony antony arthur ashley ashleigh audrey barbara barry beatrice becky ben benjamin bernadette
bernard beth bethany beverley bob bradley brandon brenda brendan brian bridget bryan callum cameron carl carly carol
caroline carolyn catherine cathy charles charlie charlotte cheryl chloe chris christian christina christine
christopher claire clare clive colin connor conor craig damian damien daniel danielle danny darren dave david dawn
deborah debbie declan denise dennis derek diana diane dominic donald donna doreen dorothy douglas duncan dylan eddie
edward eileen elaine eleanor elizabeth ellen ellie elliot elliott emily emma eric erin ethan evan evelyn ewan fiona
frances francesca francis fred frederick gareth garry gary gavin gemma geoff geoffrey george georgina gerald gerard
gillian gina glen glenn gordon graeme graham greg gregory gwen hannah harriet harry harvey hassan hayley heather
helen henry hilary holly howard hugh iain ian imran irene isaac isabel isabella jack jackie jacob jacqueline jade
jake james jamie jan jane janet janice jasmine jason jean jeff jeffrey jemma jennifer jenny jeremy jerry jess jesse
jessica jill jim jimmy joan joanna joanne jodie joe joel john johnny jon jonathan jordan joseph josh joshua joyce
judith julia julian julie june justin karen karl kate katherine kathleen kathryn katie katy kay keith kelly kelvin
ken kenneth kerry kevin kieran kim kirsten kirsty kyle laura lauren laurence lawrence leah leanne lee leigh leo leon
leslie lesley lewis liam linda lindsay lindsey lisa liz lorna lorraine louis louise lucy luke lydia lynda lynn lynne
madeleine malcolm marc marcus margaret maria marie marilyn marion martin martyn mary mathew matt matthew maureen
maxine megan mel melanie melissa michael michelle mick mike mohammad mohammed molly muhammad nadia naomi natalie
natasha nathan neil niall nicholas nick nicky nicola nigel noel norman oliver olivia oscar owen pamela patricia
patrick paul paula pauline peter phil philip phillip philippa rachael rachel ralph rebecca rhys richard rob robert
roberta robin roger ronald rory rosemary rosie ross roy russell ruth ryan sally sam samantha samuel sandra sara sarah
scott sean shane shannon sharon shaun sheila shirley simon sophia sophie stacey stanley stella stephanie stephen
steve steven stewart stuart susan suzanne sylvia tanya tara ted terence teresa terry thomas tim timothy tina toby
todd tom tony tracey tracy trevor valerie vanessa vera veronica vicky victoria vincent wayne wendy wesley william
yasmin yvonne zachary zoe
""".split()) - {"june", "jan", "dawn", "jean"}

_NOT_SURNAMES = frozenset("""
and the for from with ltd limited plc llp inc group company motors motor cars car vans garage service services sales
parts accounts account invoice invoices inv credit statement bonus commission comm comms report summary sheet copy
file files folder new old used final draft signed scan scanned email emails letter form list request payment
payments expenses holiday sick pension payroll salary wages payslip contract bank cash stock month week year budget
january february march april may june july august september october november december jan feb mar apr jun jul aug
sep sept oct nov dec monday tuesday wednesday thursday friday saturday sunday road street lane avenue house park hall
north south east west line dealer retail finance insurance leasing rental systems solutions engineering tyres paints
specialist specialists bosch associates consulting recruitment solicitors foundation hospital school college university club hotel transport
""".split())

_WORD = re.compile(r"[^\W\d_](?:[^\W\d_]|['\u2019-](?=[^\W\d_]))*")
_NINO = re.compile(r"(?<![A-Za-z0-9])[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D](?![A-Za-z0-9])", re.I)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")


def person_in(stem: str) -> str:
    """Return "First Last" if the name holds one, else ""."""
    words = _WORD.findall(stem.replace("_", " "))
    for first, last in zip(words, words[1:]):
        if (
            first[0].isupper() and last[0].isupper() and len(last) >= 3
            and first.lower() in FIRST_NAMES
            and last.lower() not in _NOT_SURNAMES
        ):
            return f"{first} {last}"
    return ""


# National ID numbers written into a file name. Only formats that are hard to
# hit by accident are here: a bare run of nine digits could be anything.
_SSN = re.compile(r"(?<![A-Za-z0-9-])(?!000|666|9[0-9][0-9])[0-9]{3}-(?!00)[0-9]{2}-(?!0000)[0-9]{4}(?![A-Za-z0-9-])")
_PAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{3}[ABCFGHJLPT][A-Z][0-9]{4}[A-Z](?![A-Za-z0-9])")
_CPF = re.compile(r"(?<![A-Za-z0-9.])[0-9]{3}[.][0-9]{3}[.][0-9]{3}-[0-9]{2}(?![A-Za-z0-9])")
_NIE = re.compile(r"(?<![A-Za-z0-9])[XYZ][0-9]{7}[A-HJ-NP-TV-Z](?![A-Za-z0-9])", re.I)
_CODICE_FISCALE = re.compile(
    r"(?<![A-Za-z0-9])[A-Z]{6}[0-9]{2}[A-EHLMPRST][0-9]{2}[A-Z][0-9]{3}[A-Z](?![A-Za-z0-9])", re.I)
_SV_NUMMER = re.compile(
    r"(?<![A-Za-z0-9])[0-9]{2}(?:0[1-9]|[12][0-9]|3[01])(?:0[1-9]|1[0-2])[0-9]{2}[A-Z][0-9]{3}(?![A-Za-z0-9])")


def _found(pattern: re.Pattern, term: str):
    return lambda s: term if pattern.search(s) else ""


# (rule label, category, severity, score, function returning the match or "",
#  country code, or "" to run whatever countries are switched on)
DETECTORS = (
    ("NI number in file name", "Government ID", 3, 46, _found(_NINO, "NI number"), "GB"),
    ("Email address in file name", "Contact information", 2, 24, _found(_EMAIL, "email address"), ""),
    ("Person's name in file name", "Named people", 2, 23, person_in, ""),
    ("Vehicle registration in file name", "Vehicle records", 1, 12, _found(VRM, "registration"), "GB"),
    ("US Social Security number in file name", "Government ID", 3, 46, _found(_SSN, "SSN"), "US"),
    ("Indian PAN in file name", "Government ID", 3, 44, _found(_PAN, "PAN"), "IN"),
    ("Brazilian CPF in file name", "Government ID", 3, 46, _found(_CPF, "CPF"), "BR"),
    ("Spanish NIE in file name", "Government ID", 3, 44, _found(_NIE, "NIE"), "ES"),
    ("Italian codice fiscale in file name", "Government ID", 3, 46, _found(_CODICE_FISCALE, "codice fiscale"), "IT"),
    ("German social insurance number in file name", "Government ID", 3, 44,
     _found(_SV_NUMMER, "Sozialversicherungsnummer"), "DE"),
)

# The same idea for folder names. "Smith - AB12 CDE" is usually one customer's
# or one employee's paperwork, whatever the files inside are called.
FOLDER_DETECTORS = (
    ("Folder named after a person", "Named people", 2, 26, person_in, ""),
    ("Folder named after a vehicle", "Vehicle records", 2, 25, _found(VRM, "registration"), "GB"),
)


# What each detector looks for, in the words the Help index uses.
NOTES = {
    "NI number in file name": "A National Insurance number, such as AB123456C.",
    "Email address in file name": "An email address, such as a@example.org.",
    "Person's name in file name": "A common first name followed by a surname, such as Jane Example.",
    "Vehicle registration in file name": "A number plate, such as AB12 CDE.",
    "US Social Security number in file name": "A Social Security number, such as 123-45-6789.",
    "Indian PAN in file name": "A PAN, such as ABCPE1234F.",
    "Brazilian CPF in file name": "A CPF number, such as 123.456.789-09.",
    "Spanish NIE in file name": "An NIE number, such as X1234567L.",
    "Italian codice fiscale in file name": "A codice fiscale, such as RSSMRA85T10A562S.",
    "German social insurance number in file name": "A Sozialversicherungsnummer, such as 12150385A123.",
    "Folder named after a person": "A folder called by someone's first name and surname, such as Jane Example.",
    "Folder named after a vehicle": "A folder called by a number plate, such as AB12 CDE.",
}


def for_regions(table: tuple, on: object = None) -> tuple:
    """The detectors to run: the general ones and those of the countries in ``on``.

    ``None`` means every country.
    """
    return table if on is None else tuple(d for d in table if not d[5] or d[5] in on)
