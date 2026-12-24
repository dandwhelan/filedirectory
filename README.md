# Trawl

**Personal data triage for file listings.**

Trawl takes a list of the files and folders on a drive or share (a JSON export, an `$MFT`, a CSV or `dir` output) and shows where personal data (PII) is likely to be, so you know which folders to check first. It judges by file and folder names alone and never opens a file. It runs as a local web app.

Formerly called JSON Export Browser.

![The file browser showing folders ranked by how many sensitive files they hold](screenshots/file-browser.png)

Every screenshot on this page uses made-up data.

## Features

- **Dashboard** — grid of import cards with PII score badges, file counts, and sizes; searchable and sortable by name, date, PII score, or size; one-click Print (browser save-as-PDF) and Compare
- **Import** — drag-and-drop or file picker; schema validation rejects non-conforming JSON; overwrite confirmation flow
- **Export detail view** — interactive file tree, stat cards, and PII findings table with filtering, sorting, and JSON/CSV export
- **Compare two exports** — side-by-side diff showing added, removed, and resized paths, with a net-size-delta summary
- **Settings** — edit, disable, or add PII patterns (label, category, severity, weighted score, keyword list) through the UI; "Rescan all" applies new rules to existing imports
- **Countries** — tick the countries whose records could be in the data. Each adds its own terms and ID numbers (P45, Lohnabrechnung, CPF). Twelve countries are built in; see [Countries](#countries)
- **Tunable scoring** — change the weights behind the 0–100 score and the Medium and High thresholds in Settings; "Explain score" shows how likely each type of record (HR, payroll, health) is to be present, and the file browser shows the same for each folder
- **Charts** — donut chart for file type distribution, horizontal bar chart for PII categories by weighted score
- **Whole-drive listings** — import an `$MFT`, CSV, `dir` output or path list with millions of files at `/review.html`; filter the results by sensitivity, type of data, year and file type
- **Investigate** — the same listing read for signs of an intrusion: tools that ran, remote access, saved passwords and more, on a time line with a checklist; see [Investigate](#investigate)
- **Evidence and Report** — the browser-only version also reads a KAPE, CyLR or Velociraptor collection inside the tab (change journal, Prefetch, registry, event logs, SRUM, shortcuts, browser history, remote tool logs and more), joins what every record says about a file into one story, and saves a case report; see [Evidence](#evidence-reading-a-collection)
- **Collector** — a PowerShell script and a small Go program that gather those records from a Windows machine into one zip; see [`collector/`](collector/README.md)
- **Expanded PII detection** — keyword-based patterns across 12 categories (legal, government ID, personal identifiers, contact info, tax/payroll, financial, health, employment, education, credentials, IT security) with density-weighted scoring. Patterns live in SQLite and are editable.
- **Startup skip** — `data/*.json` files are hashed on startup; unchanged files are skipped (no reimport), keeping boot fast even with a large `data/` directory
- **SQLite database** — all imported exports stored with full tree and PII signals; enables fast listing, searching, and querying across imports
- **Dark / light mode** — toggle in the top nav; respects system preference on first visit
- **Keyboard shortcuts** — `?` opens a cheatsheet; `g d / g s / g c` navigate to dashboard / settings / compare; `⌘K` or `/` focuses search
- **Error boundary + toasts** — graceful error UI and non-blocking notifications
- **Single-command startup** — `python3 app.py` serves the pre-built React frontend and API

## Whole-drive listings

Open <http://127.0.0.1:8000/review.html> to work with a full file server listing.
It is built for millions of files and shows, by folder, what kind of data the
file and folder names point to.

It works like the file browser on your computer: folders on the left, what is
inside in the middle, details on the right. The Folders and Details buttons
close and open the side panels, and Details starts closed on a small screen. The
same folder can be shown as a list, tiles, or one of these:

| View | Shows |
| ---- | ----- |
| Bubbles | Folders inside folders, coloured by sensitivity |
| Blocks | Folders left to right; a taller block holds more |
| Dots | Every dot is a group of files; regroup by sensitivity, type or year |
| Years | When each type of data was last changed |
| Types | Each likely type of data, with counts and sizes |

It reads any of these, zipped or not, and works out which one it has been given:

| Source | How to make it |
| ------ | -------------- |
| `$MFT` parsed by MFTECmd | `MFTECmd.exe -f "C:\evidence\$MFT" --csv "C:\evidence" --csvf mft.csv` |
| `$MFT` records flagged by Chainsaw | the `mft.csv` from a Chainsaw hunt. It lists only the records Chainsaw flagged, not every file, and Trawl says so when it reads one |
| CSV with a path column | `tools/Get-FileListing.ps1 -Path D:\Share -OutFile C:\Temp\listing.csv` |
| `dir /s` output | `dir "D:\Share" /s /a-d /-c > listing.txt` |
| Bodyfile | `bodyfile/bodyfile.txt` in a UAC collection of a Linux machine, or `fls -m` from The Sleuth Kit |
| Text list of paths | `dir "D:\Share" /s /b /a-d > listing.txt` or `find /srv/share -type f` |
| JSON | the export format below, or PowerShell `ConvertTo-Json` |

The import page has these commands with copy buttons. Large
files import faster from the command line:

```bash
python3 import_listing.py mft.csv --name "File server D"
```

To mark files that other evidence shows were copied, add `--status-csv` (a CSV
with `Path` and `Status` columns) or `--status-folder "Share\Finance=Copied"`.
Statuses are `Copied`, `Probably copied` and `Not reached`.

### Choosing folders

Each folder in the tree has a tick box. Untick a folder to
leave it, and everything below it, out of every total, list and download. You
can tick any subfolder back on. The choice is saved with the listing. If some
files are marked as copied, **Only folders with copied files** ticks those for
you.

Uploads through the page are limited to 4 GB (`JEB_MAX_LISTING_MB`, default
4096). There is no set limit on the number of files, and
`import_listing.py` has no size limit.

### Help and the tour

The **Help** menu at the top of the file browser has two things. **Take the
tour** is a click-through: it rings each part of the page in turn and says what
it is for, and the page stays usable underneath so each part can be tried on
the spot. **How it works** is the same in writing: what the five labels mean,
how to use the page, and how a file gets its label. Both are in the server
version, the browser-only version and every offline copy.

The first time someone opens the file browser, a small card in the corner
offers the tour. The answer is remembered in that browser, so it is asked once.

![The tour pointing at the details pane](screenshots/tour.png)

### Light and dark

The sun or moon button at the top goes between light and dark. The arrow beside
it has four dark shades, none of them black: Slate, Graphite, Pine and Plum. It
follows the device until one is picked, and the choice is remembered in that
browser.

![The Toolkit in Slate, with the list of shades open](screenshots/shades.jpg)

### Reading the results

Each match says whether it came from the file's own name or only from a folder
above it. Reviewers can record a decision per folder. Decisions are never
overwritten, so the log is an audit trail. Folder, file and review lists
download as CSV.

Search results have one row of filters: sensitivity, group, type of data, last
changed, file type and where the match was found. **Group** takes every rule
of one kind together, so "Government ID" lists passports, driving licences and
national ID numbers in one view. **File type** groups the
extensions (documents, spreadsheets, email, pictures, archives, databases, audio
and video, everything else), so "high sensitivity spreadsheets in HR" is two
choices. The filters combine, and the CSV download follows them.

![Search results filtered to spreadsheets](screenshots/file-type-filter.png)

Every file gets one of five labels. **High**, **Medium** and **Low** mean a
rule matched. **No match** means the file is a kind that can hold personal
records, such as a document or a spreadsheet, but nothing in its name or its
folders points to any. It could still hold some. **System or program** covers
file types that do not hold personal records.

A picked file also gets a **Likely contents** line: a guess at the form of
what is inside, from the file's type, its size and the group its name matched.
A 3 MB Word file that matched a driving licence rule reads "A document with
pictures or scans pasted in. Possibly showing ID documents", while a 40 KB one
reads as text with no pictures. A 30 MB spreadsheet reads as hundreds of
thousands of rows, a 15 KB one as a small sheet or a template. The size bands
are rough working figures, the line never changes a file's label, and it is
left out when the listing has no sizes or the type says nothing.

![A file's details with a Likely contents line](screenshots/likely-contents.png)

A folder's details add the same guess up under **What is likely inside**: one
row for each pairing, such as "Photos and scans showing ID documents" or "Large
sheets about pay or tax details", with the number of files, most sensitive
first. Each sensitivity level has its own row, so ordinary invoices are listed
as Low "Text documents about invoices", apart from the bank and card details in
the same group. The first six rows are shown, with a link to show the rest.
Only files whose name matched a rule are counted, and each counts once.
Click a row to list exactly those files. The **Likely contents** filter above
the results does the same for one kind, such as every mailbox or every zip
bundle in the folder, matched or not.

![A folder's details with What is likely inside](screenshots/likely-contents-folder.png)

Results are based on names, types and sizes only. No file is opened. They are a
guide to what to check and do not prove what a file contains.

### Confidence bar

A match says a word points to a kind of record. Its **confidence** says how good
that evidence is, from 0 to 6 points:

| | Points |
| --- | --- |
| Where the word is | 2 in the file's own name, 1 in the folder the file is in, 0 in a folder further up |
| What the word is | 3 an ID number or email address, 2 a phrase, a code such as P45 or a number plate, 1 one longer word or a person's name, 0 one short word such as "bank" |
| The type of file | 1 for a document, spreadsheet, email or picture |
| Agreement | 1 when a second rule matched too, or the name and a folder say the same |
| Nothing else in the name | 1 when the name is nothing but the word: a folder called HR, not "HR lunch menu" |

5 and 6 are **Strong**, 3 and 4 **Fair**, less than that **Weak**. Three small
bars beside a file's type show which, and the Details panel lists where the
points came from.

The **Confidence** slider above the list sets the fewest points a match needs.
The columns over it show how many matches have each number of points. Matches
below the bar count as no match everywhere: totals, folder badges, charts,
likelihood, filters, CSV downloads and offline copies. Nothing is thrown away.
**left out** beside the slider lists them, each still saying what it matched,
and moving the bar back counts them again. Sensitivity and confidence are
separate: "bank" in a folder five levels up is still a Medium match, but a weak
one. Investigate does not follow the bar.

![The confidence bar at 3 points, with the matches it leaves out](screenshots/confidence-bar.jpg)

A listing imported before this needs **More → Re-apply search terms** once, to
work the points out.

### Offline copy

**Download → Offline copy** saves one HTML file with the file browser and the
results inside it. Whoever receives it double-clicks it. It needs no server, no
install and no internet, and the page is not allowed to make any network
request. It holds the ticked folders only, with every file's label, matching
rule, matched word and confidence, the folder decisions, and the confidence bar
where it stood. The viewer is about 190 KB, and
the made-up 5,000-file example adds about 100 KB.

![An offline copy opened straight from disk](screenshots/offline-copy.png)

An offline copy holds every file name, so treat it like the listing itself. It
is a snapshot: the labels in it do not change when the rules do, and decisions
cannot be added to it.

### Investigate

The **Triage | Investigate** switch at the top reads the same listing for signs
of an intrusion. It looks for about 95 kinds of file that an investigator asks
about, grouped by the question each one helps to answer:

| Question | Examples |
| -------- | -------- |
| Tools that ran | Prefetch files for known attack tools, PowerShell history, programs and scripts in temporary folders, a renamed copy of `finger.exe` |
| Left the network | rclone and its settings, MEGA, WinSCP, large archives in staging folders, SRUM, browser history |
| Remote access | AnyDesk, TeamViewer, ScreenConnect, the RDP picture cache, OpenSSH |
| Persistence | Scheduled tasks, Startup folders, the WMI repository, browser extensions |
| Devices and drives | The USB set-up log, recent shortcuts, jump lists |
| Passwords and keys | Chrome and Edge `Login Data`, `Cookies` and `Local State`, Firefox `logins.json`, Windows Credential Manager, cloud and SSH keys, password vaults |
| Logs and traces | Event logs, Recycle Bin records, Defender detections, programs whose created time may have been set back |

There are rules for Linux and NAS listings too: shell history, cron, systemd
units, SSH keys and programs in `/dev/shm`.

![Findings on a time line, one row for each question, with a checklist](screenshots/investigate.jpg)

Findings are drawn on a time line with one row for each question, or as one
cluster for each question. The time line zooms from years down to a single
minute: scroll over it, double-click, or use **+** and **−**, and drag to move
along it. Dragging along the days underneath picks a stretch too. **Month**,
**Day**, **Hour** and **Minute** jump straight to that much time around the
middle of the view, and the trail above the lanes (All dates, March 2026,
Sat 14 Mar, 01:35 to 02:35) says where you are: click a step to go back out to
it. Up close, the findings in view are also listed in the order they happened.
Each finding gives its times, what it shows, what it cannot show and what to do
next. The checklist has one line for each kind of file found: tick it
once it has been looked at. The server keeps the ticks with the listing's name.

**Dates.** A machine's findings go back to the day it was installed. **Last 7,
30 or 90 days**, or a first and a last date of your own, keep the time line, the
list and **Next** to the days that matter. A finding stays when any record of it
is in those dates, so a tool copied on years ago and run last week is still
there, placed at the time it ran. One with no date at all is kept and counted.
The browser-only version's report covers the same dates and says how many
findings it leaves out.

**Relevant and Not relevant.** Press **Relevant** on a finding that is part of
what happened, with a note if you like. Press **Not relevant** on one you can
explain. It moves to a list of its own, from which it can be put back. The
browser-only version's report lists the relevant ones first, whatever dates are
chosen, and those set aside apart with your reason, so nothing disappears
without a trace. The server keeps the marks with the listing's name, as it does
the ticks. The browser-only version keeps them until the tab is closed, or in a
file:

**Save review.** In the browser-only version this saves what you did by hand as
one small file: folders ticked, kinds checked, findings marked, notes and the
chosen dates. **Load review** puts it all back when the same listing or
collection is open, on this computer or a colleague's. If something else is
open, it says so and asks first. Nothing already marked is lost: where both have
a mark on the same finding, the later one stays, so two people can each take a
part and put them together. The file holds the listing's name and your notes,
and no file names, so keep it with the case.

A `$MFT`, raw or as an MFTECmd CSV, gives the most: created, last changed,
record changed and last opened times, the time the name was written, and
deleted records. Other formats give the times they have. A Chainsaw CSV holds
only the records Chainsaw flagged.

**Last opened.** A file's details show when it was last opened. Under the time
line, **Sensitive files opened** counts the High and Medium files by the day
they were last opened, and **List the files last opened in this period** opens
them in Triage. Windows keeps only the latest time and does not always keep it
up to date, and virus scans and backups move it.

In Triage, a file behind one of the stronger findings carries a badge, and
**Signs to investigate** in the side list counts them.

To see it without a listing of your own, open the browser-only version and
click **See a made-up break-in**. It offers seven: a pasted command (ClickFix),
an ASPX web shell on an IIS web site, Remote Desktop open to the internet, a
stolen VPN password, TeamViewer with a weak password, a fake invoice that
installs ScreenConnect, and a two-week one with everything in it. Each loads
5,000 made-up business files and the files that break-in left, with made-up
evidence of every kind Trawl reads beside them (a change journal, Prefetch,
Recycle Bin records, registry hives, event logs, SRUM, server access logs,
shortcuts, tasks, PowerShell and browser history, remote tool logs, and web
server logs for the web shell one), all telling the same story, and opens on the
time line. **The story** at the top says what happened, to check against
what was found.

Investigate reads names, sizes and times only. A name is not proof, because
tools are renamed, and a missing name does not prove a tool was never there. A
listing imported before this version has to be imported again. An offline copy
holds the triage results only.

### Evidence: reading a collection

The browser-only version also takes a collection: a zip, or a dropped folder,
from KAPE, CyLR or Velociraptor, or a `.tar.gz` from UAC. It finds these by their names and reads them
inside the tab, beside the file list:

| Record | Where it is | What it adds |
| ------ | ----------- | ------------ |
| Change journal | `C:\$Extend\$J` | Every file created, renamed or deleted over the last days or weeks, with the time, including files that are gone from the drive |
| Prefetch | `C:\Windows\Prefetch\*.pf` | Which programs ran, how many times, and the last eight times each ran |
| Recycle Bin records | `$I` files in `C:\$Recycle.Bin` | What was deleted, when, how big it was and where it had been |
| Registry hives | `SYSTEM`, `SOFTWARE`, `SAM`, `Amcache.hve`, and `NTUSER.DAT` and `UsrClass.dat` in each profile | Services, USB drives, programs set to start by themselves, which account ran what (UserAssist, BAM, ShimCache, Amcache), Remote Desktop use, folders opened (shellbags), file dialog history, typed addresses, the time zone, and saved PuTTY and WinSCP connections |
| SRUM | `C:\Windows\System32\sru\SRUDB.dat` | How much data each program sent and received, hour by hour, and under which account |
| User Access Logging | `C:\Windows\System32\LogFiles\Sum\*.mdb`, on Windows Server only | Each account and address that used the server's roles, such as file sharing, with the first day, the last day and a count, kept for up to two years |
| Event logs | `C:\Windows\System32\winevt\Logs\*.evtx` | Sign-ins and failed sign-ins, new accounts, services and tasks, PowerShell scripts, Remote Desktop, Defender finding or being turned off, BITS downloads, and logs being cleared |
| Shortcuts and jump lists | `Recent` in each profile | Files, folders and drives that were opened, including ones on USB drives and network shares |
| Scheduled tasks | `C:\Windows\System32\Tasks` | What is set to run by itself, its command, and who set it up |
| PowerShell history | `ConsoleHost_history.txt` in each profile | The commands each account typed |
| Browser history | `History` in any Chromium browser's profile (Chrome, Edge, Brave, Opera, Vivaldi and others), `places.sqlite` for Firefox and Tor | Downloads and where they came from, pages visited, searches |
| Web server logs | IIS and HTTPERR, Apache, nginx, Tomcat and Exchange, wherever each is installed | Web shells, attacks and whether they were answered, passwords guessed, and large amounts sent out through the site |
| Remote tool logs | AnyDesk, TeamViewer, Splashtop, Supremo, UltraViewer, Remote Utilities, Ammyy, LogMeIn, Action1, Level, Atera, RustDesk, RealVNC, TightVNC, UltraVNC, OpenSSH, ngrok, Cloudflare Tunnel, Tailscale | Who connected and when, files sent, commands run from the tool's console, tunnels opened |
| Settings files | `rclone.conf`, ScreenConnect, SimpleHelp, MeshAgent, NetSupport and RustDesk settings, `.rdp` files, SSH `known_hosts` and `authorized_keys`, FileZilla and WinSCP, `hosts` | Where a tool was set up to send to or who controls it, and saved connections |
| Windows' own text logs | `setupapi.dev.log`, the PCA lists in `C:\Windows\appcompat\pca`, Defender's `MPLog`, `pfirewall.log`, crash reports, PowerShell transcripts | USB drives being set up, programs started from the desktop, what Defender checked and found, crashes of programs from odd folders |

Trawl never reads the `SECURITY` hive or password hashes, and never shows a
password or key from a settings file such as `rclone.conf`: it says one is
there.

![The Evidence page: one question for each kind of record, and what was read](screenshots/evidence.jpg)

The five steps run across the top: **Evidence**, **Triage**, **Investigate**,
**Toolkit** and **Report**. Evidence asks one question for each kind of record ("How much
data each program sent"), says what was read, and marks what is missing as
**Not here** with where to find it. When the file list shows the machine never
had it (an empty Recycle Bin, a server's logs on a laptop) it says **None to
collect**, and why. **Add files** reads what is open again
together with more. It also lists what the registry says about the machine,
and the lists worth reading: typed commands, opened folders, searches, saved
connections.

No collection yet? [`collector/`](collector/README.md) has a PowerShell script
and a small Go program that copy these records from a Windows machine into one
zip: 95 kinds of record, listed in full on that page and under **Everything the
collector picks up** in Trawl. Both need to run as an administrator. Read that
page first: it says what they leave behind and what has not been tested.
Settings files that can hold a saved password or token
(`rclone.conf`, WinSCP and FileZilla settings, saved `.rdp` files) are left
behind unless asked for, and listed by path so you know to go back for them.

**Still set to run.** At the end the collector lists what is set to start by
itself on the machine and looks out of place: new services, hidden tasks,
startup entries, remote access programs, Defender told to look away. It says why
each stands out and how to turn it off, and never turns anything off itself.
Trawl shows the same list at the top of the Evidence page.

**Refresh and Back.** Back and Forward in the browser move between the places you
have been: a step, a folder, a tool, a file opened in it. After a refresh in
Chrome or Edge, Trawl opens the same files again and returns to where you were.
It keeps the browser's own pointers to the files, on this computer, and never the
files or what is in them. The browser may ask first whether
it can read them again. Firefox and Safari have no such pointers: choose the same
file again there and your place comes back. Made-up data comes back by itself.

**Opened before.** The start page lists the last ten listings and collections you
opened, in any tab, for seven days. Press one to go back to where you left it.
What you ticked and marked comes back too. What you typed, into a search or as a
note, is not kept on the list: Save review keeps your notes.

**Clear what Trawl keeps**, in the Help menu and on the start page, shows what is
on this computer and deletes it. In the browser-only version that is the list
above, the place in each and, if you tick it, your settings. A zip is unpacked
inside the browser and leaves nothing behind. The server keeps its listings in a
database until you delete them there, one at a time or all at once: the ticks,
marks and review log go too, and the space is given back to the disk. Neither
deletes the files you opened, a collector's zip or what you downloaded.

**Toolkit** opens each kind of record as a tool of its own: Prefetch, Amcache,
the change journal, sign-ins, browser history, data sent, USB drives, web logs,
everything set to start by itself, and so on. The first page puts them all on
one line of days, so a day when three of them light up together is easy to see.
In a tool you can search, filter by clicking, drag across the dates, sort, open
a row for all it says and save the list as CSV. Any collected file opens too: step
through a registry hive key by key, read an event log whole, open a browser's
own database, or see every file a program loaded. Passwords, keys, cookies and
tokens are shown as "(hidden)", and files that hold nothing else are not opened.

![The Toolkit: every kind of record on the same 42 days](screenshots/toolkit.jpg)

![One tool: every program with a Prefetch file, by when it last ran](screenshots/toolkit-prefetch.jpg)

What they say lands on the Investigate time line. The **Show** buttons pick
which records are on it (file list, journal, Prefetch, registry, event logs,
browser history and the rest), one or several at a time. A finding that has a
usual explanation, such as a driver that came with an installed program, is
folded under **Looks ordinary** with the reason beside it, and still counted.
The reason has to fit the whole path and the program's own name: a file called
`teams.exe` in a public folder is not ordinary.

- A finding gains what the evidence knows about that file: "Ran 14 times", the
  last runs, where it ran from, and when its name was created, renamed and
  deleted. Each run is a mark of its own.
- A name the journal still has, but the file list has lost, is a finding marked
  **Only in the change journal**. A file sent to the Recycle Bin is found at the
  place it was deleted from.
- Zoomed in to three days or less, the list under the time line shows
  everything in view in the order it happened, not just the findings: each
  file created, renamed or deleted, each program run. It can be filtered by
  name and by where it came from.
- A finding is one joined-up story: figures at the top (ran 14 times, sent
  7.1 GB, seen in 9 kinds of evidence), then **What happened, in order**, with
  each step tagged by the record that says so. Beside it, **What to do next**
  lists the questions an investigator asks (how often did it run, which
  account, how much did it send, where was it set up to send to, who connected
  with it, where did it come from) as **Already looked up for you**, with the
  record that answered it, or **Left for you to do** with the file to go and
  get. Buttons open the same records in the Toolkit.

  ![One finding: figures, what happened in order, and the questions answered or open](screenshots/finding.jpg)
- **Report** shows the case report as it will be saved, beside four
  downloads: the report (one HTML page to keep or print: in short, what was
  read, the stronger findings in the order they happened, and every finding
  under its question with what it shows, what it cannot show and what to do
  next), the time line as a CSV in the columns Timesketch reads (`datetime`,
  `timestamp_desc`, `message`), the findings with the checklist, and the
  offline copy.

  ![The Report page: the case report as it will be saved, beside the downloads](screenshots/report.jpg)

A small **?** sits beside the name of each kind of record: Prefetch, the change
journal, the Recycle Bin, event logs and the rest. It opens a short card: what
the record is, why it matters, what it cannot tell you, where it lives and how
to look at it yourself. Under a finding, **Check this yourself** names the file
to open and the tool to open it with, so nobody has to take Trawl's word for
it. Each card ends with links: the free tool that reads that record (Eric
Zimmerman's MFTECmd, PECmd, EvtxECmd and the rest), Microsoft's own page where
there is one, and where the file format is written up. The case report ends
with the same, for the records that case used. Both are in the local server's
Investigate page too.

The file list is the collection's `$MFT`. Without one, Triage lists only the
files that were collected, and the journal has names but not the folders they
were in. A zip with a password, and a `.7z`, `.rar` or `.tar.xz` collection, has
to be unpacked first. The browser keeps the newest 4.9 million journal changes.

A zip whose collection is in another zip inside it opens as it is, and so does
one packed with Deflate64, which Windows and KAPE use. If it holds collections
from more than one machine, Trawl says so and opens none of them, because they
would share one time line.

For a UAC collection of a Linux machine the file list is its bodyfile, so it is
every file on the machine. Trawl reads what it knows by name, such as web server
logs and SSH's `known_hosts`, and leaves UAC's other output alone. Files over
8 MB that it does not read are listed but cannot be opened from a `.tar.gz`:
unpack it and drop the folder to open those. A `.tar.gz` that was cut short opens
with what came before the cut, and says so.

The local server does not read evidence yet: this is the browser-only version
only. Each reader is a file in `docs/evidence/`, written for this and with no
library behind it. How far each has been checked:

| Reader | Checked against | Not checked |
| ------ | --------------- | ----------- |
| Change journal, Prefetch, Recycle Bin | Made-up files in the real formats; the Prefetch decompressor against data Windows compressed | A collection from a live machine |
| Registry | Windows' own offline registry library, on hives it wrote and on eight real ones, with their `.LOG` files put back: the same keys, times and values | A real `SAM`; network folders in shellbags |
| Event logs | `Get-WinEvent`, on two real exported logs and on made-up ones: the same events | Logs from a break-in |
| SRUM | Windows' own database engine: every row the same, on databases it built. One real `SRUDB.dat` reads without a fault | That real one against another tool; its log files are not read |
| User Access Logging | Windows' own database engine: every row the same, on databases it built with the tables the public write-ups describe | A database from a real server, so the real column types and layout are unconfirmed |
| Shortcuts, jump lists, tasks | Made-up files in the real formats | Files from a live machine |
| Browser history | Python's `sqlite3`: the same rows, on made-up files and two real profiles | Firefox and the less common browsers on a real machine |
| Web server logs | Made-up logs in each format | A log from a real server; Exchange's layouts are from its documentation and may differ |
| Remote tool logs and other text logs | Made-up logs in each format; every text file in one real collection opened | A real log from any remote tool. Several layouts come from partial descriptions, so a line may be missed. Logs of ScreenConnect, SimpleHelp, MeshAgent, Tactical RMM, NetSupport, GoTo and Radmin are named and can be opened, but not put on the time line |

A reader that cannot make sense of a file says so on the Evidence page and
reads the rest. Check anything that matters with the tool the **?** card names.

### Browser-only version

`docs/` holds a version with no server at all, suitable for GitHub Pages. The
file is read inside the browser tab and is not uploaded. It also reads a raw
`$MFT` directly. It does not save anything, so it has no copied-file status and
no review log. It can save an offline copy, which is the way to keep its
results. Its rules are generated from the Python ones:

```bash
python3 tools/build_static.py
```

It has no Settings page. The countries are chosen on the start page, under
"Countries to look for", and remembered in that browser.

![The start page of the browser-only version with the country list open](screenshots/browser-countries.png)

### Working with confidential data

| Variable | Use |
| -------- | --- |
| `JEB_DATA_DIR`, `JEB_DB_DIR` | Keep imports and the database in a case folder, outside this checkout |
| `JEB_TOKEN` | Require an access key. Loopback does not keep out other users logged on to the same machine |
| `JEB_DISABLE_UPDATES=1` | Turn off the in-app update |

## Tech stack

| Layer    | Technology                                       |
| -------- | ------------------------------------------------ |
| Backend  | Python 3 stdlib (`http.server`, `sqlite3`, `json`) |
| Frontend | React 19, TypeScript, Vite, Tailwind CSS v4       |
| Charts   | Recharts                                          |
| Icons    | Lucide React                                      |
| Database | SQLite (via Python `sqlite3`)                     |
| Storage  | `data/` directory (raw JSON backup) + `db/exports.db` |

## Quick start

```bash
python3 app.py
```

Open: <http://127.0.0.1:8000>

Any `.json` files already in `data/` are automatically imported into the database on startup.

### Network binding

By default the server binds to `127.0.0.1:8000` (loopback only). To listen on
another interface — e.g. to expose it via an Azure NSG allowlist or behind a
reverse proxy — set `JEB_HOST` / `JEB_PORT`:

```bash
# Listen on all interfaces (NSG / firewall does the IP filtering)
JEB_HOST=0.0.0.0 JEB_PORT=8000 python3 app.py

# Or bind to a specific NIC
JEB_HOST=10.0.1.42 python3 app.py
```

Set `JEB_TOKEN` whenever the app is reachable by anyone else. Without it, another
website open in the same browser may be able to send changes to the app.
`JEB_TOKEN` adds a shared access key, but there is no TLS or user accounts. For anything beyond localhost put it behind
an IP allowlist and a TLS-terminating proxy (Azure App Gateway, Front Door,
nginx, Caddy, …) and keep `JEB_HOST=127.0.0.1` so the proxy is the only path
in.

## Development setup

### Single command (recommended)

Start both the backend API and frontend dev server together:

```bash
# Option A: using npm (requires one-time npm install at root)
npm install
npm run dev

# Option B: using Python only (no extra root dependencies)
python3 dev.py
```

Both options start:
- **Backend** at `http://127.0.0.1:8000` (Python API + SQLite)
- **Frontend** at `http://localhost:5173` (Vite dev server with hot reload)

The Vite dev server proxies `/api` requests to the backend automatically.

### Manual (two terminals)

```bash
# Terminal 1: backend
python3 app.py

# Terminal 2: frontend
cd frontend
npm install
npm run dev
```

### Build for production

Compiles the React app into `web/`, which the Python server serves directly:

```bash
npm run build        # from root
# or
cd frontend && npm run build
```

## JSON export schema

Imported files must match this structure:

```json
{
  "company": "string (optional)",
  "folder": "string (optional)",
  "description": "string (optional)",
  "children": [
    {
      "name": "file-or-folder-name",
      "path": "full/path/to/item",
      "is_dir": true,
      "size": 0,
      "children": []
    }
  ]
}
```

### Concrete example

```json
{
  "company": "Acme Corp",
  "folder": "hr-share",
  "description": "Snapshot of the HR team share at 2026-04-01.",
  "children": [
    {
      "name": "employees",
      "path": "employees",
      "is_dir": true,
      "size": 0,
      "children": [
        {
          "name": "offer-letter-jane-doe.pdf",
          "path": "employees/offer-letter-jane-doe.pdf",
          "is_dir": false,
          "size": 184320,
          "children": []
        },
        {
          "name": "w2-2025-jane-doe.pdf",
          "path": "employees/w2-2025-jane-doe.pdf",
          "is_dir": false,
          "size": 98234,
          "children": []
        }
      ]
    },
    {
      "name": "policies",
      "path": "policies",
      "is_dir": true,
      "size": 0,
      "children": [
        {
          "name": "handbook.md",
          "path": "policies/handbook.md",
          "is_dir": false,
          "size": 42100,
          "children": []
        }
      ]
    }
  ]
}
```

Every node — file or directory — must include `name`, `path`, `is_dir`,
`size`, and `children` (use `[]` for files). `path` should be the full path
relative to the export root, with forward slashes. `size` is bytes (`0` is
fine for directories).

Ready-to-import examples live in [`data/examples/`](./data/examples). Copy
any of them into `data/` (or drop them on the dashboard) to see the UI
populated with realistic fixtures.

Files that do not match this schema are rejected with a descriptive error message.

## API endpoints

| Method   | Path                  | Description                                 |
| -------- | --------------------- | ------------------------------------------- |
| `GET`    | `/api/exports`        | List all imports with metadata               |
| `GET`    | `/api/export/<id>`    | Full detail: tree, PII signals, stats        |
| `GET`    | `/api/export/<id>/children` | Lazy tree children (paginated)        |
| `GET`    | `/api/export/<id>/search?q=` | Search names and paths inside an export |
| `GET`    | `/api/search?q=`      | Global search across all imports (names + paths)   |
| `GET`    | `/api/export/<id>/files-by-type?ext=` | All files of an extension    |
| `POST`   | `/api/import`         | Import a JSON file (`filename`, `content`, optional `overwrite`) |
| `DELETE` | `/api/export/<id>`    | Delete an import from DB and `data/`         |
| `GET`    | `/api/diff?a=&b=`     | Diff two exports (added / removed / size changes) |
| `GET`    | `/api/pii-patterns`   | List patterns                                |
| `POST`   | `/api/pii-patterns`   | Create a new pattern                         |
| `PUT`    | `/api/pii-patterns/<id>` | Update (full) or toggle (`{enabled}`)     |
| `DELETE` | `/api/pii-patterns/<id>` | Delete                                    |
| `POST`   | `/api/pii-patterns/reset` | Reset patterns to builtin defaults       |
| `GET`    | `/api/regions`        | Countries, whether each is on, and its rule count |
| `PUT`    | `/api/regions`        | Set the countries that are on (`{"enabled": ["GB", "DE"]}`) |
| `GET`    | `/api/label-index`    | Every rule that is on, with its section, level and country |
| `GET`    | `/api/scoring`        | Scoring weights in use, and the defaults     |
| `PUT`    | `/api/scoring`        | Set the scoring weights                      |
| `GET`    | `/api/export/<id>/explain` | Score breakdown and likelihood per type of record |
| `POST`   | `/api/pii-rescan`     | Recompute PII for all imports                |
| `POST`   | `/api/pii-rescan/<id>`| Recompute PII for one import                 |
| `GET`    | `/api/export?file=<name>` | Legacy: load raw JSON by filename        |

## PII detection

Detection is heuristic — it scans file/folder **names and paths only**, not file contents. Keyword patterns are organized into categories:

- Legal agreements (contracts, NDAs, terms of service)
- Government ID (passports, driver licenses, SSN, birth certificates)
- Personal identifiers (date of birth, biometrics, photo ID)
- Contact information (address books, email/phone lists)
- Tax & payroll (tax returns, payslips, salary, compensation)
- Financial accounts (banking, credit cards, invoices, equity)
- Health data (medical records, insurance claims)
- Employment records (reviews, terminations, offer letters)
- Education records (transcripts, student records)
- Sensitive personnel (background checks, screening)
- Credentials & secrets (API keys, passwords, certificates)
- IT security (audit logs, access control)

Matching works on whole words and treats underscores, dashes, dots, capitals and
numbers as word breaks, so `Payslip_JAN2024` matches `payslip`. A keyword that
starts with `-` is an exception: `-bonus credit` stops a rule matching "Bonus
Credit Note".

Accents are ignored, so `nomina` matches `nómina`, and a German umlaut can be
spelt out: `Kuendigung` matches `Kündigung`.

### Countries

General English terms (payslip, grievance, bank statement) are always on. Terms
that belong to one country are grouped into a pack, and a pack only takes part
while its country is ticked in **Settings → Countries**. Only the United Kingdom
is ticked to begin with. A choice you have already saved is kept.

**Help → What counts as High, Medium and Low** lists every section, its level
and the words looked for, for all twelve countries. It can be narrowed to one
country or searched for a word.

![Settings page with the Countries and Scoring cards](screenshots/settings-countries.png)

| Country | Examples of what its pack adds | ID number spotted in a file name |
| ------- | ------------------------------ | -------------------------------- |
| United Kingdom | P45, P60, HMRC, DBS check, V5C | National Insurance number, number plate |
| Ireland | PPSN, PRSI, Garda vetting, medical card | |
| France | bulletin de paie, carte vitale, arrêt maladie, RIB | |
| Germany | Lohnabrechnung, Personalakte, Krankmeldung, Kontoauszug | Sozialversicherungsnummer |
| Italy | busta paga, codice fiscale, certificato medico | Codice fiscale |
| Netherlands | loonstrook, BSN, personeelsdossier, ziekmelding | |
| Spain | nómina, DNI, vida laboral, baja médica | NIE |
| Canada | T4, SIN, record of employment, OHIP | |
| United States | SSN, W-2, 1099, HIPAA, I-9 | Social Security number |
| Brazil | holerite, CPF, carteira de trabalho, atestado | CPF |
| India | Aadhaar, PAN card, Form 16, relieving letter | PAN |
| Australia | TFN, superannuation, Centrelink, WWCC | |

Keep a country off unless its records could be in the data. Short national
codes are ordinary words elsewhere (Canada's SIN, Spain's NIE), so every extra
pack adds false matches. When two ticked countries share a term, such as P45
in the UK and Ireland, a file counts once.

Country rules are ordinary rules: once a country is ticked they appear in the
list in Settings with a country badge and can be edited, disabled or added to.
A new rule can be given a country, or left as "General (always on)". To add a
whole new country, add it to `REGIONS` and `PACKS` in `backend/regions.py`.

Not covered yet: first names outside the UK list, and languages written
without spaces between words (Chinese, Japanese, Thai), which whole-word
matching cannot handle.

### Score and likelihood

The risk score (0–100) of an import uses weighted pattern scores, category breadth, and density bonuses:

```
score = intensity × (rule scores ÷ files) + breadth × types found
        + min(density cap, density × matches ÷ files), up to 100
```

The six numbers (intensity 8, breadth 4, density 40, density cap 20, Medium
from 35, High from 70) can be changed in **Settings → Scoring**.

"Explain score" on an import also shows **how likely each type of record is to
be there**. A rule's score is read as the chance, out of 100, that one match on
it is the real thing. More matches on a rule raise that slowly, and separate
rules in the same category count as independent evidence. To make "HR" matches
count for more or less, change the score of the Employment records rules.

![Score breakdown with a likelihood bar for each type of record](screenshots/score-likelihood.png)

The file browser shows the same likelihood for every folder. Click a folder and
the Details panel lists "How likely each type is here" for that folder and
everything below it, in both the server and the browser-only version. There,
each file counts once, under its main type, and unticked folders are left out.

![A folder's details with a likelihood bar for each type of record](screenshots/folder-likelihood.png)

Click a likelihood row to list the files it counted, whichever rule matched
them. The list is the Group filter, so the other filters and the CSV download
work on it as usual.

![Every Government ID file in a folder, in one list](screenshots/group-filter.png)

Both numbers are for triage. They come from names alone and are not a compliance guarantee.

## Project structure

```
.
├── app.py                    # Thin launcher → backend.server.main
├── backend/                  # Python API package
│   ├── config.py             # Paths, host/port, limits
│   ├── db.py                 # SQLite + migrations
│   ├── pii.py                # Pattern engine (DB-backed), scoring, likelihood
│   ├── confidence.py         # How sure a match is: the points behind the confidence bar
│   ├── regions.py            # Country packs: each country's own terms
│   ├── readers.py            # Listing formats ($MFT CSV, CSV, JSON, dir, text)
│   ├── listings.py           # Whole-drive listings: import, sort, review, export, offline copy
│   ├── artefacts.py          # Investigate: the files an investigator asks about
│   ├── names.py              # People, number plates and national ID numbers in names
│   ├── importer.py           # Schema validation, store_export, startup sync
│   ├── handlers.py           # HTTP handler + route dispatch
│   └── server.py             # Main entry (ThreadingHTTPServer)
├── tools/                    # build_static.py, and offline/ (the offline copy's page)
├── tests/                    # stdlib unittest suite
├── data/                     # Raw JSON files (backup + startup sync source)
├── db/                       # SQLite database (auto-created, gitignored)
├── web/                      # Built React app (served by Python)
├── frontend/                 # React source code
│   ├── src/
│   │   ├── App.tsx           # Router + layout shell
│   │   ├── pages/            # Dashboard, ExportDetail, Settings, Diff
│   │   ├── components/       # TreeView, Charts, PiiTable, ErrorBoundary, ShortcutsModal, etc.
│   │   ├── hooks/            # useToast, useHotkeys
│   │   └── lib/              # API client, utils, theme
│   ├── vite.config.ts
│   └── package.json
├── screenshots/              # Images for this README (made-up data)
├── CLAUDE.md                 # Agent / contributor guide
└── README.md
```

## Testing

```bash
python3 -m unittest discover tests    # unit tests (a few need Node and are skipped without it)
cd frontend && npx tsc -b             # TypeScript type-check
cd frontend && npm run lint           # ESLint
```

## Sources

The names and places Trawl looks for were drawn from public work, checked and
rewritten for this. No list is copied in whole.

| Source | Licence | Used for |
| ------ | ------- | -------- |
| [LOLRMM](https://github.com/magicsword-io/LOLRMM) | Apache-2.0 | Remote access programs and where they keep their logs |
| [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) | Apache-2.0 | Drivers that attackers bring with them |
| [KapeFiles](https://github.com/EricZimmerman/KapeFiles) | MIT | Where records are kept |
| [ForensicArtifacts](https://github.com/ForensicArtifacts/artifacts) | Apache-2.0 | Where records are kept |
| [Ransomware Tool Matrix](https://github.com/BushidoUK/Ransomware-Tool-Matrix) | CC BY 4.0 | Which tools ransomware crews have used |
| [CISA advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) and [The DFIR Report](https://thedfirreport.com) | Read, not copied | Which tools were seen in real cases |
