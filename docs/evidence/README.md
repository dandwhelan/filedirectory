# Evidence readers

Each file here reads one kind of Windows evidence file inside the browser tab,
for the website only. Nothing here is uploaded and nothing here may use the
network.

## Shape of a reader

`docs/worker.js` is one function whose text is copied into a worker, and a
reader is the same. Everything it needs is inside one function: no closures
over anything outside it, no DOM, no `fetch`, no imports, no `eval`.

```js
(function (root) {
  "use strict";
  function reader() {
    // constants, helpers, tables: all in here
    function read(bytes, where) { /* ... */ }
    return { read };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).registry = reader;
})(typeof window !== "undefined" ? window : globalThis);
```

The worker gets it as `reader.toString()`, so test it that way too: build it
with `new Function("return (" + reader.toString() + ")()")()`.

`read(bytes, where)` is given the whole file as a `Uint8Array` and returns the
result below, or `null` when the bytes are not this kind of file. A reader of
files too large to hold whole also gives `open(where)`, which returns
`{ push(bytes), end() }`: the worker pushes the file in pieces, in order, and
`end()` returns the result.

`where` says where the file was in the collection:

```js
{ path: "C/Users/j.example/NTUSER.DAT",   // as the collection has it
  folder: "Users\\j.example",             // without the drive, with backslashes
  name: "NTUSER.DAT", size: 262144,
  user: "j.example",                      // the account folder, for a file under Users\<name>, else ""
  created: 0, modified: 0 }               // the file's own times from the file list, Unix seconds, 0 when not known
```

A damaged file must never hang or crash the tab: check every offset and length
against the bytes there are, guard every loop, and throw `new Error("plain
sentence")` only when nothing can be read. Use `DataView`, typed arrays and
`TextDecoder`; do not build an object per byte. A 200 MB file should read in
seconds.

## Result

Every part but `what` may be left out.

```js
{ what: "SYSTEM registry hive",   // what the file turned out to be, in plain words
  records: 1234,                  // how many keys, events or rows were looked at
  from: 0, to: 0,                 // the oldest and newest time in it, Unix seconds, when it is a log
  notes: ["..."],                 // plain sentences for the Evidence page: what could not be read, what is missing
  machine: [fact], events: [event], programs: [program], lists: [list] }
```

- **fact** about the machine: `{ label: "Computer name", value: "FS01", from: "SYSTEM, ControlSet001\\Control\\ComputerName\\ComputerName" }`.
- **event**, something that happened at a known time:
  `{ t, kind, what, who, path, detail, from }`.
  `t` is Unix seconds, UTC, never 0. `kind` is a short id, the same for every
  event of that sort (`logon`, `service`, `usb`). `what` is a few plain words
  starting with a capital and with no full stop: "Signed in by Remote
  Desktop", not "Type 10 logon". `who` is the account when known. `path` is the
  file or program it is about, exactly as recorded (the worker tidies drive
  letters, quotes and `%SystemRoot%`); for a command line give the whole
  command in `command` as well. `detail` is one short line of the rest.
- **program**, what a record says about one program:
  `{ path, by, who, first, last, count, facts: [{ label, value }], from }`.
  `by` is the record's id (`userassist`, `bam`, `amcache`, `srum`). `first` and
  `last` are Unix seconds or 0, `count` a number of runs or 0. Only claim a
  program ran when the record means that.
- **list**, things with an order but no time each:
  `{ title: "Typed into the Run box", who, from, t, rows }`. `t` is when the
  list last changed, or 0. `rows` are newest first, at most 200, each a string
  or `{ text, note }`.

`from` always says where exactly it was read ("Security.evtx, event 4624";
"NTUSER.DAT, Software\\Microsoft\\Windows\\CurrentVersion\\Run"), so a person
can go and look for themselves.

Keep at most 200,000 events from one file. When there are more, keep the newest
and say how many were left out in `notes`.

## Opening one file: `look`

The Toolkit page lets a person open one collected file and read it. A reader
that can do that gives a second function beside `read`:

```js
look(bytes, where)   // -> { view(ask) }, or null when the bytes are not this kind of file
```

`look` does the slow work once (find the tables, index the records) and
`view(ask)` answers quickly each time the person clicks, searches or sorts. The
worker keeps the last file or two that were opened. `ask` is

```js
{ at: "", q: "", filters: {}, sort: "", desc: true, offset: 0, limit: 200 }
```

`at` is where in the file to look: `""` is the top, and otherwise one of the
`at` values the reader itself gave in `branches` or `crumbs`. `q` is text to look
for. `filters` holds the choices made from the last view's `filters`, each a
list of values: `{ id: ["4624", "4625"] }`; none, or an empty list, means all.
`view` returns

```js
{ title: "SOFTWARE registry hive",       // what is open, in plain words
  at: "Microsoft\\Windows",               // where this view is
  crumbs: [{ at: "", name: "SOFTWARE" }, { at: "Microsoft", name: "Microsoft" }],  // the way back, top first; none when flat
  branches: [{ at, name, note, t }],     // what can be stepped into from here (keys, tables), at most 2,000
  columns: [{ id: "t", label: "When", type: "time" }],
  rows: [{ cells: [], more: [{ label, value }] }],
  total: 1234,                           // rows that match, not only the ones given
  filters: [{ id: "id", label: "Event", options: [{ value: "4624", label: "4624 Signed in", n: 120 }] }],
  text: "",                              // for a file best read as text, instead of rows
  notes: ["..."] }                       // plain sentences
```

A column's `type` is `text`, `time` (a cell is Unix seconds, UTC, 0 when there is
none), `size` (bytes), `number`, `path` or `code`. `cells` has one value for each
column. `more` is everything else there is to say about the row, shown when it
is clicked: put long values there and keep cells short (300 characters). Every
part but `title` may be left out.

`look` shows a person what the file says, so it is less picky than `read`, but
it has the same limits: nothing may hang on a damaged file, and a password, key,
token, cookie or password hash is never returned. Give `"(hidden)"` in its place.

## Writing made-up files

A reader `x.js` comes with `x.make.js`, which writes made-up files in the real
format for the demo and the tests, in the same shape:

```js
(root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).registry = function maker() { /* ... */ return { hive }; };
```

A file it writes must open in Windows' own reader for that format, not only in
ours. Say at the top of the file what it takes, with an example.

## Rules

- Made-up data only, in code, tests and fixtures. A file written by a Windows
  API can hold the name of the machine or the account that made it: search its
  bytes for both, as ASCII and UTF-16, before putting it in the repo, and keep
  it out if either is there.
- Plain words in everything a person reads. Dates are UTC.
- No dependencies. Tests are `tests/test_evidence_<kind>.py` (unittest), which
  runs `tests/evidence_<kind>.js` in Node and skips when Node is missing or
  older than 20.
