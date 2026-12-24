# CLAUDE.md

Guidance for Claude Code (and other AI agents) working in this repo.

## Project summary

**Trawl PII Check** (personal data triage for file listings; formerly "JSON
Export Browser") shows where personal data is likely to be from file and folder
names. It is a website in `docs/`, which reads a listing inside the tab, and a
single-command local web app for importing, browsing, and analyzing file listings
and nested JSON file-directory exports. Backend is Python stdlib + SQLite;
frontend is React 19 + Vite + Tailwind v4. Runs entirely on `127.0.0.1` with no
external services.

## Most of this is written from another repository

**Trawl DFIR Kit** (`dandwhelan/trawl-dfirkit`) has everything here and the
forensic parts, and holds the master copy. Its `tools/make_pii.py` writes the
shared files here without them. A change made here to a shared file is lost the
next time it runs, so:

- Change `web/`, `backend/`, `frontend/src/`, `docs/*.js`, `tests/` and `tools/`
  there, then run `python3 tools/make_pii.py <this folder>` from that repository
  and the tests in both. `--check` says what differs and writes nothing.
- This repository's own files are `README.md`, `CLAUDE.md`, `CODEX.md`,
  `docs/index.html`, `package.json` and `screenshots/`.
- Nothing forensic belongs here: no Investigate, evidence readers, Toolkit,
  report or collector. `backend/db.py` still makes the kit's tables (008, 010
  and 011), and `backend/space.py` clears them, so one database works in both.
- Both sites have the same address, so what is kept in the browser here is named
  `trawl-…` and there `trawl-dfir-…`. The colours and countries are shared.
- A saved review is one format for both. Only the ticked folders are used here,
  and marks made in the kit are counted and left alone.

## Common commands

```bash
# Dev (backend + Vite together, one terminal)
python3 dev.py
# or
npm run dev

# Production-style run (serves pre-built web/)
python3 app.py

# Frontend build into web/
npm run build               # from repo root
cd frontend && npm run build

# Type-check + lint (frontend)
cd frontend && npx tsc -b
cd frontend && npm run lint

# Backend unit tests (stdlib unittest, no pip deps)
python3 -m unittest discover tests
```

## Architecture map

Backend (split from the old `app.py` monolith):

- `backend/config.py` — paths, host/port, body-size cap.
- `backend/db.py` — `get_db()`, `init_db()`, additive migration runner. Schema
  is idempotent; migrations are tracked in `schema_migrations`.
- `backend/pii.py` — `BUILTIN_PATTERNS` seed list, `pii_patterns` CRUD helpers,
  compiled-regex cache, `compute_pii()` scoring. Patterns live in SQLite and
  are edited via the Settings UI — **don't hardcode new patterns here**, add
  them through `/api/pii-patterns`.
- `backend/regions.py` — country packs. `REGIONS` lists the countries, `PACKS`
  holds each one's rules. Every rule has a `region`: `""` is general English and
  always on, a country code only matches while that country is ticked in
  Settings (`pii.get_regions`). Chosen countries and scoring weights live in
  the `app_settings` table.
- `backend/importer.py` — schema validation, `store_export()`, `rescan_*()`,
  `sync_data_dir_to_db()` with sha256/mtime skip.
- `backend/readers.py` — detects and reads listing formats, yields `Entry` rows.
- `backend/listings.py` — whole-drive listings: `Classifier`, import, folder
  roll-ups, queries, reviews, CSV export. Folders are numbered depth first, so
  a subtree is the range `seq..end_seq`.
- `backend/confidence.py` — how sure a match is: the points (0 to 6) behind the
  confidence bar, and how they are packed into `listing_files.why`.
- `backend/names.py` — detectors for people, number plates, emails and national
  ID numbers. Each detector names its country, or `""` to always run.
- `backend/space.py` — what is kept on this computer, and deleting it.
- `import_listing.py` — command-line import for large listings.
- `web/explorer.{js,css}`, `web/visuals.js` — the file browser and its charts,
  shared by the listings page and the browser-only version. They get data from a
  small `source` object, so both versions must answer in the same shape. Plain
  files with no build step. Edit the copies in `web/`, then run
  `python3 tools/build_static.py`, which copies them to `docs/` and
  `frontend/public/` (Vite copies that folder back to `web/`).
- `web/look.js` — light, dark and the dark shades, and the button for them on
  every page. It is loaded in each page's head and puts `data-look` (the shade)
  and `data-dark` on `<html>`; the style sheets never ask the device themselves.
  A page wears Pine (`DARK`) until somebody picks something; `device` follows the
  device. The shades are variables at the top of `web/explorer.css`, and the local app's
  own page gets a copy (`frontend/src/shades.css`, generated). Use the variables,
  not fixed colours. A new shade needs its block there and a row in `LOOKS`;
  `tests/test_looks.py` checks its contrast.
- `web/review.{html,js}` — the listings page: import, menus and the `source`
  that calls the API. Copied the same way.
- `docs/` — browser-only version for static hosting. `docs/patterns.js` is
  generated by `tools/build_static.py` from `pii.py` and `names.py`; a test
  fails if any generated file is stale. Matching and totals are mirrored by hand
  in `docs/worker.js`, so change both. The page allows no inline styles or
  scripts and no network requests.
- `tools/offline/` — the page inside an offline copy (`shell.html`,
  `viewer.js`). `tools/build_static.py` puts it together with the file browser
  and `docs/worker.js` into one HTML file, `web/offline.html`, and the same page
  as text in `docs/offline.js` for the website. `listings.package` and the
  worker's `pack` put the results in where it says `@@PACK@@`.
- `backend/handlers.py` — `FileBrowserHandler` and all `_handle_*` methods.
- `backend/server.py` — `main()`: init DB, seed patterns, sync data/, start
  `ThreadingHTTPServer`.
- `app.py` — thin shim that calls `backend.server.main`.

Frontend (`frontend/src/`):

- `App.tsx` — routes: `/`, `/export/:id`, `/settings`, `/diff`. Wraps children
  in `ErrorBoundary` + `ToastProvider`; registers global hotkeys.
- `pages/Dashboard.tsx` — grid, stats cards, search/sort, Compare + Print
  buttons, plus top-bar import actions ("Import JSON" and "All Local Folder").
- `pages/ExportDetail.tsx` — tree + charts + PII table for one export.
- `pages/Settings.tsx` — countries, scoring weights and the PII pattern editor
  (CRUD + rescan-all).
- `pages/Diff.tsx` — side-by-side diff between two imports.
- `pages/Trash.tsx` — list of soft-deleted exports with restore + purge.
- `components/TreeView.tsx` — lazy-loaded tree (100 nodes/page).
- `components/ImportDialog.tsx` — JSON import modal with file import and
  recursive local-folder export generation/import (directory picker +
  `webkitdirectory` fallback).
- `components/PiiTable.tsx` — sortable findings + JSON/CSV export.
- `components/Charts.tsx` — Recharts donut + bar.
- `components/{ErrorBoundary,ShortcutsModal}.tsx` — global UX.
- `hooks/useToast.tsx`, `hooks/useHotkeys.ts` — toast + keybinding infra.
- `lib/api.ts` — typed fetch wrappers for every endpoint.

## Data flow

1. User drops JSON → `POST /api/import` validates schema.
2. File is written to `data/<name>.json` (backup) and parsed tree is inserted
   into `exports`, `nodes`, `pii_signals`. `source_sha256` + `source_mtime`
   are recorded so startup sync can skip unchanged files.
3. On boot, `sync_data_dir_to_db()` iterates `data/*.json`, skips files whose
   sha256 + mtime already match the DB, and imports the rest.
4. Dashboard / Settings / Diff pages read through `/api/*` JSON endpoints.

## API endpoints

| Method | Path | Notes |
| ------ | ---- | ----- |
| `GET`  | `/api/overview` | Aggregate stats (excludes soft-deleted) |
| `GET`  | `/api/exports` | Paginated list (excludes soft-deleted) |
| `GET`  | `/api/export/<id>` | Detail (metadata + top 1000 PII signals + charts data) |
| `GET`  | `/api/export/<id>/children` | Lazy tree (paginated) |
| `GET`  | `/api/export/<id>/search?q=` | In-export name/path search |
| `GET`  | `/api/search?q=` | Global search across all imports (names + paths) |
| `GET`  | `/api/export/<id>/files-by-type?ext=` | Files of one extension |
| `GET`  | `/api/export/<id>/explain` | Score breakdown (intensity / breadth / density) |
| `GET`  | `/api/export/<id>/redact` | Download JSON with PII-flagged names masked |
| `POST` | `/api/import` | Import JSON (`filename`, `content`, `overwrite`) |
| `DELETE`| `/api/export/<id>` | Soft delete: marks `deleted_at` + renames file `.deleted` |
| `GET`  | `/api/trash` | List soft-deleted exports |
| `POST` | `/api/export/<id>/restore` | Restore from trash |
| `POST` | `/api/export/<id>/purge` | Hard delete (row + `.deleted` file) |
| `GET`  | `/api/diff?a=<id>&b=<id>` | Tree diff between two imports |
| `GET`  | `/api/listings` | List whole-drive listings |
| `POST` | `/api/listings?name=&file=` | Import a listing (raw file as the body) |
| `GET`  | `/api/listing/<id>/{summary,folders,hot-folders,files,reviews,export.csv}` | Query a listing |
| `GET`  | `/api/listing/<id>/confidence` | Matches by their points (0 to 6) and where the bar is. Every listing query takes `confidence=N` |
| `GET`  | `/api/listing/<id>/package.html` | Download the ticked folders as an offline copy |
| `POST` | `/api/listing/<id>/ticks` | Set the ticked folders (`{ticks: {path: bool}}` or `{only_copied: true}`) |
| `POST` | `/api/listing/<id>/review` | Record a folder decision (append-only) |
| `POST` | `/api/listing/<id>/rescan` | Re-apply the current patterns |
| `DELETE`| `/api/listing/<id>` | Delete a listing for good, with its ticks and review log |
| `GET`  | `/api/space` | What is kept on this computer: the database's size, the listings, uploads that were cut off, JSON exports |
| `DELETE`| `/api/space` | Delete every listing and cut-off upload. `/api/space/uploads` is only the uploads |
| `GET`  | `/api/pii-patterns` | List patterns |
| `POST` | `/api/pii-patterns` | Create |
| `PUT`  | `/api/pii-patterns/<id>` | Update (full doc or just `{enabled}`) |
| `DELETE`| `/api/pii-patterns/<id>` | Delete |
| `POST` | `/api/pii-patterns/reset` | Reset to builtins |
| `GET`  | `/api/regions` | Countries, whether each is on, rule counts |
| `PUT`  | `/api/regions` | Set the countries that are on (`{enabled: [codes]}`) |
| `GET`  | `/api/label-index` | Every enabled rule and detector with its category, level and country |
| `GET`  | `/api/scoring` | Scoring weights in use and the defaults |
| `PUT`  | `/api/scoring` | Set the scoring weights |
| `POST` | `/api/pii-rescan` | Recompute PII for all imports |
| `POST` | `/api/pii-rescan/<id>` | Recompute PII for one import |

## Conventions

- Backend is stdlib-only. Don't add pip dependencies.
- Frontend is TypeScript strict. Components are PascalCase; use Tailwind utility
  classes; hooks for state. Prefer `lucide-react` icons.
- SQLite is WAL mode with row factory = `sqlite3.Row`. Always close connections
  in `finally`.
- PII matching is on whole words (`pii.split_words`, `pii.Matcher`). Don't loosen
  it without retesting `tests/test_pii.py` and `tests/test_listings.py`. A
  keyword starting with `-` is an exception.
- Matching ignores accents (`pii.fold`) and also indexes a spelt-out form of
  German umlauts. `docs/worker.js` mirrors both.
- A new country: add it to `REGIONS` and `PACKS` in `backend/regions.py` with
  labels that start with the country's name, then run `tools/build_static.py`.
  A new ID-number detector also needs an entry in `_DETECTOR_KINDS` and the
  `regex` table in `tools/build_static.py`, and a line in `names.NOTES`. Keep
  packs off by default (`DEFAULT_REGIONS` is the UK only): short national codes
  are ordinary words in other countries.
- Likelihood per category is `pii.likelihood`. `listings.cells` returns it for a
  folder as `likely`, and `cells` in `docs/worker.js` does the same sum, so
  change both. A file counts once, under its main rule.
- The file browser's "Group" filter is a rule's category. `listings._file_filter`
  and `matches` in `docs/worker.js` both apply it, and a group must list exactly
  the files its likelihood counted (tested on both sides).
- The Help menu, the written guide and the tour are in `web/explorer.js`
  (`guide`, `startTour`), so every version and every offline copy gets them. A
  tour step names the part of the page it rings; a step whose part is not on
  screen is left out. The tour opens both side panels and puts them back after;
  on a phone the folders only stay open for steps marked `side`. `welcome` in
  `docs/app.js` is shown on the first visit and starts it on the made-up files
  (`load({ made: {}, tour: true })`). Both are offered once per browser,
  remembered under the `trawl-tour-offered` localStorage key.
- "What counts as High, Medium and Low" in the Help menu is `labelIndex` in
  `web/explorer.js`. Each version gives it `source.index()`: the website from
  `docs/patterns.js`, the server from `/api/label-index`, and an offline copy
  from a built-in list (`listings.label_index`) that the build puts in the page.
- An offline copy's lines are written by `listings.package_lines` and by `pack`
  in `docs/worker.js`, and read by `packReader` there. Change all three
  together, and raise the `trawl` number in the header if an old copy could no
  longer be read. A file's line ends with its `why`, and the header has `bar`
  when every match has a confidence. It holds results, not rules, and is never classified again.
- The offline page names each of its scripts by hash in its security policy.
  Whatever goes into it must not contain `</script`, `<script`, `</style` or
  `<!--` (the build stops if one does), and results must only go in as base64.
- The file browser's "File type" filter uses the groups in `pii.FILE_KINDS`.
  The labels are repeated in `web/explorer.js`.
- "Likely contents" is a guess from a file's extension, its size and its rule's
  category, in `backend/contents.py`: `BANDS` holds the size bands, `FORMS` the
  kinds of contents, and each built-in category, of a rule or a detector, needs
  plain words in `SUBJECTS` (tested in `tests/test_contents.py`). It is worked
  out when asked for and never stored, so there is no column, no migration and
  nothing in an offline copy's lines; matching and levels do not know about it.
  A rule that is about something other than its category's words, such as an
  ordinary invoice in "Financial accounts", has its own in `RULE_SUBJECTS`.
  `listings.files` adds it to each file as `contents`, `listings.cells` adds a
  folder's roll-up as `forms` (matched, ticked files only, most sensitive
  first) and `_file_filter` takes a `form`. A category can hold rules of
  different levels, so a roll-up row is one form, one category and one level,
  and a click filters on all three. The build puts the same tables in
  `docs/patterns.js` as `contents`, and `band`, `guess`, `cells` and `matches`
  in `docs/worker.js` mirror the Python, so change both. A roll-up row must
  list exactly the files it counted. `contents.form_sql` is the size bands as
  SQL and is tested against `contents.band`.
- `docs/unpack.js` opens what the browser cannot: Deflate64 (zip method 9), tar
  and bodyfiles. `docs/app.js` puts it into the worker as `TRAWL_OPEN`; an
  offline copy has none, so the worker checks `OPEN` first. `sourcesOf` lays out
  every archive, and the listing in it is the one that is read: a `$MFT` before a
  bodyfile before the only CSV. Zips open one level deep. `bodyRow` mirrors `_read_body` in
  `backend/readers.py`, so change both. `tests/archives.py` writes made-up
  Deflate64, which Python cannot.
- Sizes are written in thousands (`sizeText` in the worker, `size` in
  `web/visuals.js`, the readers), so one amount reads the same everywhere.
- Refresh and Back: every place is a browser history entry (`{key, pos}`), and
  `Explorer.open` takes `resume` (a snapshot) and `changed` (told when there is
  a new one). `docs/remember.js` keeps the snapshot in this tab's
  sessionStorage and the file handles in IndexedDB, cleared by the next visit
  after a day: never a file, a file's contents, or a name from the
  listing (`plainly` drops filters that are names). New state worth keeping goes in
  `snapshot()` and `putBack()` in `web/explorer.js`. `tests/test_remember.py`.
- Save review and Load review (website only) are `review` and `restore` in the
  worker, `saveReview` and `putReview` in `docs/app.js`. The file has folders as
  numbers, never names, so a new choice worth saving goes in as a number too. It
  can come from anywhere: `restore` takes only what has the right shape, and a
  change to that shape needs a new `v`, in Trawl DFIR Kit as well.
- "Opened before" on the start page is `Remember.recent` (IndexedDB, ten
  entries, a week) and `drawList` in `docs/app.js`. It outlives the tab, so
  `Remember.trim` keeps one step and drops everything typed. A new field in the
  snapshot that holds typed text has to be dropped there too.
- "Clear what Trawl keeps" is in the Help menu (`clear` in `Explorer.open`) and on
  both start pages: `askToClear` in `docs/app.js` with `Remember.wipe`, and
  `showSpace` in `web/review.js` with `backend/space.py`. Anything new that is
  kept has to go there too: a table by listing name in `DECISIONS`, a
  localStorage key in `SETTINGS`. The database only gets smaller with `VACUUM`,
  and on Windows only when it is not mapped into memory (`_shrink`).
- Confidence is worked out at import by `Classifier.classify` from five answers
  (`backend/confidence.py` has the table) and stored as `listing_files.confidence`
  (points plus one, 0 for no match or not worked out) and `.why` (the answers,
  packed). `listing_cells` is grouped by it too. The bar is the query parameter
  `confidence=N`: `_cells_from` and `_files_from` in `backend/listings.py` turn a
  match with fewer points into no match, and every query reads through them, so
  a new query must too. A match with confidence 0 is never under the bar, so a
  listing from before is left alone until its terms are applied again. In
  `docs/worker.js` `setBar` swaps the arrays the queries read (`L.real` keeps
  what was found) and counts again. `tests/test_confidence.py` runs the worker
  in Node and compares both sides at several bar positions; change both.
  The file browser asks `source.bar(n)`.
- When a rule matches a name on more than one keyword, the most specific is
  reported (`pii.keyword_weight`: "bank statement", not "bank"), and of two alike
  the first. `scanWords` in `docs/worker.js` does the same.
- When a file was last opened is `listing_files.accessed`. `_file_filter` and
  `matches` in `docs/worker.js` both take `opened` as `2024-03-13..2024-03-14`.
  It is not in an offline copy's lines.
- A folder path in a list is a `pathLine` in `web/explorer.js`: the whole path on
  up to two lines, with folders taken out of the middle only when it does not
  fit. `fitPaths` works it out from the width, so call it after adding rows.
- Both side panels can be closed (`panes`, `paintPanes`). Details start closed at
  1400px and below. List columns follow the width of the list, not the window
  (`@container list` in `web/explorer.css`).
- Pattern changes invalidate the in-process cache via
  `pii.invalidate_cache()`; the CRUD helpers do this automatically.

## Gotchas

- **`data/` is gitignored except `data/examples/`**, which holds made-up data.
  Never commit real listings: file names can be personal data.
- **Startup skip relies on sha256 + mtime.** If you edit a JSON in place and
  want a reimport, either touch the file (bumps mtime) or delete the row in
  SQLite. Don't manually poke `source_sha256` in the DB.
- **Modifying PII patterns** goes through the Settings UI or the CRUD API,
  not source edits. `BUILTIN_PATTERNS` is only the seed used on first boot
  and by "Reset to defaults".
- **Migrations are additive only.** The runner in `backend/db.py:_migrate`
  supports `ALTER TABLE ADD COLUMN` and new-table creation. Destructive
  changes still require wiping `db/exports.db`. The one exception is
  `listing_cells`: it holds totals worked out from `listing_files`, so a
  migration may drop it and fill it again (009 did, to group by confidence).
- **`app.py` is kept** as a tiny shim so existing docs and `dev.py` keep
  working. New code should import from `backend.*`.
- **The old name lives on in identifiers.** The `JEB_` environment variables,
  `window.JEB_RULES` / `JEB_WORKER` and the `jeb-countries` localStorage key
  keep their names so existing set-ups and saved choices keep working.
- **Host/port are env-driven.** `backend/config.py` reads `JEB_HOST` /
  `JEB_PORT` with loopback defaults. Don't hardcode bindings — set the env
  vars in the deploy unit instead. `JEB_TOKEN` is the only auth; exposing
  beyond `127.0.0.1` assumes a reverse proxy + IP allowlist in front.

## SQLite scaling

The database at `db/exports.db` is well within SQLite's comfort zone up to
tens of GB. Key facts for planning:

- Hard file-size ceiling ≈ 281 TB (page size × 2^32 pages). 3 GB is nothing.
- Single-writer lock (mitigated by WAL — already enabled — so readers never
  block the writer and vice versa).
- Full-table scans get slow without indexes. Existing indexes cover the hot
  dashboard/export queries; if you add a query, run
  `EXPLAIN QUERY PLAN` and confirm an index is used.
- `VACUUM` cost grows with DB size — prefer avoiding it in hot paths.
- Memory: the handler reads query results with cursors (no streaming to the
  client needed at current size). If the DB grows past ~50 GB, consider
  moving `exports.raw_json` blobs out to files and keeping only metadata in
  SQLite.

## Testing status

- Backend: unit tests in `tests/` (PII scoring, CRUD validation, startup skip,
  listing formats, sorting, reviews, access key, confidence, what can be opened). Run with `python3 -m unittest discover tests`.
- Frontend: `npx tsc -b` and `npm run lint`. No unit-test framework is set up;
  propose one before adding tests.

## Roadmap (future ideas — not started)

- Optional PII content scanning for small text-based files (opt-in).
- Pluggable detector interface (e.g. Microsoft Presidio, custom rulesets).
- Trend dashboard — PII score history over time across all imports.
- Redaction export — produce scrubbed JSON with flagged paths masked.
- Bulk import from .zip or drag-and-drop multi-file.
- Local auth (password gate + session cookie) for shared LAN use.
- "Explain this score" — per-import breakdown of score contributions.
