"use strict";
// All reading and sorting happens here, off the main thread.
//
// This file does not run as it is loaded. app.js turns the function below into
// a blob: worker, because a blob worker takes on the page's security policy and
// a worker loaded from a URL does not. So it must not use anything outside its
// own body; the rules arrive in the "load" message.
window.JEB_WORKER = function jebWorker() {
  // Second line of defence behind the security policy: remove the ways out.
  for (const key of ["fetch", "XMLHttpRequest", "WebSocket", "WebSocketStream", "WebTransport",
    "EventSource", "importScripts", "Worker", "SharedWorker", "BroadcastChannel"]) {
    try { Object.defineProperty(self, key, { value: undefined, configurable: false, writable: false }); } catch (e) { /* not there */ }
  }

  const MAX_UNPACKED = 20 * 1024 ** 3;
  const MAX_JSON = 250 * 1024 ** 2;
  // Unpacked files are kept as one Blob, which the browser can put on disk: all the zips inside a zip, the files of
  // a tar that Trawl reads.
  const MAX_INNER = 16 * 1024 ** 3, MAX_TAR = 200 * 1024 ** 3, KEEP_READ = 2 * 1024 ** 3;
  const OPEN = self.TRAWL_OPEN || null; // docs/unpack.js, which an offline copy does without
  const MAX_RECORD_CHARS = 16 * 1024 ** 2;

  class ListingError extends Error {}

  // ---------------------------------------------------------------- storage

  // Growable typed array.
  class Numbers {
    constructor(Type, fill = 0) { this.Type = Type; this.fill = fill; this.length = 0; this.a = new Type(1024); if (fill) this.a.fill(fill); }
    grow(n) {
      if (n <= this.a.length) return;
      let size = this.a.length;
      while (size < n) size *= 2;
      const next = new this.Type(size);
      if (this.fill) next.fill(this.fill);
      next.set(this.a);
      this.a = next;
    }
    push(v) { this.grow(this.length + 1); this.a[this.length++] = v; }
    set(i, v) { this.grow(i + 1); this.a[i] = v; if (i >= this.length) this.length = i + 1; }
    get(i) { return i < this.length ? this.a[i] : this.fill; }
  }

  // Strings are packed in blocks. join() makes a fresh copy, so names do not
  // keep the decoded chunks of the source file alive.
  const BLOCK = 4096;
  class Strings {
    constructor() { this.blocks = []; this.ends = []; this.open = []; this.length = 0; }
    push(s) { this.open.push(s); this.length++; if (this.open.length === BLOCK) this.seal(); }
    seal() {
      if (!this.open.length) return;
      const ends = new Uint32Array(this.open.length);
      let at = 0;
      for (let i = 0; i < this.open.length; i++) { at += this.open[i].length; ends[i] = at; }
      this.blocks.push(this.open.join(""));
      this.ends.push(ends);
      this.open = [];
    }
    get(i) {
      const b = Math.floor(i / BLOCK), j = i % BLOCK;
      if (b >= this.blocks.length) return this.open[j];
      const ends = this.ends[b];
      return this.blocks[b].substring(j ? ends[j - 1] : 0, ends[j]);
    }
  }
  const copy = (s) => (" " + s).slice(1);

  // ---------------------------------------------------------------- rules

  let R, RX, vrmAll, extensions, firstNames, notSurnames, index, kindOf, bandsOf, fitting, maxWords = 1;

  function setRules(rules) {
    R = rules;
    RX = {};
    for (const [k, [source, flags]] of Object.entries(R.regex)) RX[k] = new RegExp(source, flags);
    vrmAll = new RegExp(RX.vrm.source, "g" + RX.vrm.flags);
    extensions = new Set(R.extensions);
    firstNames = new Set(R.firstNames);
    notSurnames = new Set(R.notSurnames);
    kindOf = new Map();
    for (const [kind, list] of Object.entries(R.fileKinds)) for (const ext of list) kindOf.set(ext, kind);
    bandsOf = new Map();
    for (const [list, bands] of R.contents.bands) for (const ext of list) bandsOf.set(ext, bands);
    fitting = new Set(R.confidence ? R.confidence.fits : []);
    weights.clear();
    lengths.clear();
    index = new Map();
    R.patterns.forEach((pattern, i) => {
      for (const keyword of pattern.keywords) {
        for (const words of spellings(keyword)) {
          if (!words.length) continue;
          maxWords = Math.max(maxWords, words.length);
          const forms = [words.join(" ")];
          const last = words[words.length - 1];
          const alpha = /^\p{L}+$/u.test(last);
          if ((last.length >= 4 && alpha && !last.endsWith("s")) || (!alpha && !/^\p{Nd}+$/u.test(last))) forms.push(forms[0] + "s");
          for (const form of forms) {
            if (!index.has(form)) index.set(form, []);
            index.get(form).push([i, keyword, keyword.startsWith("-"), weightOf(keyword)]);
          }
        }
      }
    });
  }

  // pii.fold: drop accents, so "n\u00f3mina" and "nomina" are one word.
  const NOT_ASCII = /[^\x00-\x7f]/;
  function fold(text) {
    if (!NOT_ASCII.test(text)) return text;
    return text.normalize("NFD").replace(/\p{Mn}/gu, "").replace(/\u00df/g, "ss").replace(/\u1e9e/g, "SS");
  }

  // pii._spellings: a keyword's words, and those of its spelt-out umlauts.
  const UMLAUTS = { "\u00e4": "ae", "\u00f6": "oe", "\u00fc": "ue", "\u00c4": "Ae", "\u00d6": "Oe", "\u00dc": "Ue" };
  function spellings(keyword) {
    const out = [splitWords(keyword)];
    const spelt = keyword.normalize("NFC").replace(/[\u00e4\u00f6\u00fc\u00c4\u00d6\u00dc]/g, (c) => UMLAUTS[c]);
    if (spelt !== keyword) {
      const words = splitWords(spelt);
      if (words.join(" ") !== out[0].join(" ")) out.push(words);
    }
    return out;
  }

  function splitWords(text) {
    return fold(text).replace(RX.apostrophe, "")
      .replace(RX.codeThenYear, "$1 ")
      .replace(RX.lettersThenDigit, "$1 ")
      .replace(RX.digitThenLetters, "$1 ")
      .toLowerCase().match(RX.word) || [];
  }

  // pii.keyword_weight: how specific a search term is. 2 a phrase or a code with
  // a digit in it, 1 one word of six letters or more, 0 one short word.
  const weights = new Map(), lengths = new Map();
  // Classifier.alone: whether a name is nothing but the term that matched in it.
  function alone(name, term) {
    let n = lengths.get(term);
    if (n === undefined) lengths.set(term, n = splitWords(term).length);
    return splitWords(name).length === n;
  }
  function weightOf(keyword) {
    let w = weights.get(keyword);
    if (w === undefined) {
      const words = splitWords(keyword);
      w = words.length > 1 || /[0-9]/.test(keyword) ? 2 : words.length && [...words[0]].length >= 6 ? 1 : 0;
      weights.set(keyword, w);
    }
    return w;
  }

  // A keyword starting with "-" is an exception: it stops its rule matching.
  // When a rule matches on more than one keyword, the most specific is kept.
  function scanWords(words, out) {
    for (let start = 0; start < words.length; start++) {
      let phrase = "";
      for (let n = start; n < words.length && n < start + maxWords; n++) {
        phrase = phrase ? phrase + " " + words[n] : words[n];
        const found = index.get(phrase);
        if (!found) continue;
        for (const [i, kw, exception, weight] of found) {
          if (exception) (out.blocked || (out.blocked = new Set())).add(i);
          else {
            if (!out.hits) { out.hits = new Map(); out.weights = new Map(); }
            if (!out.hits.has(i) || weight > out.weights.get(i)) { out.hits.set(i, kw); out.weights.set(i, weight); }
          }
        }
      }
    }
  }

  // { hits: Map(pattern -> keyword) or null, blocked: Set or null }
  function scan(text) {
    const out = { hits: null, blocked: null };
    // Number plates go first: their last three letters can spell a keyword.
    const plain = text.replace(vrmAll, " ");
    scanWords(splitWords(plain), out);
    const camel = plain.replace(RX.camel, "$1 ");
    if (camel !== plain) scanWords(splitWords(camel), out);
    if (out.hits && out.blocked) for (const i of out.blocked) out.hits.delete(i);
    return out;
  }

  function personIn(stem) {
    const words = stem.replaceAll("_", " ").match(RX.nameWord) || [];
    for (let i = 0; i + 1 < words.length; i++) {
      const first = words[i], last = words[i + 1];
      if (/^\p{Uppercase}/u.test(first) && /^\p{Uppercase}/u.test(last) && [...last].length >= 3) {
        const f = first.toLowerCase(), l = last.toLowerCase();
        if (firstNames.has(f) && !notSurnames.has(l)) return first + " " + last;
      }
    }
    return "";
  }

  function detect(kind, term, stem) {
    if (kind === "person") return personIn(stem);
    if (kind === "email" && !stem.includes("@")) return "";
    return RX[kind].test(stem) ? term : "";
  }

  // pii.split_ext: dates and text with spaces are not extensions.
  function splitExt(name) {
    const i = name.lastIndexOf(".");
    const ext = i > 0 ? name.slice(i + 1) : "";
    if (!/^[\p{L}\p{N}]+$/u.test(ext) || /^[\p{Nd}\u00b2\u00b3\u00b9]+$/u.test(ext) || [...ext].length > 12) return [name, ""];
    return [name.slice(0, i), ext.toLowerCase()];
  }

  // Rule number: 0 none, 1..n patterns, then the file name detectors,
  // then the folder detectors.
  const ruleInfo = (n) => {
    let i = n - 1;
    if (i < R.patterns.length) return R.patterns[i];
    i -= R.patterns.length;
    return i < R.detectors.length ? R.detectors[i] : R.folderDetectors[i - R.detectors.length];
  };

  // What a folder passes down: matches, excepted rules and detector matches.
  // near and nearNamed are the rules and detectors its own name matched, which
  // count for more with the files directly inside it. whole is the rules whose
  // term is the whole name of the folder it was found in, passed down too.
  function folderInfo(above, name) {
    const own = scan(name);
    let named = null;
    R.folderDetectors.forEach((det, d) => {
      const term = detect(det.kind, det.term, name);
      if (term) (named || (named = new Map())).set(d, term);
    });
    if (!own.hits && !own.blocked && !named) return above.near || above.nearNamed ? { hits: above.hits, blocked: above.blocked, named: above.named, near: null, nearNamed: null, whole: above.whole } : above;
    let { hits, blocked } = above;
    if (own.blocked) blocked = new Set([...(blocked || []), ...own.blocked]);
    if (own.hits || own.blocked) {
      hits = new Map([...(hits || []), ...(own.hits || [])]);
      if (blocked) for (const i of blocked) hits.delete(i);
      if (!hits.size) hits = null;
    }
    let whole = above.whole;
    if (own.hits) {
      whole = new Set([...(whole || [])].filter((i) => !own.hits.has(i)));
      for (const [i, term] of own.hits) if (alone(name, term)) whole.add(i);
      if (!whole.size) whole = null;
    }
    return { hits, blocked, named: named ? new Map([...(above.named || []), ...named]) : above.named,
      near: own.hits ? new Set(own.hits.keys()) : null, nearNamed: named ? new Set(named.keys()) : null, whole };
  }
  const EVIDENCE = ["", "name", "folder", "both"];
  const better = (a, b) => b.severity - a.severity || b.score - a.score || b.inName - a.inName ||
    (a.label < b.label ? 1 : a.label > b.label ? -1 : 0);

  // backend/confidence.py: the five answers packed into one number, and the points they add up to.
  const answers = (why) => [why & 3, why >> 2 & 3, why >> 4 & 1, why >> 5 & 1, why >> 6 & 1];
  const pointsOf = (why) => Math.min(R.confidence.most, answers(why).reduce((a, b) => a + b));
  const levelOf = (points) => points >= R.confidence.strongFrom ? 3 : points >= R.confidence.fairFrom ? 2 : 1;
  const sureWords = (points) => ["", "Weak", "Fair", "Strong"][levelOf(points)] + ", " + points + " of " + R.confidence.most;
  const detectorPoints = (label) => Object.hasOwn(R.confidence.detectors, label) ? R.confidence.detectors[label] : R.confidence.id;

  function classify(above, name, full) {
    const out = { severity: -1, rule: 0, evidence: 0, term: "", also: "", why: 0 };
    const [stem, ext] = splitExt(name);
    if (name.startsWith("~$") || (ext && !extensions.has(ext))) return out;
    out.severity = 0;
    const own = scan(stem);
    let inName = own.hits, inFolder = above.hits;
    // Exceptions work both ways between a file and its folders.
    if (inName && above.blocked) inName = new Map([...inName].filter(([i]) => !above.blocked.has(i)));
    if (inFolder && own.blocked) inFolder = new Map([...inFolder].filter(([i]) => !own.blocked.has(i)));
    let found = null;
    // where: 2 the file's own name, 1 the folder it is in, 0 a folder further up. what: how specific
    // the term is. only: the name it was found in is nothing but the term.
    const add = (n, severity, score, inNm, label, evidence, term, where, what, only) => {
      (found = found || []).push({ n, severity, score, inName: inNm, label, evidence, term, where, what, only });
    };
    if (inName) {
      for (const [i, term] of inName) {
        const p = R.patterns[i];
        add(i + 1, p.severity, p.score, 1, p.label, inFolder && inFolder.has(i) ? 3 : 1, term, 2, weightOf(term), alone(stem, term));
      }
    }
    if (inFolder) {
      for (const [i, term] of inFolder) {
        if (inName && inName.has(i)) continue;
        const p = R.patterns[i];
        add(i + 1, p.severity, p.score, 0, p.label, 2, term, above.near && above.near.has(i) ? 1 : 0, weightOf(term), !!above.whole && above.whole.has(i));
      }
    }
    for (let d = 0; d < R.detectors.length; d++) {
      const det = R.detectors[d];
      const term = detect(det.kind, det.term, stem);
      if (term) add(R.patterns.length + d + 1, det.severity, det.score, 1, det.label, 1, term, 2, detectorPoints(det.label));
    }
    if (above.named) {
      for (const [d, term] of above.named) {
        const det = R.folderDetectors[d];
        add(R.patterns.length + R.detectors.length + d + 1, det.severity, det.score, 0, det.label, 2, term,
          above.nearNamed && above.nearNamed.has(d) ? 1 : 0, detectorPoints(det.label));
      }
    }
    if (!found) return out;
    found.sort(better);
    const top = found[0];
    out.severity = top.severity; out.rule = top.n; out.evidence = top.evidence; out.term = top.term;
    // Two countries can share a term: the same word twice is not a second opinion.
    const agrees = top.evidence === 3 || found.some((f, at) => at && f.term.toLowerCase() !== top.term.toLowerCase());
    out.why = top.where | top.what << 2 | (fitting.has(ext) ? 16 : 0) | (agrees ? 32 : 0) | (top.only ? 64 : 0);
    if (full && found.length > 1) out.also = found.slice(1).map((f) => f.label).join("; ");
    return out;
  }

  // ---------------------------------------------------------------- listing

  // Python's str.strip(). cleanPath is readers.clean_path, which keeps spaces.
  const EDGES = /^[\s\x1c-\x1f\x85]+|(?<![\s\x1c-\x1f\x85])[\s\x1c-\x1f\x85]+$/g;
  const strip = (s) => s.replace(EDGES, "");
  function cleanPath(path) {
    let p = path.replace(/^["\r\n]+|(?<!["\r\n])["\r\n]+$/g, "");
    if (p.includes("/")) p = p.replaceAll("/", "\\");
    if (p.startsWith(".\\") || p.startsWith("\\") || p.endsWith("\\") || p.endsWith("\\.") ||
        p === "." || p.includes("\\\\") || p.includes("\\.\\")) {
      p = p.split("\\").filter((x) => x && x !== ".").join("\\");
    }
    return p;
  }

  let L; // the listing being built or shown

  function newListing() {
    return {
      paths: [""], parents: [-1], info: [{ hits: null, blocked: null, named: null }], byPath: new Map([["", 0]]),
      names: new Strings(), modified: new Strings(),
      folder: new Numbers(Int32Array), size: new Numbers(Float64Array),
      severity: new Numbers(Int8Array), rule: new Numbers(Uint16Array), year: new Numbers(Uint16Array),
      evidence: new Numbers(Uint8Array), status: new Numbers(Uint8Array),
      // How sure each match is: the four answers of backend/confidence.py in one number.
      // sure is false for an offline copy from before there was one. bar is the fewest points that count.
      why: new Numbers(Uint8Array), sure: true, bar: 0, real: null,
      lastPath: "", lastFolder: 0, badStatus: 0, hasStatus: false, warnings: [],
      accessed: new Numbers(Uint32Array), // last opened, as Unix seconds
    };
  }

  function folderIndex(path) {
    if (path === L.lastPath) return L.lastFolder;
    let id = L.byPath.get(path);
    if (id === undefined) {
      const missing = [];
      let p = path;
      while (!L.byPath.has(p)) {
        missing.push(p);
        const cut = p.lastIndexOf("\\");
        p = cut < 0 ? "" : p.slice(0, cut);
        if (missing.length > 4096) throw new ListingError("A folder path is nested too deeply to be real.");
      }
      id = L.byPath.get(p);
      while (missing.length) {
        const full = copy(missing.pop());
        const info = folderInfo(L.info[id], full.slice(full.lastIndexOf("\\") + 1));
        L.paths.push(full); L.parents.push(id); L.info.push(info);
        id = L.paths.length - 1;
        L.byPath.set(full, id);
      }
    }
    L.lastPath = L.paths[id]; L.lastFolder = id;
    return id;
  }

  // The year from 2024-01-31, or from a date written 31/1/2024 or 1/31/2024.
  function yearOf(date) {
    const m = /^(?:([12]\d{3})[-/.]|\d{1,2}[/.-]\d{1,2}[/.-]([12]\d{3}))/.exec(date);
    return m ? Number(m[1] || m[2]) : 0;
  }

  // "2024-03-13 22:02:11" as Unix seconds, or 0 for no date or one written another way.
  function secondsOf(text) {
    const m = /^(\d{4})-(\d\d)-(\d\d)(?:[ T](\d\d):(\d\d)(?::(\d\d))?)?/.exec(text);
    if (!m) return 0;
    const s = Date.UTC(+m[1], m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)) / 1000;
    return s > 0 && s < 4294967296 ? s : 0;
  }
  const stampOf = (s) => (s ? new Date(s * 1000).toISOString().slice(0, 19).replace("T", " ") : "");


  function addFile(folder, name, size, modified, status, more) {
    const f = folderIndex(folder);
    let number = 0;
    if (status) {
      const word = status.toLowerCase().replace(/[^\p{L}]/gu, "");
      if (Object.prototype.hasOwnProperty.call(R.statusWords, word)) number = R.statusWords[word];
      else L.badStatus++;
      if (number) L.hasStatus = true;
    }
    const c = classify(L.info[f], name, false);
    L.names.push(name);
    L.modified.push(modified);
    L.year.push(yearOf(modified));
    L.folder.push(f);
    L.size.push(size);
    L.severity.push(c.severity);
    L.rule.push(c.rule);
    L.evidence.push(c.evidence);
    L.why.push(c.why);
    L.status.push(number);
    L.accessed.push(more ? secondsOf(more.accessed) : 0);
    if (L.names.length > 20e6) throw new ListingError("More than 20 million files. Split the listing.");
  }

  // ---------------------------------------------------------------- offline copies
  // An offline copy holds results that are already decided: nothing in it is
  // classified again. Line 1 is the header. Then each folder is a line holding
  // its path as a JSON string, followed by a line per file:
  //   [name, size, modified, status, severity, rule, evidence, term, also, why]
  // with empty values left off the end. "rule" counts from 1 into the header's
  // rules, and "why" is the answers behind the match's confidence. Every match
  // is written as it was found: the header's "bar" is where the confidence bar
  // stood, and a copy without one was made before there was a bar.
  // listings.package_lines writes the same lines.
  const PACK_START = '{"trawl":';
  const DAMAGED = "This offline copy is damaged.";

  function packReader() {
    let header = null, folder = "";
    const whole = (v, low, high) => { if (!Number.isInteger(v) || v < low || v > high) throw new ListingError(DAMAGED); return v; };
    return {
      line(text) {
        if (!text) return;
        let row;
        try { row = JSON.parse(text); } catch { throw new ListingError(DAMAGED); }
        if (!header) {
          if (!row || row.trawl !== 1 || !Array.isArray(row.rules)) throw new ListingError("This offline copy was made by a newer version of Trawl.");
          header = row;
          R = { ...R, detectors: [], folderDetectors: [], patterns: row.rules.map(([label, category, severity, score]) =>
            ({ label: String(label), category: String(category), severity: whole(severity, -1, 3), score: Number(score) || 0, keywords: [] })) };
          const text = (v) => typeof v === "string" ? v : "";
          L.pack = { name: text(row.name), made: text(row.made), source: text(row.source), countries: (row.countries || []).map(text),
            reviews: new Map(Object.entries(row.reviews || {}).filter(([, r]) => r && typeof r.decision === "string")) };
          L.term = new Strings();
          L.also = new Strings();
          L.sure = Number.isInteger(row.bar);
          L.pack.bar = L.sure ? Math.min(Math.max(row.bar, 0), R.confidence.most) : 0;
        } else if (typeof row === "string") {
          folder = row;
        } else if (Array.isArray(row) && typeof row[0] === "string") {
          const [name, size = 0, modified = "", status = 0, severity = 0, rule = 0, evidence = 0, term = "", also = "", why = 0] = row;
          if (!(size >= 0) || typeof modified !== "string" || typeof term !== "string" || typeof also !== "string") throw new ListingError(DAMAGED);
          L.folder.push(folderIndex(folder));
          L.names.push(name);
          L.modified.push(modified);
          L.year.push(yearOf(modified));
          L.size.push(size);
          L.status.push(whole(status, 0, 3));
          L.severity.push(whole(severity, -1, 3));
          L.rule.push(whole(rule, 0, R.patterns.length));
          L.evidence.push(whole(evidence, 0, 3));
          L.why.push(whole(why, 0, 127));
          L.term.push(term);
          L.also.push(also);
          if (status) L.hasStatus = true;
          if (L.names.length > 20e6) throw new ListingError("More than 20 million files. Split the listing.");
        } else throw new ListingError(DAMAGED);
      },
      end() { if (!header) throw new ListingError(DAMAGED); },
    };
  }

  // JSON on one line. JSON.stringify leaves these three in, and some readers
  // take them as line ends.
  const oneLine = (value) => JSON.stringify(value).replace(/[\x85\u2028\u2029]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")) + "\n";

  // The ticked folders as an offline copy: gzipped, then base64 so it can sit
  // inside an HTML file.
  async function pack({ name, countries }) {
    const place = new Map(), rules = [], S = L.real || L; // as found, whatever the bar hides
    const lines = [], parts = [];
    let files = 0;
    for (let seq = 0; seq < L.paths.length; seq++) {
      const from = L.start[seq], to = L.start[seq + 1];
      if (from === to || !L.on[seq]) continue;
      lines.push(oneLine(L.paths[seq]));
      for (let at = from; at < to; at++) {
        const i = L.sorted[at], file = L.names.get(i);
        const c = L.term ? { rule: S.rule.a[i], term: L.term.get(i), also: L.also.get(i) } : classify(L.info[seq], file, true);
        if (c.rule && !place.has(c.rule)) {
          const r = ruleInfo(c.rule);
          rules.push([r.label, r.category, r.severity, r.score]);
          place.set(c.rule, rules.length);
        }
        const row = [file, L.size.a[i], L.modified.get(i), L.status.a[i], S.severity.a[i], c.rule ? place.get(c.rule) : 0, S.evidence.a[i], c.term, c.also, L.why.a[i]];
        while (row.length > 1 && !row[row.length - 1]) row.pop();
        lines.push(oneLine(row));
        files++;
        if (lines.length >= 5000) { parts.push(new Blob([lines.join("")])); lines.length = 0; }
      }
    }
    if (!files) throw new ListingError("Every folder is unticked, so there is nothing to put in an offline copy.");
    parts.push(new Blob([lines.join("")]));
    const reviews = L.pack ? Object.fromEntries(L.pack.reviews) : {};
    const header = oneLine({ trawl: 1, name: String(name || ""), made: new Date().toISOString().slice(0, 19) + "Z",
      source: L.pack ? L.pack.source : String(name || ""), countries: countries || [], rules, reviews, ...(L.sure ? { bar: L.bar } : {}) });
    const zipped = await new Response(new Blob([header, ...parts]).stream().pipeThrough(new CompressionStream("gzip"))).arrayBuffer();
    const bytes = new Uint8Array(zipped), text = [];
    for (let at = 0; at < bytes.length; at += 24570) text.push(btoa(String.fromCharCode.apply(null, bytes.subarray(at, at + 24570)))); // a multiple of 3
    return { data: new Blob(text), files };
  }

  // The folder's own decision, or the nearest one above it. listings._review_for.
  function reviewFor(path) {
    for (let here = path; ; here = here.slice(0, Math.max(0, here.lastIndexOf("\\")))) {
      const r = L.pack.reviews.get(here);
      if (r) return { ...r, inherited: here !== path };
      if (!here) return null;
    }
  }

  // ---------------------------------------------------------------- text readers

  function toInt(value) {
    let v = value || "";
    if (/^\d+$/.test(v)) return Number(v);
    // Sizes may have thousands separators, decimals or both.
    const digits = strip(v).replace(/[.,]\p{Nd}{1,2}$/u, "").replace(/\D/g, "");
    return digits ? Number(digits) : 0;
  }

  // Splits decoded chunks into lines on \r\n, \r or \n, keeping the ending.
  function lineSplitter(onLine) {
    let rest = "";
    function push(chunk, last) {
      const text = rest ? rest + chunk : chunk;
      let at = 0, n = text.indexOf("\n"), r = text.indexOf("\r");
      for (;;) {
        if (n >= 0 && n < at) n = text.indexOf("\n", at);
        if (r >= 0 && r < at) r = text.indexOf("\r", at);
        if (r >= 0 && (n < 0 || r < n)) {
          if (r === text.length - 1 && !last) break; // may be half of \r\n
          const crlf = text.charCodeAt(r + 1) === 10;
          onLine(text.slice(at, r), crlf ? "\r\n" : "\r");
          at = r + (crlf ? 2 : 1);
        } else if (n >= 0) {
          onLine(text.slice(at, n), "\n");
          at = n + 1;
        } else break;
      }
      rest = text.slice(at);
      if (rest.length > MAX_RECORD_CHARS) throw new ListingError("One line is far too long. This does not look like a file listing.");
      if (last && rest) { onLine(rest, ""); rest = ""; }
    }
    return push;
  }

  // Quoted fields as Python's csv module reads them.
  function csvParser(delimiter, onRow) {
    let row = null, field = "", quoted = false;
    function line(text, eol) {
      if (!row) {
        if (text.indexOf('"') < 0) { if (text) onRow(text.split(delimiter)); return; }
        row = []; field = ""; quoted = false;
      }
      let i = 0;
      let fieldStart = !quoted;
      while (i < text.length) {
        if (quoted) {
          const q = text.indexOf('"', i);
          if (q < 0) { field += text.slice(i); i = text.length; break; }
          field += text.slice(i, q);
          if (text[q + 1] === '"') { field += '"'; i = q + 2; } else { quoted = false; i = q + 1; }
          fieldStart = false;
        } else if (fieldStart && text[i] === '"') {
          quoted = true; fieldStart = false; i++;
        } else {
          const d = text.indexOf(delimiter, i);
          if (d < 0) { field += text.slice(i); i = text.length; fieldStart = false; }
          else { field += text.slice(i, d); row.push(field); field = ""; i = d + 1; fieldStart = true; }
        }
      }
      if (quoted) {
        field += eol;
        if (field.length > MAX_RECORD_CHARS) throw new ListingError("A quoted field never closes. The CSV is damaged.");
        return;
      }
      row.push(field);
      const done = row;
      row = null;
      onRow(done);
    }
    line.end = () => { if (row) { row.push(field); onRow(row); row = null; } };
    return line;
  }

  function headerColumns(line) {
    let delimiter = ",", most = -1;
    for (const d of ",;\t|") {
      const n = line.split(d).length - 1;
      if (n > most) { most = n; delimiter = d; }
    }
    let cells = [];
    const parse = csvParser(delimiter, (r) => { cells = r; });
    parse(line, ""); parse.end();
    const columns = new Map();
    cells.forEach((c, i) => {
      const key = c.toLowerCase().replace(/[^a-z0-9]/g, "");
      if (!columns.has(key)) columns.set(key, i);
    });
    return { delimiter, columns };
  }
  const pick = (columns, list) => { for (const n of list) if (columns.has(n)) return columns.get(n); return -1; };

  function formatOf(head) {
    if (!strip(head)) throw new ListingError("The file is empty.");
    if (head.startsWith(PACK_START)) return "pack";
    if ("{[".includes(head.trimStart()[0])) return "json";
    const lines = head.split(/\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/).filter((l) => strip(l) && !l.startsWith("#TYPE"));
    if (!lines.length) throw new ListingError("No files were found in that listing.");
    if (OPEN && lines.filter((l) => OPEN.bodyRow(l)).length * 2 > lines.length) return "body";
    const { columns } = headerColumns(lines[0]);
    if (["entrynumber", "parentpath", "filename", "inuse"].every((c) => columns.has(c))) {
      const missing = R.columns.mft.filter((c) => !lines[0].includes(c));
      if (missing.length) throw new ListingError("This looks like an MFTECmd CSV but has no " + missing.join(", ") + " column.");
      return "mft";
    }
    if ((R.columns.chainsaw || []).length && R.columns.chainsaw.every((c) => columns.has(c))) return "chainsaw";
    const only = strip(lines[0]).replace(/^"+|"+$/g, "").toLowerCase();
    if (columns.size > 1 || R.columns.path.includes(only)) {
      if (pick(columns, R.columns.path) >= 0 ||
          (pick(columns, R.columns.folder) >= 0 && pick(columns, R.columns.name) >= 0)) return "csv";
    }
    if (lines.some((l) => RX.dirHeader.test(l))) return "dir";
    if (lines.some((l) => /^Mode\s+LastWriteTime\s+Length\s+Name/.test(l))) {
      throw new ListingError("This is PowerShell's screen output, which cuts long names short. " +
        "Ask for the CSV version: see 'How to get a listing'.");
    }
    if (lines.some((l) => /^[\s\u2502|]*[\u251c\u2514+\\][\u2500-]{3}/.test(l))) {
      throw new ListingError("This is 'tree' output, which has no sizes or full paths. " +
        "Use one of the commands in 'How to get a listing'.");
    }
    if (lines.filter((l) => l.includes("\\") || l.includes("/")).length * 2 >= lines.length) return "text";
    throw new ListingError("Could not work out the format. Expected a $MFT, a CSV, JSON, dir /s output or a list of paths.");
  }

  // The MFTECmd CSV: one row per name. Long and short rows can repeat a file.
  function mftCsvReader(includeDeleted) {
    let header = null, col;
    const head = new Numbers(Int32Array, -1), next = new Numbers(Int32Array);
    const seqs = new Numbers(Uint32Array), parentsOf = new Numbers(Float64Array);
    const big = new Map();
    function seen(entry, seq, parent, name) {
      const small = entry >= 0 && entry < 5e7 && Number.isInteger(entry);
      let i = small ? head.get(entry) : (big.has(entry) ? big.get(entry) : -1);
      for (; i >= 0; i = next.a[i]) {
        if (seqs.a[i] === seq && parentsOf.a[i] === parent && L.names.get(i) === name) return true;
      }
      const n = L.names.length; // the number this file is about to get
      next.set(n, small ? head.get(entry) : (big.has(entry) ? big.get(entry) : -1));
      seqs.set(n, seq); parentsOf.set(n, parent);
      if (small) head.set(entry, n); else big.set(entry, n);
      return false;
    }
    const parse = csvParser(",", (row) => {
      const cell = (i) => (i >= 0 && i < row.length ? row[i] : "");
      if (!header) return;
      const gone = cell(col.use) !== "True";
      if (cell(col.ads) === "True") return;
      const folder = cleanPath(cell(col.parent));
      const name = cell(col.name);
      if (cell(col.dir) === "True") {
        if (name !== "." && name && (includeDeleted || !gone)) folderIndex(folder ? folder + "\\" + name : name);
        return;
      }
      if (!name) return;
      if (gone && !includeDeleted) return;
      if (seen(Number(cell(col.entry)), Number(cell(col.seq)), Number(cell(col.pentry)), name)) return;
      addFile(folder, name, toInt(cell(col.size)), cell(col.modified).slice(0, 19), "", { accessed: cell(col.accessed).slice(0, 19) });
    });
    return {
      line(text, eol) {
        if (header) { parse(text, eol); return; }
        if (!strip(text)) return;
        header = headerColumns(text).columns;
        const at = (n) => (header.has(n) ? header.get(n) : -1);
        col = { ads: at("isads"), use: at("inuse"), parent: at("parentpath"), name: at("filename"),
          dir: at("isdirectory"), size: at("filesize"), modified: at("lastmodified0x10"),
          entry: at("entrynumber"), seq: at("sequencenumber"), pentry: at("parententrynumber") };
        if (Object.values(col).some((i) => i < 0)) throw new ListingError("The MFTECmd CSV is missing some columns. Export it again without removing any.");
        Object.assign(col, { created: at("created0x10"), born: at("created0x30"), changed: at("lastrecordchange0x10"), accessed: at("lastaccess0x10") });
      },
      end: () => parse.end(),
    };
  }

  // As readers._when: an ISO date and time loses its T, fraction and zone.
  function when(value) {
    const iso = /^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)/.exec(strip(value));
    return iso ? iso[1] + " " + iso[2] : strip(value.slice(0, 22));
  }

  function csvReader(includeDeleted) {
    let parse = null, c;
    return {
      line(text, eol) {
        if (parse) { parse(text, eol); return; }
        if (!strip(text) || text.startsWith("#TYPE")) return;
        const { delimiter, columns } = headerColumns(text);
        const at = (n) => (columns.has(n) ? columns.get(n) : -1);
        c = { full: pick(columns, R.columns.path), folder: pick(columns, R.columns.folder), name: pick(columns, R.columns.name),
          size: pick(columns, R.columns.size), date: pick(columns, R.columns.date), dir: pick(columns, R.columns.isDir),
          attr: at("attributes"), status: at("status"), mode: at("mode"), deleted: pick(columns, R.columns.deleted || []),
          created: pick(columns, R.columns.created || []), born: pick(columns, R.columns.born || []),
          changed: pick(columns, R.columns.changed || []), accessed: pick(columns, R.columns.accessed || []) };
        parse = csvParser(delimiter, (row) => {
          const cell = (i) => (i >= 0 && i < row.length ? row[i] : "");
          let folder, name;
          if (c.full >= 0) {
            const full = cleanPath(cell(c.full));
            const cut = full.lastIndexOf("\\");
            folder = cut < 0 ? "" : full.slice(0, cut);
            name = full.slice(cut + 1);
          } else {
            folder = cleanPath(cell(c.folder));
            name = cell(c.name);
          }
          if (!name) return;
          const gone = ["true", "1", "yes"].includes(cell(c.deleted).toLowerCase());
          if (["true", "1", "yes"].includes(cell(c.dir).toLowerCase()) || cell(c.attr).includes("Directory") || cell(c.mode).startsWith("d")) {
            if (includeDeleted || !gone) folderIndex(folder ? folder + "\\" + name : name);
            return;
          }
          if (!gone || includeDeleted) addFile(folder, name, toInt(cell(c.size)), when(cell(c.date)), cell(c.status), { accessed: when(cell(c.accessed)) });
        });
      },
      end: () => { if (parse) parse.end(); },
    };
  }

  function dirReader() {
    let folder = null;
    return {
      line(text) {
        const head = RX.dirHeader.exec(text);
        if (head) { folder = cleanPath(head[1]); folderIndex(folder); return; }
        if (folder === null) return;
        const row = RX.dirRow.exec(text);
        if (!row) return;
        const [, date, clock, size, name] = row;
        if (size.startsWith("<")) {
          if (size === "<DIR>" && name !== "." && name !== "..") folderIndex(folder ? folder + "\\" + name : name);
          return;
        }
        addFile(folder, name, Number(size.replace(/\D/g, "")), date + " " + clock, "");
      },
      end() {},
    };
  }

  // A bodyfile: the list of every file that UAC, fls and MFTECmd write. OPEN.bodyRow has what each part of a line is.
  function bodyReader(includeDeleted) {
    return {
      line(text) {
        const r = OPEN.bodyRow(text);
        if (!r || r.again) return;
        const full = cleanPath(r.path);
        if (!full) return;
        if (r.folder) { if (includeDeleted || !r.gone) folderIndex(full); return; }
        const cut = full.lastIndexOf("\\"), folder = cut < 0 ? "" : full.slice(0, cut), name = full.slice(cut + 1);
        if (!r.gone || includeDeleted) addFile(folder, name, r.size, r.modified, "", { accessed: r.accessed });
      },
      end() {},
    };
  }

  // One path per line. Paths that turn out to be folders are dropped at the end.
  function textReader() {
    return {
      line(text) {
        const p = cleanPath(text.replace(/^[ \t\r\n]+|(?<![ \t\r\n])[ \t\r\n]+$/g, ""));
        if (!p) return;
        const cut = p.lastIndexOf("\\");
        addFile(cut < 0 ? "" : p.slice(0, cut), p.slice(cut + 1), 0, "", "");
      },
      end() {},
    };
  }

  function readJson(text) {
    let data;
    try { data = JSON.parse(text); } catch (e) { throw new ListingError("Not valid JSON. " + String(e.message).slice(0, 120)); }
    const children = Array.isArray(data) ? data : data && data.children;
    if (!Array.isArray(children)) throw new ListingError("The JSON needs a 'children' list, or to be a list of files.");
    const stack = [];
    for (let i = children.length - 1; i >= 0; i--) stack.push(["", children[i]]);
    const truthy = (v) => (Array.isArray(v) ? v.length > 0 : !!v);
    while (stack.length) {
      let [parent, node] = stack.pop();
      if (typeof node === "string") node = { path: node };
      if (!node || typeof node !== "object" || Array.isArray(node)) throw new ListingError("Every item in the JSON must be an object or a path.");
      const raw = String(node.path || node.FullName || "");
      const name = String(node.name || node.Name || "");
      const full = cleanPath(raw) || (parent ? parent + "\\" + name : name);
      if (!full) continue;
      const kids = truthy(node.children) ? node.children : [];
      if (!Array.isArray(kids)) throw new ListingError("'children' must be a list.");
      if (truthy(node.is_dir) || truthy(node.PSIsContainer) || kids.length) {
        folderIndex(full);
        for (let i = kids.length - 1; i >= 0; i--) stack.push([full, kids[i]]);
      } else {
        const size = toInt(String(node.size || node.Length || 0));
        const cut = full.lastIndexOf("\\");
        addFile(cut < 0 ? "" : full.slice(0, cut), full.slice(cut + 1), size,
          String(node.modified || "").slice(0, 19), String(node.status || ""));
      }
    }
  }

  // ---------------------------------------------------------------- encodings

  const CP850 = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜø£Ø×ƒáíóúñÑªº¿®¬½¼¡«»░▒▓│┤ÁÂÀ©╣║╗╝¢¥┐└┴┬├─┼ãÃ╚╔╩╦╠═╬¤ðÐÊËÈıÍÎÏ┘┌█▄¦Ì▀ÓßÔÒõÕµþÞÚÛÙýÝ¯´\u00ad±‗¾¶§÷¸°¨·¹³²■\u00a0";

  function encodingOf(head) {
    if ((head[0] === 0xff && head[1] === 0xfe)) return "utf-16le";
    if (head[0] === 0xfe && head[1] === 0xff) return "utf-16be";
    if (head[0] === 0xef && head[1] === 0xbb && head[2] === 0xbf) return "utf-8";
    try {
      // stream: true forgives a character cut off at the end of the sample.
      new TextDecoder("utf-8", { fatal: true }).decode(head.subarray(0, 262144), { stream: true });
      return "utf-8";
    } catch (e) {
      const sample = new TextDecoder("windows-1252").decode(head.subarray(0, 262144));
      return sample.includes("Directory of") ? "cp850" : "cp1252";
    }
  }

  function decoderFor(encoding) {
    if (encoding === "cp850") return cp850;
    if (encoding === "cp1252") {
      const d = new TextDecoder("windows-1252");
      // Python treats the five unused bytes as bad characters.
      return (bytes, last) => d.decode(bytes, { stream: !last }).replace(/[\x81\x8d\x8f\x90\x9d]/g, "\ufffd");
    }
    const d = new TextDecoder(encoding);
    return (bytes, last) => d.decode(bytes, { stream: !last });
  }

  function cp850(bytes) {
    const out = [];
    for (let at = 0; at < bytes.length; at += 8192) {
      const part = bytes.subarray(at, at + 8192);
      const codes = new Uint16Array(part.length);
      for (let i = 0; i < part.length; i++) codes[i] = part[i] < 128 ? part[i] : CP850.charCodeAt(part[i] - 128);
      out.push(String.fromCharCode.apply(null, codes));
    }
    return out.join("");
  }

  // ---------------------------------------------------------------- opening

  const u16 = (b, o) => b[o] | (b[o + 1] << 8);
  const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
  const u64 = (b, o) => u32(b, o + 4) * 4294967296 + u32(b, o); // exact below 2^53
  const bytesOf = async (blob) => new Uint8Array(await blob.arrayBuffer());

  // Every file in a zip, from its directory at the end.
  const zipDamaged = () => new ListingError("The zip file is damaged or cut short.");
  async function zipDirectory(file) {
    const tailAt = Math.max(0, file.size - 65557);
    const tail = await bytesOf(file.slice(tailAt));
    let e = tail.length - 22;
    while (e >= 0 && u32(tail, e) !== 0x06054b50) e--;
    if (e < 0) throw zipDamaged();
    let count = u16(tail, e + 10), dirSize = u32(tail, e + 12), dirAt = u32(tail, e + 16);
    if (e >= 20 && u32(tail, e - 20) === 0x07064b50) {
      const at = u64(tail, e - 12);
      const z = await bytesOf(file.slice(at, at + 56));
      if (z.length < 56 || u32(z, 0) !== 0x06064b50) throw zipDamaged();
      count = u64(z, 32); dirSize = u64(z, 40); dirAt = u64(z, 48);
    }
    if (dirSize > 256 * 1024 ** 2) throw new ListingError("The zip holds too many files for the browser to list.");
    const dir = await bytesOf(file.slice(dirAt, dirAt + dirSize));
    const members = [], two = (n) => String(n).padStart(2, "0");
    for (let at = 0, n = 0; n < count && at + 46 <= dir.length; n++) {
      if (u32(dir, at) !== 0x02014b50) throw zipDamaged();
      const nameLen = u16(dir, at + 28), extraLen = u16(dir, at + 30), commentLen = u16(dir, at + 32);
      const name = new TextDecoder().decode(dir.subarray(at + 46, at + 46 + nameLen));
      // The time is the collecting computer's own clock, to two seconds.
      const time = u16(dir, at + 12), date = u16(dir, at + 14);
      const when = date ? `${1980 + (date >> 9)}-${two(date >> 5 & 15)}-${two(date & 31)} ${two(time >> 11)}:${two(time >> 5 & 63)}:${two((time & 31) * 2)}` : "";
      const m = { name, when, flags: u16(dir, at + 8), method: u16(dir, at + 10), packed: u32(dir, at + 20), size: u32(dir, at + 24), at: u32(dir, at + 42) };
      // zip64: the true values are in extra field 1, in this order.
      for (let x = at + 46 + nameLen; x + 4 <= at + 46 + nameLen + extraLen; x += 4 + u16(dir, x + 2)) {
        if (u16(dir, x) !== 1) continue;
        let v = x + 4;
        for (const key of ["size", "packed", "at"]) if (m[key] === 0xffffffff) { m[key] = u64(dir, v); v += 8; }
      }
      if (!name.endsWith("/")) members.push(m);
      at += 46 + nameLen + extraLen + commentLen;
    }
    if (members.some((m) => m.name.startsWith("xl/"))) throw new ListingError("Save the spreadsheet as CSV first.");
    return members;
  }

  // What was given, with each zip and tar laid out as the files inside it. A source is one file to read:
  // its path as the collection has it, its size, and where its bytes are. ``inside`` is its path without the
  // archive it was in, where that is part of ``path``.
  async function sourcesOf(given, opening) {
    const out = [];
    for (const { file, path } of given) {
      const magic = await bytesOf(file.slice(0, 512));
      const no = OPEN && given.length === 1 ? OPEN.cannotOpen(magic) : "";
      if (no) throw new ListingError(no);
      if (magic.length >= 4 && u32(magic, 0) === 0x04034b50) {
        const members = (await zipDirectory(file)).map((m) => ({ path: m.name, size: m.size, packed: m.packed, when: m.when, zip: file, m }));
        for (const s of OPEN ? await innerZips(members, opening) : members) out.push(s);
      } else if (OPEN && (await isTar(file, magic))) {
        for (const s of await tarFiles(file, magic, opening)) out.push(s);
      } else {
        out.push({ path: path || file.name || "", size: file.size, packed: file.size, file, gzip: magic[0] === 0x1f && magic[1] === 0x8b,
          when: file.lastModified ? new Date(file.lastModified).toISOString().slice(0, 19).replace("T", " ") : "" });
      }
    }
    return out;
  }

  // Whether some files have a drive's own list of its files among them.
  const collected = (list) => list.some((s) => placeOf(s.inside || s.path).kind === "index");
  // Some collectors put the collection's zip inside another zip, beside their logs. When the outer zip is not a
  // collection itself, the zips in it are opened too, one level deep and no more.
  async function innerZips(members, opening) {
    const boxes = members.filter((s) => /\.zip$/i.test(s.path) && s.size > 0 && !(s.m.flags & 1));
    if (!boxes.length || collected(members)) return members;
    if (boxes.reduce((n, s) => n + s.size, 0) > MAX_INNER) throw new ListingError("The zips inside this zip are too large for the browser. Unzip it first, then drop the one with the listing here.");
    const onRead = opening("Unpacking the zips inside the zip", boxes.reduce((n, s) => n + s.packed, 0));
    const out = members.filter((s) => !boxes.includes(s)), found = [];
    for (const box of boxes) {
      const blob = await kept(await OPEN.toBlob(await openSource(box, onRead, MAX_INNER)));
      if (blob.size < 22 || u32(await bytesOf(blob.slice(0, 4)), 0) !== 0x04034b50) { out.push(box); continue; } // only named like one
      let list;
      try { list = await zipDirectory(blob); }
      catch (e) { throw new ListingError(`${box.path.split("/").pop()}, a zip inside this one, is damaged or cut short.`); }
      const files = list.map((m) => ({ path: box.path + "/" + m.name, inside: m.name, size: m.size, packed: m.packed, when: m.when, zip: blob, m }));
      if (collected(files)) found.push(box.path.split("/").pop());
      for (const s of files) out.push(s);
    }
    if (found.length > 1) throw new ListingError(`This zip holds ${found.length} zips with a $MFT in each (${found.slice(0, 4).join(", ")}). Unzip it and open one at a time.`);
    return out;
  }

  // The start of a tar, gzipped or not.
  async function isTar(file, magic) {
    if (magic[0] !== 0x1f || magic[1] !== 0x8b) return OPEN.isTar(magic);
    const parts = [];
    let have = 0;
    try {
      const next = await openSource({ file, gzip: true }, () => {});
      for (let chunk; have < 512 && (chunk = await next());) { parts.push(chunk); have += chunk.length; }
    } catch (e) { return false; } // it is damaged, which is said when it is read
    return OPEN.isTar(join(parts, have));
  }

  // UAC's folder for the machine's own files is not part of their paths. Its bodyfile is the list of every file.
  const insideTar = (name) => name.replace(/^(?:\.\/)?(?:\[root\]\/)?/, "");
  const BODYFILE = /(?:^|\/)bodyfile\/bodyfile\.txt$/;

  // A gzipped tar can only be read from start to end, so what may be wanted later is kept as it goes by. The files
  // of a plain one are read from where they are.
  async function tarFiles(file, magic, opening) {
    const gzip = magic[0] === 0x1f && magic[1] === 0x8b;
    const onRead = opening("Unpacking the archive", file.size);
    const want = (name) => {
      if (!gzip) return false;
      return BODYFILE.test(name) || placeOf(insideTar(name)).kind === "index";
    };
    const got = await OPEN.untar(await openSource({ file, gzip }, onRead, MAX_TAR), want, KEEP_READ);
    if (gzip && got.blob.size) await kept(got.blob);
    if (got.short) L.warnings.push("The archive is damaged or cut short, so files are missing. What came before that was read.");
    return got.files.map((f) => {
      const at = gzip ? f.at : f.from, bytes = at < 0 ? null : (gzip ? got.blob : file).slice(at, at + f.size);
      return { path: f.name, inside: insideTar(f.name), size: f.size, packed: bytes ? f.size : 0, when: f.when, file: bytes, tar: true };
    });
  }

  // A Blob the browser had no room for is only found out when it is read.
  let keptBytes = 0; // unpacked so far, for this listing
  async function kept(blob) {
    try { await blob.slice(Math.max(0, blob.size - 1)).arrayBuffer(); keptBytes += blob.size; return blob; }
    catch (e) { throw new ListingError("The browser has no room to unpack this archive. Unpack it first, then drop the folder here."); }
  }

  // Returns a function giving the next chunk of a source's unpacked bytes, or null. ``onRead`` is told how
  // many packed bytes each chunk took.
  async function openSource(s, onRead, most = MAX_UNPACKED) {
    let blob = s.file, pack = s.gzip ? "gzip" : "";
    if (!s.zip && !blob) throw new ListingError("It is too large to keep from the archive. Unpack the archive first, then drop the folder here.");
    if (s.zip) {
      const m = s.m;
      if (m.flags & 1) throw new ListingError("The zip has a password. Unzip it first.");
      if (m.size > most) throw new ListingError("The zipped file is too large.");
      if (m.method !== 0 && m.method !== 8 && !(m.method === 9 && OPEN)) throw new ListingError("This zip uses a compression method the browser cannot open. Unzip it first.");
      const local = await bytesOf(s.zip.slice(m.at, m.at + 30));
      if (local.length < 30 || u32(local, 0) !== 0x04034b50) throw zipDamaged();
      const start = m.at + 30 + u16(local, 26) + u16(local, 28);
      blob = s.zip.slice(start, start + m.packed);
      pack = m.method === 8 ? "deflate-raw" : "";
    }
    let unpacked = 0;
    let stream = blob.stream().pipeThrough(new TransformStream({
      transform(chunk, c) { onRead(chunk.byteLength); c.enqueue(chunk); },
    }));
    if (pack) stream = stream.pipeThrough(new DecompressionStream(pack));
    const reader = stream.getReader();
    const next = async () => {
      let result;
      try { result = await reader.read(); }
      catch (e) { throw new ListingError(pack ? "The compressed file is damaged or cut short." : "The browser could not read the file. It may have changed or been removed."); }
      if (result.done) return null;
      unpacked += result.value.byteLength;
      if (unpacked > most) throw new ListingError("The unpacked file is too large.");
      return result.value;
    };
    if (!s.zip || s.m.method !== 9) return next;
    const inflated = OPEN.inflate64(next, s.m.size); // Deflate64, which the browser cannot unpack by itself
    return async () => {
      try { return await inflated(); }
      catch (e) { throw e instanceof ListingError ? e : new ListingError(e.message); }
    };
  }


  function join(parts, total) {
    const out = new Uint8Array(total);
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
  }

  // ---------------------------------------------------------------- raw $MFT

  const UNKNOWN = "Unknown path";

  function isMft(head) {
    if (head.length < 42 || head[0] !== 0x46 || head[1] !== 0x49 || head[2] !== 0x4c || head[3] !== 0x45) return false;
    const usa = u16(head, 4), size = u32(head, 28);
    return usa >= 40 && usa < 64 && size >= 1024 && size <= 65536 && (size & (size - 1)) === 0;
  }

  async function readRawMft(head, next, includeDeleted, onRead) {
    onRead.checking(0);
    const recordSize = u32(head, 28);
    const recFlags = new Numbers(Uint8Array);   // 1 present, 2 in use, 4 folder
    const recSeq = new Numbers(Uint16Array);
    const baseEntry = new Numbers(Float64Array, -1), baseSeq = new Numbers(Uint16Array);
    const recSize = new Numbers(Float64Array, -1);
    const recTime = new Numbers(Float64Array, Infinity); // Unix seconds
    const recAccessed = new Numbers(Uint32Array); // last opened, as Unix seconds. 0 is unknown.
    const whole = (b, o) => { const s = seconds(b, o); return s > 0 && s < 4294967296 ? s : 0; };
    const linkRec = new Numbers(Int32Array), linkParent = new Numbers(Float64Array);
    const linkParentSeq = new Numbers(Uint16Array), linkSpace = new Numbers(Uint8Array);
    const linkName = new Strings();
    let damaged = 0, hugeSizes = 0, records = 0;
    const utf16 = new TextDecoder("utf-16le", { ignoreBOM: true });
    const seconds = (b, o) => { // FILETIME to Unix seconds, or Infinity
      const t = (BigInt(u32(b, o + 4)) << 32n) | BigInt(u32(b, o));
      if (!t) return Infinity;
      const s = Number(t / 10000000n) - 11644473600;
      return s < 253402300800 ? s : Infinity;
    };
    const size64 = (b, o) => {
      if (u32(b, o + 4) >= 0x200000) { hugeSizes++; return 0; }
      return u64(b, o);
    };

    function record(b, number) {
      if (b[0] !== 0x46 || b[1] !== 0x49 || b[2] !== 0x4c || b[3] !== 0x45) {
        if (u32(b, 0) !== 0) damaged++;
        return;
      }
      // Update sequence: put back the last two bytes of each 512-byte stride.
      const usaAt = u16(b, 4), usaCount = u16(b, 6);
      if (usaCount < 2 || (usaCount - 1) * 512 > recordSize || usaAt + usaCount * 2 > recordSize) { damaged++; return; }
      for (let i = 1; i < usaCount; i++) {
        const end = i * 512 - 2;
        if (b[end] !== b[usaAt] || b[end + 1] !== b[usaAt + 1]) { damaged++; return; }
        b[end] = b[usaAt + i * 2];
        b[end + 1] = b[usaAt + i * 2 + 1];
      }
      const flags = u16(b, 22);
      const used = Math.min(u32(b, 24), recordSize);
      recFlags.set(number, 1 | (flags & 1 ? 2 : 0) | (flags & 2 ? 4 : 0));
      recSeq.set(number, u16(b, 16));
      const base = u32(b, 32) + u16(b, 36) * 4294967296;
      if (base || u16(b, 38)) { baseEntry.set(number, base); baseSeq.set(number, u16(b, 38)); }
      let at = u16(b, 20);
      while (at + 8 <= used) {
        const type = u32(b, at);
        if (type === 0xffffffff) return;
        const len = u32(b, at + 4);
        if (len < 24 || at + len > used) { damaged++; return; }
        const nonResident = b[at + 8], named = b[at + 9];
        if (!nonResident) {
          const contentLen = u32(b, at + 16), c = at + u16(b, at + 20);
          if (c + contentLen > at + len) { damaged++; return; }
          if (type === 0x10 && contentLen >= 16) {
            recTime.set(number, seconds(b, c + 8));
            if (contentLen >= 32) recAccessed.set(number, whole(b, c + 24));
          } else if (type === 0x30 && contentLen >= 66) {
            const nameLen = b[c + 64];
            if (66 + nameLen * 2 > contentLen) { damaged++; return; }
            linkRec.push(number);
            linkParent.push(u32(b, c) + u16(b, c + 4) * 4294967296);
            linkParentSeq.push(u16(b, c + 6));
            linkSpace.push(b[c + 65]);
            linkName.push(utf16.decode(b.subarray(c + 66, c + 66 + nameLen * 2)));
          } else if (type === 0x80 && !named) recSize.set(number, contentLen);
        } else if (type === 0x80 && !named && len >= 64) {
          // Only the first extent holds the true size.
          if (u32(b, at + 16) === 0 && u32(b, at + 20) === 0) recSize.set(number, size64(b, at + 48));
        }
        at += len;
      }
    }

    let pending = [head], have = head.length, done = false;
    while (!done) {
      const chunk = await next();
      if (chunk) { pending.push(chunk); have += chunk.length; }
      else done = true;
      if (have >= 1 << 20 || done) {
        const all = join(pending, have);
        let at = 0;
        for (; at + recordSize <= all.length; at += recordSize) {
          record(all.subarray(at, at + recordSize), records++);
          if (records > 20e6) throw new ListingError("More than 20 million records. This $MFT is too large for the browser.");
        }
        const left = all.slice(at);
        pending = [left]; have = left.length;
      }
    }
    if (have) L.warnings.push("The $MFT ends part way through a record. It may be cut short.");

    // Folder information held in an extension record belongs to its base record.
    const ownerOf = (n) => {
      const base = baseEntry.get(n);
      if (base < 0) return n;
      if (base >= records || !(recFlags.get(base) & 1) || baseEntry.get(base) >= 0) return -1;
      const want = baseSeq.get(n), got = recSeq.get(base);
      // Freeing a record raises its sequence number by one.
      return got === want || (!(recFlags.get(base) & 2) && got === ((want + 1) & 0xffff)) ? base : -1;
    };
    for (let n = 0; n < recFlags.length; n++) {
      if (baseEntry.get(n) < 0 || recSize.get(n) < 0) continue;
      const base = ownerOf(n);
      if (base >= 0 && recSize.get(base) < 0 && !(recFlags.get(n) & 2) === !(recFlags.get(base) & 2)) recSize.set(base, recSize.get(n));
    }

    // Chain each record's names, in order.
    const first = new Int32Array(records).fill(-1), after = new Int32Array(linkRec.length);
    for (let i = linkRec.length - 1; i >= 0; i--) {
      const n = linkRec.a[i];
      const owner = ownerOf(n);
      if (owner < 0 || !(recFlags.get(n) & 2) !== !(recFlags.get(owner) & 2)) continue;
      after[i] = first[owner];
      first[owner] = i;
    }
    const primary = (entry) => {
      let best = -1, rank = 9;
      for (let i = first[entry]; i >= 0; i = after[i]) {
        const space = linkSpace.a[i];
        const r = space === 1 || space === 3 ? 0 : space === 2 ? 2 : 1;
        if (r < rank) { rank = r; best = i; }
      }
      return best;
    };

    // The folder path a name sits in, checking sequence numbers on the way up.
    const paths = new Map([[5, ""]]);
    function parentOf(link) {
      const p = linkParent.a[link];
      if (p >= records || (recFlags.get(p) & 5) !== 5 || baseEntry.get(p) >= 0) return -1;
      const want = linkParentSeq.a[link], got = recSeq.get(p);
      if (want && got !== want && !(!(recFlags.get(p) & 2) && got === ((want + 1) & 0xffff))) return -1;
      return p;
    }
    function folderOf(link) {
      const chain = [], on = new Set();
      let p = parentOf(link), prefix = null;
      while (prefix === null) {
        if (p < 0) prefix = UNKNOWN;
        else if (paths.has(p)) prefix = paths.get(p);
        else if (on.has(p) || chain.length >= 512 || primary(p) < 0) prefix = UNKNOWN;
        else { on.add(p); chain.push(p); p = parentOf(primary(p)); }
      }
      while (chain.length) {
        const entry = chain.pop();
        const name = linkName.get(primary(entry));
        prefix = prefix ? prefix + "\\" + name : name;
        if (prefix.length > 32768) prefix = UNKNOWN;
        paths.set(entry, prefix);
      }
      return prefix;
    }

    const stamp = (s) => s === Infinity ? "" : new Date(s * 1000).toISOString().slice(0, 19).replace("T", " ");
    for (let n = 0; n < records; n++) {
      if (!(n & 4095)) onRead.checking(n / records);
      if (first[n] < 0 || !(recFlags.get(n) & 1)) continue;
      const gone = !(recFlags.get(n) & 2), listed = includeDeleted || !gone;
      const isFolder = recFlags.get(n) & 4;
      if (!listed) continue;
      let long = false;
      for (let i = first[n]; i >= 0; i = after[i]) if (linkSpace.a[i] !== 2) long = true;
      const seen = new Set();
      for (let i = first[n]; i >= 0; i = after[i]) {
        if (long && linkSpace.a[i] === 2) continue; // the 8.3 short name
        const name = linkName.get(i);
        if (!name || (name === "." && n === 5)) continue;
        const folder = folderOf(i);
        if (isFolder) {
          folderIndex(folder ? folder + "\\" + name : name);
          break;
        }
        const key = folder + "\\" + name;
        if (seen.has(key)) continue;
        seen.add(key);
        addFile(folder, name, Math.max(0, recSize.get(n)), stamp(recTime.get(n)), "", { accessed: stampOf(recAccessed.get(n)) });
      }
    }
    if (damaged) L.warnings.push(damaged.toLocaleString("en-GB") + " damaged records or attributes were skipped, so some files may be missing.");
    if (hugeSizes) L.warnings.push(hugeSizes.toLocaleString("en-GB") + " files have an impossible size. It is shown as 0.");
  }


  // Where a collected file came from, and what kind it is. Collectors keep the path, each under folders of
  // its own (C\Windows, uploads\auto\C%3A\Windows), so what follows the drive letter is the path on the machine.
  function placeOf(given) {
    let p = given;
    // Windows writes "/" in a log's name as "%4": the firewall's is "...Security%4Firewall.evtx", which is no code for "O".
    if (p.includes("%")) { try { p = decodeURIComponent(p.replace(/%4(?=[a-z])/gi, "%254")); } catch (e) { /* not that kind of name */ } }
    const parts = p.replaceAll("/", "\\").split("\\").filter((x) => x && x !== ".");
    let drive = -1;
    for (let i = 0; i < Math.min(5, parts.length - 1) && drive < 0; i++) if (/^[a-z]:?$/i.test(parts[i])) drive = i;
    const kept = parts.slice(drive + 1), name = kept.pop() || "", low = name.toLowerCase(), letter = drive < 0 ? "" : parts[drive][0].toLowerCase();
    const folder = kept.join("\\");
    let kind = "other";
    if (low === "$mft") kind = "index";
    return { kind, folder, name, drive: letter };
  }


  // ---------------------------------------------------------------- loading

  const FORMATS = { raw: "Raw NTFS $MFT", mft: "MFTECmd $MFT CSV", chainsaw: "Chainsaw $MFT CSV", csv: "CSV file list", json: "JSON export", dir: "dir /s output",
    body: "Bodyfile", text: "Text list of paths", pack: "Trawl offline copy", collection: "Files in the archive" };

  // The listing itself: a $MFT, or one of the other ways of listing files. Returns which it was.
  async function readListing(s, includeDeleted, onRead) {
    const next = await openSource(s, onRead);
    const headParts = [];
    let headLen = 0, chunk;
    while (headLen < 262144 && (chunk = await next())) { headParts.push(chunk); headLen += chunk.length; }
    const head = join(headParts, headLen);
    if (isMft(head)) {
      await readRawMft(head, next, includeDeleted, onRead);
      return "raw";
    }
    const encoding = encodingOf(head);
    const decode = decoderFor(encoding);
    let ended = headLen < 262144;
    const startText = decode(head, ended);
    const format = formatOf(startText.slice(0, 65536));
    let reader = null, push = null;
    const json = [];
    let jsonLen = 0;
    if (format === "json") {
      push = (text) => {
        jsonLen += text.length;
        if (jsonLen > MAX_JSON) throw new ListingError("The JSON is over 250 MB. Use a CSV listing instead.");
        json.push(text);
      };
    } else {
      reader = format === "pack" ? packReader() : format === "mft" ? mftCsvReader(includeDeleted) : format === "csv" || format === "chainsaw" ? csvReader(includeDeleted) : format === "dir" ? dirReader() : format === "body" ? bodyReader(includeDeleted) : textReader();
      push = lineSplitter(reader.line);
    }
    push(startText, ended);
    while (!ended) {
      chunk = await next();
      ended = !chunk;
      push(decode(chunk || new Uint8Array(0), ended), ended);
    }
    if (format === "json") readJson(json.join(""));
    else reader.end();
    return format;
  }

  // ``given`` is what was dropped: one listing, or a zip or folder with one in it.
  async function load(given, includeDeleted) {
    L = newListing();
    keptBytes = 0;
    // Unpacking what is inside an archive comes before the reading, whose size is not known until it is done.
    let before = 0, opened = 0, told = 0, soFar = 0;
    const opening = (what, size) => {
      before += size;
      told = 0;
      return (n) => {
        opened += n;
        if (performance.now() - told < 150) return;
        told = performance.now();
        self.postMessage({ type: "progress", fraction: soFar = Math.max(soFar, Math.min(1, opened / before) * 0.6), files: 0, what });
      };
    };
    const sources = await sourcesOf(given, opening);
    if (!sources.length) throw new ListingError("That zip has no files in it.");
    for (const s of sources) {
      Object.assign(s, placeOf(s.inside || s.path));
      if (s.tar && s.file && BODYFILE.test(s.path)) s.kind = "index";
    }
    // One file is the listing. In a zip or a folder it has to be found.
    const plain = sources.length === 1;
    let index = plain ? sources[0] : null;
    if (!plain) {
      // The largest $MFT, or failing that the one listing there is.
      for (const s of sources) if (s.kind === "index" && (!index || s.size > index.size)) index = s;
      const lists = sources.filter((s) => s.kind === "other" && !s.tar && /\.(?:csv|tsv|txt|gz)$/i.test(s.name));
      // Trawl's own collector script has no $MFT: its file list is Live\files.csv, beside other tables.
      const own = lists.find((s) => /^live$/i.test(s.folder) && s.name.toLowerCase() === "files.csv");
      if (!index) index = own || (lists.length === 1 ? lists[0] : null);
    }
    const reading = sources.filter((s) => s === index);
    const total = reading.reduce((n, s) => n + s.packed, 0);
    // About how much memory this takes, in bytes, as measured: half a gigabyte to work in, what was unpacked, and about
    // 400 bytes for each file. A $MFT has 1 KB for each, and a line of any other list is some 150 bytes.
    const table = !!index && /^\$?mft$/i.test(index.name), needs = 5e8 + keptBytes + (index ? index.size * (table ? 0.4 : 2.7) : 0);
    // A $MFT is read quickly. Checking the names in it takes longer than all the rest and reads nothing, so it
    // counts as twice what there is to read: without that the bar stands still for most of the wait.
    let read = 0, posted = 0, what = "", extra = table ? total * 2 : 0, checked = 0;
    const onRead = (n) => {
      read += n;
      if (performance.now() - posted < 150) return;
      posted = performance.now();
      const part = total ? Math.min(1, (read + checked) / (total + extra)) : 1;
      self.postMessage({ type: "progress", fraction: soFar = Math.max(soFar, start + (1 - start) * part), files: L.names.length, what, needs });
    };
    const start = soFar;
    onRead.checking = (share) => {
      extra = total * 2;
      checked = extra * share;
      what = share ? "Checking each name" : "Reading the file list";
      onRead(0);
    };
    if (!index && sources.every((s) => s.kind === "other" && !s.tar)) throw new ListingError(`None of these ${sources.length.toLocaleString("en-GB")} files is the only listing, so it is not clear which to read. Drop one listing at a time.`);
    let format = "collection";
    if (index) {
      format = await readListing(index, includeDeleted, onRead);
      checked = extra;
    } else {
      for (const s of sources) addFile(s.folder, s.name, s.size, s.when, "", null);
      L.warnings.push("There is no list of files in this archive, so these are the files in the archive itself.");
    }
    self.postMessage({ type: "progress", fraction: 1, files: L.names.length, sorting: true });
    finish(format);
  }

  // Remove repeated lines (the last one wins) and folders listed as files.
  function dropRepeats(removed, folders) {
    const last = new Int32Array(folders).fill(-1), before = new Int32Array(removed.length);
    for (let i = 0; i < removed.length; i++) {
      const f = L.folder.a[i];
      before[i] = last[f];
      last[f] = i;
    }
    for (let f = 0; f < folders; f++) {
      const path = L.paths[f], seen = new Set();
      for (let i = last[f]; i >= 0; i = before[i]) {
        const name = L.names.get(i);
        if (seen.has(name) || L.byPath.has(path ? path + "\\" + name : name)) removed[i] = 1;
        else seen.add(name);
      }
    }
  }

  // Number folders depth first, then total everything.
  function finish(format) {
    L.names.seal();
    L.modified.seal();
    if (L.term) { L.term.seal(); L.also.seal(); }
    const n = L.paths.length, files = L.names.length;
    const kids = Array.from({ length: n }, () => null);
    for (let i = 1; i < n; i++) (kids[L.parents[i]] || (kids[L.parents[i]] = [])).push(i);
    const lower = L.paths.map((p) => p.toLowerCase());
    const order = [], stack = [0];
    while (stack.length) {
      const i = stack.pop();
      order.push(i);
      if (kids[i]) {
        kids[i].sort((a, b) => (lower[a] > lower[b] ? -1 : lower[a] < lower[b] ? 1 : 0));
        for (const k of kids[i]) stack.push(k);
      }
    }
    const seqOf = new Int32Array(n);
    order.forEach((old, seq) => { seqOf[old] = seq; });

    // As listings._drop_repeats: not for either kind of $MFT.
    const removed = new Uint8Array(files);
    if (format !== "raw" && format !== "mft" && format !== "pack") dropRepeats(removed, n);

    const paths = order.map((i) => L.paths[i]);
    const info = order.map((i) => L.info[i]);
    const parent = new Int32Array(n), end = new Int32Array(n);
    order.forEach((old, seq) => { parent[seq] = old ? seqOf[L.parents[old]] : -1; end[seq] = seq; });
    for (let s = n - 1; s > 0; s--) end[parent[s]] = Math.max(end[parent[s]], end[s]);

    // Files in folder order, so a folder and everything under it is one run.
    const count = new Int32Array(n + 1);
    let total = 0;
    for (let i = 0; i < files; i++) {
      L.folder.a[i] = seqOf[L.folder.a[i]];
      if (!removed[i]) { count[L.folder.a[i] + 1]++; total++; }
    }
    if (!total) throw new ListingError("No files were found in that listing.");
    for (let s = 0; s < n; s++) count[s + 1] += count[s];
    const sorted = new Int32Array(total), place = count.slice(0, n);
    for (let i = 0; i < files; i++) if (!removed[i]) sorted[place[L.folder.a[i]]++] = i;

    Object.assign(L, { format, paths, info, parent, end, sorted, start: count, byPath: null, parents: null,
      cache: null, cells: new Map(), ticks: new Map(), version: 0, on: new Uint8Array(n), has: new Uint8Array(n) });
    // An offline copy opens with the confidence bar where it stood when the copy was made.
    setBar(L.pack ? L.pack.bar : 0);
    // As readers.PARTIAL.
    if (format === "chainsaw") L.warnings.push("This lists only the records Chainsaw flagged, not every file on the drive.");
    if (L.badStatus) L.warnings.push(L.badStatus.toLocaleString("en-GB") + " values in the Status column were not recognised and were ignored.");

    const from = L.pack ? { name: L.pack.name, made: L.pack.made, source: L.pack.source, countries: L.pack.countries,
      reviews: [...L.pack.reviews].map(([path, r]) => ({ path, decision: r.decision, note: r.note || "", reviewer: r.reviewer || "", reviewed_at: r.reviewed_at || "" })) } : null;
    self.postMessage({ type: "done", summary: { format: FORMATS[format], folders: n - 1, files: total, high: L.all[0], hasStatus: L.hasStatus, warnings: L.warnings, pack: from } });
  }

  // ---------------------------------------------------------------- the confidence bar
  // A match with fewer points than the bar is counted as no match everywhere.
  // L.real keeps what was found, and L.severity, L.rule and L.evidence are
  // what counts. With the bar at 0 they are the same arrays.

  function setBar(bar) {
    const most = R.confidence.most;
    bar = L.sure && Number.isInteger(bar) && bar > 0 ? Math.min(bar, most) : 0;
    if (!L.real) L.real = { severity: L.severity, rule: L.rule, evidence: L.evidence };
    const real = L.real, files = L.names.length;
    if (!bar) Object.assign(L, real);
    else {
      const severity = new Int8Array(files), rule = new Uint16Array(files), evidence = new Uint8Array(files);
      for (let i = 0; i < files; i++) {
        if (real.severity.a[i] > 0 && pointsOf(L.why.a[i]) < bar) continue; // left at no match
        severity[i] = real.severity.a[i]; rule[i] = real.rule.a[i]; evidence[i] = real.evidence.a[i];
      }
      Object.assign(L, { severity: { a: severity }, rule: { a: rule }, evidence: { a: evidence } });
    }
    L.bar = bar;
    // Files directly in each folder: ten numbers, files then bytes, each in the
    // order High, Medium, Low, No match, System.
    const own = new Float64Array(L.paths.length * 10);
    for (let at = 0; at < L.sorted.length; at++) {
      const f = L.sorted[at], to = L.folder.a[f] * 10 + 3 - L.severity.a[f];
      own[to]++;
      own[to + 5] += L.size.a[f];
    }
    L.own = own;
    L.all = rollUp(own, L.parent);
    applyTicks();
  }

  // As listings.confidence_of: ticked matches by their points, and where the bar is.
  function sureness() {
    const points = new Array(R.confidence.most + 1).fill(0), real = L.real.severity.a;
    if (L.sure) for (let at = 0; at < L.sorted.length; at++) {
      const i = L.sorted[at];
      if (real[i] > 0 && L.on[L.folder.a[i]]) points[pointsOf(L.why.a[i])]++;
    }
    return { ready: L.sure, bar: L.bar, points, why: L.sure ? "" : "This offline copy was made before matches had a confidence." };
  }
  function bar({ level }) {
    if (level !== undefined && level !== L.bar) setBar(level);
    return sureness();
  }

  // ---------------------------------------------------------------- ticks

  // Add every folder's numbers to the folder above it.
  function rollUp(own, parent) {
    const all = own.slice();
    for (let s = parent.length - 1; s > 0; s--) {
      const from = s * 10, to = parent[s] * 10;
      for (let v = 0; v < 10; v++) all[to + v] += all[from + v];
    }
    return all;
  }

  // A folder follows the closest folder above it that has its own tick.
  function applyTicks() {
    const n = L.paths.length, on = L.on, has = L.has;
    for (let s = 0; s < n; s++) {
      const own = L.ticks.get(L.paths[s]);
      on[s] = own === undefined ? (s ? on[L.parent[s]] : 1) : own ? 1 : 0;
      has[s] = L.start[s] === L.start[s + 1] ? 0 : on[s] ? 2 : 1; // bit 1: holds unticked files, bit 2: ticked files
    }
    for (let s = n - 1; s > 0; s--) has[L.parent[s]] |= has[s];
    L.version++;
    L.cache = null;
    L.cells.clear();
    L.ticked = L.all;
    if (L.ticks.size) {
      const own = L.own.slice();
      for (let s = 0; s < n; s++) if (!on[s]) own.fill(0, s * 10, s * 10 + 10);
      L.ticked = rollUp(own, L.parent);
    }
  }

  // Tick or untick a folder and everything below it.
  function tick({ seq, on }) {
    const path = L.paths[seq];
    if (!path) L.ticks.clear();
    else {
      for (const key of L.ticks.keys()) if (key === path || key.startsWith(path + "\\")) L.ticks.delete(key);
    }
    applyTicks();
    if (!!L.on[seq] !== on) {
      L.ticks.set(path, on);
      applyTicks();
    }
    return { custom: L.ticks.size > 0 };
  }

  // ---------------------------------------------------------------- queries
  // The same answers as folders, folder_map, cells and hot_folders in listings.py.

  // A path as a number.
  function markOf(text) {
    let a = 0xdeadbeef, b = 0x41c6ce57;
    for (let i = 0; i < text.length; i++) { const c = text.charCodeAt(i); a = Math.imul(a ^ c, 2654435761); b = Math.imul(b ^ c, 1597334677); }
    a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909);
    b = Math.imul(b ^ (b >>> 16), 2246822507) ^ Math.imul(a ^ (a >>> 13), 3266489909);
    return 4294967296 * (2097151 & b) + (a >>> 0);
  }
  // The choices made by hand, so a page that was refreshed can put them back. Folders are given by number.
  function choices({ ticks }) {
    if (ticks) { L.ticks = new Map(ticks.filter(([seq]) => L.paths[seq] !== undefined).map(([seq, on]) => [L.paths[seq], !!on])); applyTicks(); }
    const out = [];
    if (L.ticks.size) L.paths.forEach((path, seq) => { if (L.ticks.has(path)) out.push([seq, L.ticks.get(path)]); });
    return { custom: L.ticks.size > 0, ticks: out };
  }

  // A review is which folders a person ticked, saved as a file to carry on from another day or on another computer.
  // Folders are numbers (markOf), so the only words in it are the listing's name. Trawl DFIR Kit reads and writes the
  // same file, with what was marked there.
  const REVIEW = "Trawl review", isTime = (x, shape) => typeof x === "string" && shape.test(x) && Number.isFinite(Date.parse(x));
  const isStamp = (x) => isTime(x, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
  const printOf = () => markOf(L.paths.length + "\n" + L.paths.join("\n"));
  function review({ name }) {
    const made = { what: REVIEW, v: 1, saved: nowStamp(), listing: { name: String(name || ""), files: L.names.length, print: printOf() },
      ticks: [...L.ticks].map(([path, on]) => [markOf(path), on]), checked: {}, relevant: {}, aside: {}, dates: null };
    return new Blob([JSON.stringify(made, null, 1), "\n"], { type: "application/json" });
  }
  // Put a saved review back. It could come from anywhere, so nothing in it is used that is not of the right shape.
  // One from another listing is only described, until ``sure``.
  function restore({ text, sure = false }) {
    let r = null;
    try { r = JSON.parse(String(text).replace(/^\ufeff/, "")); } catch { /* said below */ }
    if (!r || r.what !== REVIEW) throw new ListingError("That is not a saved review. Choose a file that Save review made.");
    if (r.v !== 1) throw new ListingError("That review was saved by a newer copy of Trawl than this one. Use the newer copy to load it.");
    // What was marked in Investigate is for Trawl DFIR Kit. It is counted, so the page can say so.
    const count = (x) => (x && typeof x === "object" && !Array.isArray(x) ? Object.keys(x).length : 0), marks = count(r.relevant) + count(r.aside) + count(r.checked);
    const from = r.listing && typeof r.listing === "object" ? r.listing : {};
    if (from.print !== printOf() && !sure) return { other: true, name: String(from.name || "").slice(0, 200), files: Number(from.files) || 0, saved: isStamp(r.saved) ? r.saved : "" };
    const ticks = new Map((Array.isArray(r.ticks) ? r.ticks : []).filter((x) => Array.isArray(x) && Number.isSafeInteger(x[0])).map(([mark, on]) => [mark, !!on]));
    let ticked = 0;
    if (ticks.size) for (const path of L.paths) { const mark = markOf(path); if (ticks.has(mark)) { L.ticks.set(path, ticks.get(mark)); ticked++; } }
    if (ticked) applyTicks();
    return { ticked, custom: L.ticks.size > 0, marks };
  }

  const nameOf = (path) => path.slice(path.lastIndexOf("\\") + 1);
  const numbers = (from, seq) => Array.from(from.subarray(seq * 10, seq * 10 + 10));
  const add = (list) => list.reduce((a, b) => a + b, 0);
  const filesIn = (from, seq) => add(numbers(from, seq).slice(0, 5));

  function describe(seq) {
    const on = L.has[seq] & 2, total = numbers(on ? L.ticked : L.all, seq);
    let folders = 0;
    for (let c = seq + 1; c <= L.end[seq]; c = L.end[c] + 1) if (filesIn(L.all, c)) folders++;
    return { seq, name: nameOf(L.paths[seq]), path: L.paths[seq], counts: total.slice(0, 5), bytes: add(total.slice(5)),
      state: ["on", "off", "on", "mixed"][L.has[seq]], direct: L.start[seq + 1] - L.start[seq], folders,
      review: L.pack ? reviewFor(L.paths[seq]) : undefined };
  }

  function folders({ parent, show }) {
    if (show) return { folders: show.map(describe) };
    const trail = [], inside = [];
    for (let at = parent; at >= 0; at = L.parent[at]) trail.unshift({ seq: at, name: nameOf(L.paths[at]), path: L.paths[at] });
    for (let c = parent + 1; c <= L.end[parent]; c = L.end[c] + 1) if (filesIn(L.all, c)) inside.push(describe(c));
    return { trail, folder: describe(parent), folders: inside };
  }

  const MAP_LEVELS = 4, MAP_CHILDREN = 24, MAP_SMALLEST = 0.004;
  function map({ folder, by }) {
    const from = by === "bytes" ? 5 : 0, weigh = (t) => add(t.slice(from, from + 5));
    const smallest = weigh(numbers(L.ticked, folder)) * MAP_SMALLEST;
    function part(seq, level) {
      const total = numbers(L.ticked, seq), own = numbers(L.own, seq);
      const out = { seq, name: nameOf(L.paths[seq]), files: total.slice(0, 5), bytes: total.slice(5),
        own: L.on[seq] && L.start[seq + 1] > L.start[seq] ? [own.slice(0, 5), own.slice(5)] : null, children: [], more: null };
      if (level === MAP_LEVELS) return out;
      const inside = [];
      for (let c = seq + 1; c <= L.end[seq]; c = L.end[c] + 1) {
        const t = numbers(L.ticked, c);
        if (add(t.slice(0, 5))) inside.push([c, t, weigh(t)]);
      }
      inside.sort((a, b) => b[2] - a[2]);
      const shown = inside.slice(0, MAP_CHILDREN).filter((c) => c[2] >= smallest);
      out.children = shown.map((c) => part(c[0], level + 1));
      if (inside.length > shown.length) {
        const rest = new Array(10).fill(0);
        for (const c of inside.slice(shown.length)) c[1].forEach((v, i) => { rest[i] += v; });
        out.more = { folders: inside.length - shown.length, files: rest.slice(0, 5), bytes: rest.slice(5) };
      }
      return out;
    }
    const types = new Map();
    if (L.on[folder]) for (let at = L.start[folder]; at < L.start[folder + 1]; at++) {
      const i = L.sorted[at], key = L.rule.a[i] * 8 + L.severity.a[i] + 1;
      if (!types.has(key)) types.set(key, [L.rule.a[i] ? ruleInfo(L.rule.a[i]).label : "", L.severity.a[i], 0, 0]);
      const t = types.get(key);
      t[2]++;
      t[3] += L.size.a[i];
    }
    return { node: part(folder, 0), types: [...types.values()].sort((a, b) => b[2] - a[2]) };
  }

  // backend/contents.py: a guess at what a file holds, from its type and size.
  // band gives [form, sentence, joining word], or null with nothing to go on.
  function band(name, size) {
    const bands = bandsOf.get(splitExt(name)[1]);
    if (!bands || !(size > 0)) return null;
    for (const [below, form, text, join] of bands) if (below === null || size < below) return [form, text, join];
    return null;
  }
  // A rule's own words, or else its group's. A group typed in Settings is quoted.
  const subject = (category, rule) => Object.hasOwn(R.contents.rules, rule || "") ? R.contents.rules[rule]
    : Object.hasOwn(R.contents.subjects, category) ? R.contents.subjects[category] : category ? `\u201c${category}\u201d` : "";
  // The same for files of several rules in one group: "invoices and expenses".
  function subjects(category, rules) {
    const words = Object.keys(R.contents.rules).filter((rule) => rules.has(rule)).map((rule) => R.contents.rules[rule]);
    if (!words.length || [...rules].some((rule) => !Object.hasOwn(R.contents.rules, rule))) words.push(subject(category));
    const each = [...new Set(words)].filter(Boolean);
    return each.length > 1 ? each.slice(0, -1).join(", ") + " and " + each[each.length - 1] : each.join("");
  }
  function guess(name, size, category, rule) {
    const found = band(name, size);
    if (!found) return "";
    const about = found[2] ? subject(category, rule) : "";
    return found[1] + "." + (about ? ` Possibly ${found[2]} ${about}.` : "");
  }
  function phrase(form, category, rules) {
    const [name, join] = R.contents.forms[form], about = subjects(category, rules);
    return about ? `${name} ${join} ${about}` : name;
  }

  // pii.likelihood and listings._likely: how likely each category of record is
  // to be there, from each matched rule's score and its number of files.
  // Returns [category, likelihood 0-100, files, rules], likeliest first.
  function likely(perRule) {
    const by = new Map();
    for (const [id, files] of perRule) {
      const rule = ruleInfo(id), chance = Math.min(Math.max(rule.score, 0), 99) / 100;
      const c = by.get(rule.category) || { miss: 1, files: 0, rules: 0 };
      c.miss *= (1 - chance) ** (1 + Math.log10(files));
      c.files += files;
      c.rules++;
      by.set(rule.category, c);
    }
    return [...by].map(([category, c]) => [category, Math.floor(100 * (1 - c.miss) + 0.5), c.files, c.rules])
      .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  }

  function cells({ folder }) {
    if (L.cells.has(folder)) return L.cells.get(folder);
    const found = new Map(), perRule = new Map(), forms = new Map();
    for (let at = L.start[folder]; at < L.start[L.end[folder] + 1]; at++) {
      const i = L.sorted[at];
      if (!L.on[L.folder.a[i]]) continue;
      if (L.rule.a[i]) {
        perRule.set(L.rule.a[i], (perRule.get(L.rule.a[i]) || 0) + 1);
        // What the matched files likely hold: [form, category, files, bytes, severity, rules].
        // A category can hold rules of different levels, so each level has its own row.
        const { category, label } = ruleInfo(L.rule.a[i]), form = category && band(L.names.get(i), L.size.a[i]);
        if (form) {
          const key = form[0] + "\n" + category + "\n" + L.severity.a[i], both = forms.get(key) || [form[0], category, 0, 0, L.severity.a[i], new Set()];
          both[2]++;
          both[3] += L.size.a[i];
          both[5].add(label);
          forms.set(key, both);
        }
      }
      const key = (L.year.a[i] * 8 + L.severity.a[i] + 1) * 65536 + L.rule.a[i];
      let row = found.get(key);
      if (!row) found.set(key, row = [L.year.a[i] ? String(L.year.a[i]) : "", L.severity.a[i], L.rule.a[i] ? ruleInfo(L.rule.a[i]).label : "", 0, 0, 0]);
      row[3]++;
      row[4] += L.size.a[i];
      if (L.evidence.a[i] === 2) row[5]++;
    }
    // Most sensitive first, then the most files, then the order of the forms in backend/contents.py.
    const place = Object.keys(R.contents.forms);
    const order = (a, b) => b[4] - a[4] || b[2] - a[2] || place.indexOf(a[0]) - place.indexOf(b[0]) || (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0);
    const out = { cells: [...found.values()], likely: likely(perRule),
      forms: [...forms.values()].sort(order).map(([form, category, files, bytes, severity, rules]) => [form, R.contents.forms[form][0], category, phrase(form, category, rules), files, bytes, severity]) };
    if (L.cells.size > 60) L.cells.clear();
    L.cells.set(folder, out);
    return out;
  }

  // Folders with the most files of one sensitivity directly inside them.
  function hot({ folder, severity }) {
    const out = [], at = 3 - severity;
    for (let s = folder; s <= L.end[folder]; s++) if (L.on[s] && L.own[s * 10 + at]) out.push([s, L.own[s * 10 + at]]);
    return { folders: out.sort((a, b) => b[1] - a[1]).slice(0, 200).map(([seq, files]) => {
      const rules = new Map();
      for (let i = L.start[seq]; i < L.start[seq + 1]; i++) {
        const f = L.sorted[i];
        if (L.severity.a[f] === severity && L.rule.a[f]) rules.set(L.rule.a[f], (rules.get(L.rule.a[f]) || 0) + 1);
      }
      const names = [...rules].map(([id, n]) => [ruleInfo(id).label, n]).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
      return { seq, path: L.paths[seq], files, rules: names.map(([label]) => label) };
    }) };
  }

  // Positions in L.sorted that pass the filters. Kept for paging.
  function matches(f) {
    const key = JSON.stringify([f.folder, !!f.direct, f.severity, f.rule, f.category, f.form, f.year, f.evidence, f.filetype, f.q, f.sort, !!f.desc, f.opened, f.level]);
    if (L.cache && L.cache.key === key) return L.cache.found;
    const from = L.start[f.folder], to = L.start[(f.direct ? f.folder : L.end[f.folder]) + 1];
    const q = f.q.toLowerCase();
    const inPath = q ? L.paths.map((p) => p.toLowerCase().includes(q)) : null;
    const found = new Int32Array(to - from), last = new Date().getUTCFullYear() + 1;
    // Last opened between two days, as "2024-03-13..2024-03-14".
    let openFrom = 0, openTo = 0;
    if (f.opened) {
      const [a, b = a] = f.opened.split("..");
      if (!/^\d{4}-\d\d-\d\d$/.test(a) || !/^\d{4}-\d\d-\d\d$/.test(b)) throw new ListingError("Give the days as 2024-03-13..2024-03-14.");
      openFrom = secondsOf(a); openTo = secondsOf(b) + 86400;
    }
    // How sure the match is: Strong, Fair or Weak whether or not the bar counts it, or "under" for all it leaves out.
    if (f.level && !["1", "2", "3", "under"].includes(String(f.level))) throw new ListingError("Unknown confidence.");
    const real = L.real.severity.a, level = f.level ? String(f.level) : "";
    let n = 0;
    for (let at = from; at < to; at++) {
      const i = L.sorted[at];
      if (!f.direct && !L.on[L.folder.a[i]]) continue; // an unticked folder can still be looked at
      if (level && !(L.sure && real[i] > 0 && (level === "under" ? pointsOf(L.why.a[i]) < L.bar : levelOf(pointsOf(L.why.a[i])) === Number(level)))) continue;
      if (f.severity !== "" && L.severity.a[i] !== Number(f.severity)) continue;
      if (f.rule && !(L.rule.a[i] && ruleInfo(L.rule.a[i]).label === f.rule)) continue;
      if (f.category && !(L.rule.a[i] && ruleInfo(L.rule.a[i]).category === f.category)) continue;
      if (f.form && (band(L.names.get(i), L.size.a[i]) || [""])[0] !== f.form) continue;
      if (f.year === "none" ? L.year.a[i] >= 1980 && L.year.a[i] <= last : f.year && L.year.a[i] !== Number(f.year)) continue;
      if (f.opened && !(L.accessed.a[i] >= openFrom && L.accessed.a[i] < openTo)) continue;
      if (f.evidence === "name" && L.evidence.a[i] !== 1 && L.evidence.a[i] !== 3) continue;
      if (f.evidence === "folder" && L.evidence.a[i] !== 2) continue;
      if (f.filetype && (kindOf.get(splitExt(L.names.get(i))[1]) || "other") !== f.filetype) continue;
      if (q && !inPath[L.folder.a[i]] && !L.names.get(i).toLowerCase().includes(q)) continue;
      found[n++] = i;
    }
    L.cache = { key, found: inOrder(found.subarray(0, n), f.sort, f.desc) };
    return L.cache.found;
  }

  function inOrder(found, sort, desc) {
    const read = { severity: (i) => L.severity.a[i], size: (i) => L.size.a[i], name: (i) => L.names.get(i).toLowerCase(),
      modified: (i) => L.year.a[i] + " " + L.modified.get(i) }[sort];
    if (!read) return found;
    const way = desc ? -1 : 1, value = Array.from(found, read);
    const order = Uint32Array.from(found, (_, at) => at);
    return order.sort((a, b) => (value[a] < value[b] ? -way : value[a] > value[b] ? way : a - b)).map((at) => found[at]);
  }

  function fileRow(i) {
    const seq = L.folder.a[i], name = L.names.get(i);
    // An offline copy carries what was decided when it was made.
    const S = L.real;
    let c = L.term ? { severity: S.severity.a[i], rule: S.rule.a[i], evidence: S.evidence.a[i], term: L.term.get(i), also: L.also.get(i) }
      : classify(L.info[seq], name, true);
    let info = c.rule ? ruleInfo(c.rule) : null;
    // As listings._settle: the points, the answers behind them, and what a match under the bar was.
    const matched = L.sure && c.severity > 0, points = matched ? pointsOf(L.why.a[i]) : null;
    const below = matched && points < L.bar ? { severity: c.severity, rule: info.label, category: info.category, evidence: EVIDENCE[c.evidence], term: c.term } : null;
    if (below) { c = { severity: 0, rule: 0, evidence: 0, term: "", also: "" }; info = null; }
    return { folder_seq: seq, folder: L.paths[seq], name, size: L.size.a[i], modified: L.modified.get(i),
      accessed: stampOf(L.accessed.a[i] || 0), status: R.statuses[L.status.a[i]],
      severity: c.severity, rule: info ? info.label : "", category: info ? info.category : "",
      contents: guess(name, L.size.a[i], info ? info.category : "", info ? info.label : ""),
      evidence: EVIDENCE[c.evidence], term: c.term, also: c.also,
      confidence: points, why: matched ? answers(L.why.a[i]) : null, below };
  }

  function files({ filters, offset, limit }) {
    const found = matches(filters);
    return { files: Array.from(found.subarray(offset, offset + limit), fileRow), has_more: offset + limit < found.length, total: found.length };
  }

  // ---------------------------------------------------------------- downloads
  

  const nowStamp = () => new Date().toISOString().slice(0, 19) + "Z";

  // The same guard as the Python export: Excel must not run a name as a formula.
  function csvLine(values) {
    return values.map((v) => {
      let s = String(v);
      if (typeof v === "string" && s && "=+-@\t\r".includes(s[0])) s = "'" + s;
      return /[",\r\n]/.test(s) ? '"' + s.replaceAll('"', '""') + '"' : s;
    }).join(",") + "\r\n";
  }

  function csv({ kind, filters }) {
    const parts = ["\ufeff"];
    let lines = [];
    const write = (values) => {
      lines.push(csvLine(values));
      if (lines.length === 5000) { parts.push(new Blob([lines.join("")])); lines = []; }
    };
    if (kind === "files") {
      // A match under the bar is written as no match, and its confidence says it was left out.
      write(["Folder", "File", "Size (bytes)", "Modified", "Status", "Sensitivity", "Likely data type",
        "Category", "Matched on", "Matched term", "Also matched", "Confidence"]);
      for (const i of matches(filters)) {
        const r = fileRow(i);
        write([r.folder, r.name, r.size, r.modified, r.status, R.severities[r.severity], r.rule, r.category, r.evidence, r.term, r.also,
          r.confidence === null ? "" : sureWords(r.confidence) + (r.below ? " (not counted)" : "")]);
      }
    } else {
      write(["Folder", "Files", "Size (bytes)", "High", "Medium", "Low", "No match", "System files", "Likely data types"]);
      for (let s = 0; s < L.paths.length; s++) {
        const from = L.start[s], to = L.start[s + 1];
        if (from === to || !L.on[s]) continue;
        const sev = [0, 0, 0, 0, 0], rules = new Map();
        let bytes = 0;
        for (let at = from; at < to; at++) {
          const i = L.sorted[at], r = L.rule.a[i];
          sev[L.severity.a[i] + 1]++;
          bytes += L.size.a[i];
          if (r) rules.set(r, (rules.get(r) || 0) + 1);
        }
        write([L.paths[s], to - from, bytes, sev[4], sev[3], sev[2], sev[1], sev[0],
          [...rules].sort((a, b) => b[1] - a[1]).map(([r, c]) => ruleInfo(r).label + " (" + c.toLocaleString("en-GB") + ")").join("; ")]);
      }
    }
    parts.push(lines.join(""));
    return new Blob(parts, { type: "text/csv;charset=utf-8" });
  }


  const operations = { folders, map, cells, hot, files, csv, tick, pack, review, restore, bar, choices };

  self.onmessage = async ({ data }) => {
    try {
      if (data.type === "load") {
        setRules(data.rules);
        await load(data.files || [{ file: data.file, path: data.file.name }], data.includeDeleted);
      } else {
        self.postMessage({ type: "reply", id: data.id, result: await operations[data.type](data) });
      }
    } catch (e) {
      const message = e instanceof ListingError ? e.message
        : e instanceof RangeError ? "The browser ran out of memory. Close other tabs, or split the listing."
          : "Something went wrong reading this file. " + String(e && e.message || e).slice(0, 200);
      if (data.type === "load") { L = null; self.postMessage({ type: "error", message }); }
      else self.postMessage({ type: "reply", id: data.id, error: message });
    }
  };
};
