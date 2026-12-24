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
  // a tar that Trawl reads, and the small ones it does not.
  const MAX_INNER = 16 * 1024 ** 3, MAX_TAR = 200 * 1024 ** 3, KEEP_READ = 2 * 1024 ** 3, KEEP_SMALL = 8 * 1024 ** 2, KEEP_OTHERS = 512 * 1024 ** 2;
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
  let A = null; // the Investigate rules, indexed as artefacts.Spotter does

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
    A = null;
    if (R.artefacts) {
      const rules = R.artefacts.rules.map((r) => ({ ...r, nameSet: new Set(r.names), skipSet: new Set(r.skip), skipLike: r.skip_like ? new RegExp(r.skip_like) : null,
        whereRx: r.where ? new RegExp(r.where) : null, outsideRx: r.outside ? new RegExp(r.outside) : null }));
      const byName = new Map(), byEnd = new Map(), placed = [];
      const put = (map, key, i) => { if (!map.has(key)) map.set(key, []); map.get(key).push(i); };
      rules.forEach((r, i) => {
        if (r.whereRx) { placed.push(i); return; }
        for (const name of r.names) put(byName, name, i);
        for (const ext of new Set(r.ends.map((end) => end.slice(end.lastIndexOf("."))))) put(byEnd, ext, i);
      });
      A = { rules, byName, byEnd, placed, nested: new RegExp(R.artefacts.nested), calm: R.artefacts.calm.map((c) => ({ ...c, rx: new RegExp(c.where) })), any: new RegExp(placed.map((i) => "(?:" + rules[i].where + ")").join("|")) };
    }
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
      // Investigate: last opened as Unix seconds, and what the artefact rules found.
      accessed: new Numbers(Uint32Array), spots: new Map(), copies: new Set(), hereOf: [], examined: 0, goneSeen: 0,
      checked: new Map(),
      relevant: new Map(), aside: new Map(), // findings marked by hand as relevant or not: the finding's key, then when and the note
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

  // As artefacts.Spotter.see. ``f`` is the folder's number, or -1 for a deleted
  // file that is not listed. ``more`` holds the times only some listings have.
  const NO_RULES = [], NO_MORE = { created: "", changed: "", born: "", gone: false, zero: false, accessed: "" };
  const fits = (r, low) => (!r.starts.length && !r.ends.length ? !r.names.length
    : (!r.starts.length || r.starts.some((x) => low.startsWith(x))) && (!r.ends.length || r.ends.some((x) => low.endsWith(x))));
  function clockOf(r, created, modified, changed, born, accessed) {
    const order = r.clock === "created" ? [created, modified] : r.clock === "accessed" ? [accessed, modified, created]
      : r.clock === "born" ? [born, modified, created] : [modified, created];
    return [...order, born, changed].find((t) => t) || "";
  }
  // A name a rule says it does not mean. One with a random part is only meant when the file is small.
  const skips = (r, low, size = 0) => r.skipSet.has(low) || (!!r.skipLike && size <= 1024 && r.skipLike.test(low));
  // The folder that holds what looks like a drive, for a folder inside one.
  const rootOf = (folder) => { const m = A.nested.exec(folder.toLowerCase()); return m ? m[1] : ""; };
  // The rules a name in a folder could be about, or null. The evidence readers ask this too.
  function rulesFor(f, folder, low) {
    let here = f >= 0 ? L.hereOf[f] : undefined;
    if (here === undefined) {
      const path = folder.toLowerCase();
      here = A.any.test(path) ? A.placed.filter((i) => A.rules[i].whereRx.test(path) && (A.rules[i].check !== "copy" || A.nested.test(path))) : NO_RULES;
      if (f >= 0) L.hereOf[f] = here;
    }
    const named = A.byName.get(low), dot = low.lastIndexOf("."), ended = dot >= 0 ? A.byEnd.get(low.slice(dot)) : undefined;
    if (!named && !ended && !here.length) return null; // nearly every file leaves here
    const hits = new Set(named || NO_RULES);
    if (ended) for (const i of ended) if (fits(A.rules[i], low)) hits.add(i);
    for (const i of here) if (A.rules[i].nameSet.has(low) || fits(A.rules[i], low)) hits.add(i);
    return hits.size ? hits : null;
  }
  function spot(f, folder, name, size, modified, more) {
    L.examined++;
    if (more.gone) L.goneSeen++;
    const low = name.toLowerCase(), hits = rulesFor(f, folder, low);
    if (E && !more.gone && (low.endsWith(".lnk") || low.endsWith(".rdp") || ownTime(folder, low)) && E.lnk.size < 20000) E.lnk.set(folder.toLowerCase() + "\\" + low, [more.created, modified]);
    if (!hits) return;
    const path = folder.toLowerCase();
    const { created, changed, born, zero, accessed } = more, gone = more.gone ? 1 : 0;
    const back = !!(created && born && created < born);
    for (const i of hits) {
      const r = A.rules[i];
      if (skips(r, low, size) || size < r.min_size || (r.outsideRx && r.outsideRx.test(path))) continue;
      if (r.check === "backdated" && !(back && zero)) continue;
      const at = clockOf(r, created, modified, changed, born, accessed);
      const key = i + "|" + path + "\\" + low + "|" + gone, old = L.spots.get(key);
      if (!old || at >= old.at) {
        L.spots.set(key, { rule: i, f, folder: copy(folder), name: copy(name), size, created, modified, changed, born, accessed,
          gone, flags: (back ? "b" : "") + (zero && created ? "z" : ""), at });
      }
    }
  }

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
    if (A) spot(f, folder, name, size, modified, more || NO_MORE);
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
          L.spots = null; // a copy holds triage results only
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
    const goneSeen = new Set();
    const parse = csvParser(",", (row) => {
      const cell = (i) => (i >= 0 && i < row.length ? row[i] : "");
      if (!header) return;
      const gone = cell(col.use) !== "True";
      if (cell(col.ads) === "True") return;
      const folder = cleanPath(cell(col.parent));
      const name = cell(col.name);
      if (cell(col.dir) === "True") {
        const listed = name !== "." && name && (includeDeleted || !gone), whole = folder ? folder + "\\" + name : name;
        const id = listed ? folderIndex(whole) : -1;
        if (L.dirs) noteDir(Number(cell(col.entry)), Number(cell(col.seq)), name === "." ? 0 : id, gone, whole);
        return;
      }
      if (!name) return;
      // MFTECmd leaves a 0x30 time empty when it is the same as the 0x10 one.
      const created = cell(col.created);
      const more = { created: created.slice(0, 19), changed: cell(col.changed).slice(0, 19), born: (cell(col.born) || created).slice(0, 19),
        gone, zero: created.length > 20 && !/[^0]/.test(created.slice(20)), accessed: cell(col.accessed).slice(0, 19) };
      if (gone && !includeDeleted) {
        // A deleted file is not listed, but Investigate still looks at it.
        const key = cell(col.entry) + "|" + cell(col.seq) + "|" + cell(col.pentry) + "|" + name;
        if (A && !goneSeen.has(key)) { goneSeen.add(key); spot(-1, folder, name, toInt(cell(col.size)), cell(col.modified).slice(0, 19), more); }
        return;
      }
      if (seen(Number(cell(col.entry)), Number(cell(col.seq)), Number(cell(col.pentry)), name)) return;
      addFile(folder, name, toInt(cell(col.size)), cell(col.modified).slice(0, 19), "", more);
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
          const more = { created: when(cell(c.created)), changed: when(cell(c.changed)), born: when(cell(c.born)), gone, zero: false,
            accessed: when(cell(c.accessed)) };
          // A deleted file is not listed, but Investigate still looks at it.
          if (gone && !includeDeleted) { if (A) spot(-1, folder, name, toInt(cell(c.size)), when(cell(c.date)), more); }
          else addFile(folder, name, toInt(cell(c.size)), when(cell(c.date)), cell(c.status), more);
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
        const more = { created: r.created, changed: r.changed, born: "", gone: r.gone, zero: false, accessed: r.accessed };
        if (r.gone && !includeDeleted) { if (A) spot(-1, folder, name, r.size, r.modified, more); }
        else addFile(folder, name, r.size, r.modified, "", more);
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

  // What only a Windows collection has. A log or a settings file could be anybody's, or the collector's own.
  const COLLECTED = new Set(["index", "journal", "registry", "logs", "prefetch", "srum"]);
  const collected = (list) => list.some((s) => COLLECTED.has(placeOf(s.inside || s.path).kind));
  // Some collectors put the collection's zip inside another zip, beside their logs. When the outer zip is not a
  // collection itself, the zips in it are opened too, one level deep and no more.
  async function innerZips(members, opening) {
    const boxes = members.filter((s) => /\.zip$/i.test(s.path) && s.size > 0 && !(s.m.flags & 1));
    if (!boxes.length || collected(members)) return members;
    if (boxes.reduce((n, s) => n + s.size, 0) > MAX_INNER) throw new ListingError("The zips inside this zip are too large for the browser. Unzip it first, then drop the one with the collection here.");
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
    // Two machines on one time line would be wrong, and nothing here says whether they are the same one.
    if (found.length > 1) throw new ListingError(`This zip holds ${found.length} collections (${found.slice(0, 4).join(", ")}). They may be from different machines, so unzip it and open one at a time.`);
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
    let others = 0;
    const want = (name, size) => {
      if (!gzip) return false;
      if (BODYFILE.test(name) || placeOf(insideTar(name)).kind !== "other") return true;
      if (size > KEEP_SMALL || others + size > KEEP_OTHERS) return false;
      others += size;
      return true;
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
  async function kept(blob) {
    try { await blob.slice(Math.max(0, blob.size - 1)).arrayBuffer(); return blob; }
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

  // The whole of a small source.
  async function wholeOf(s, most, onRead) {
    const next = await openSource(s, onRead, most), parts = [];
    let total = 0;
    for (let chunk; (chunk = await next());) { parts.push(chunk); total += chunk.length; }
    return join(parts, total);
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

  async function readRawMft(head, next, includeDeleted) {
    const recordSize = u32(head, 28);
    const recFlags = new Numbers(Uint8Array);   // 1 present, 2 in use, 4 folder
    const recSeq = new Numbers(Uint16Array);
    const baseEntry = new Numbers(Float64Array, -1), baseSeq = new Numbers(Uint16Array);
    const recSize = new Numbers(Float64Array, -1);
    const recTime = new Numbers(Float64Array, Infinity); // Unix seconds
    // For Investigate: created, record changed and last opened, and when each name was written. 0 is unknown.
    const recCreated = new Numbers(Uint32Array), recChanged = new Numbers(Uint32Array), recAccessed = new Numbers(Uint32Array);
    const linkBorn = new Numbers(Uint32Array);
    const whole = (b, o) => { const s = seconds(b, o); return s > 0 && s < 4294967296 ? s : 0; };
    // No fraction of a second: the 64-bit time divides by ten million.
    const noFraction = (b, o) => { const low = u32(b, o), high = u32(b, o + 4); return (low || high) && ((high % 1e7) * 4967296 + low) % 1e7 === 0; };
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
      recFlags.set(number, 1 | (flags & 1 ? 2 : 0) | (flags & 2 ? 4 : 0)); // 8 is added for a created time with no fraction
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
            recCreated.set(number, whole(b, c));
            if (noFraction(b, c)) recFlags.a[number] |= 8;
            if (contentLen >= 32) { recChanged.set(number, whole(b, c + 16)); recAccessed.set(number, whole(b, c + 24)); }
          } else if (type === 0x30 && contentLen >= 66) {
            const nameLen = b[c + 64];
            if (66 + nameLen * 2 > contentLen) { damaged++; return; }
            linkRec.push(number);
            linkParent.push(u32(b, c) + u16(b, c + 4) * 4294967296);
            linkParentSeq.push(u16(b, c + 6));
            linkSpace.push(b[c + 65]);
            linkBorn.push(whole(b, c + 8));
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
      if (first[n] < 0 || !(recFlags.get(n) & 1)) continue;
      const gone = !(recFlags.get(n) & 2), listed = includeDeleted || !gone;
      const isFolder = recFlags.get(n) & 4;
      if (L.dirs && n === 5) noteDir(5, recSeq.get(5), 0, false, "");
      if (!listed && isFolder && L.dirs && primary(n) >= 0) {
        const up = folderOf(primary(n));
        noteDir(n, recSeq.get(n), -1, true, (up ? up + "\\" : "") + linkName.get(primary(n)));
      }
      if (!listed && (!A || isFolder)) continue;
      let long = false;
      for (let i = first[n]; i >= 0; i = after[i]) if (linkSpace.a[i] !== 2) long = true;
      const seen = new Set();
      for (let i = first[n]; i >= 0; i = after[i]) {
        if (long && linkSpace.a[i] === 2) continue; // the 8.3 short name
        const name = linkName.get(i);
        if (!name || (name === "." && n === 5)) continue;
        const folder = folderOf(i);
        if (isFolder) {
          const id = folderIndex(folder ? folder + "\\" + name : name);
          if (L.dirs) noteDir(n, recSeq.get(n), id, gone, "");
          break;
        }
        const key = folder + "\\" + name;
        if (seen.has(key)) continue;
        seen.add(key);
        const more = { created: stampOf(recCreated.get(n)), changed: stampOf(recChanged.get(n)), born: stampOf(linkBorn.a[i]), gone,
          zero: !!(recFlags.get(n) & 8), accessed: stampOf(recAccessed.get(n)) };
        // A deleted file is not listed, but Investigate still looks at it.
        if (listed) addFile(folder, name, Math.max(0, recSize.get(n)), stamp(recTime.get(n)), "", more);
        else spot(-1, folder, name, Math.max(0, recSize.get(n)), stamp(recTime.get(n)), more);
      }
    }
    if (damaged) L.warnings.push(damaged.toLocaleString("en-GB") + " damaged records or attributes were skipped, so some files may be missing.");
    if (hugeSizes) L.warnings.push(hugeSizes.toLocaleString("en-GB") + " files have an impossible size. It is shown as 0.");
  }

  // ---------------------------------------------------------------- evidence
  // What a collection holds besides its list of files: the change journal ($J), Prefetch files and Recycle
  // Bin records. Each has times the file list does not. Only the website reads them; the server does not yet.

  let E = null; // what was read with this listing, or null for a listing by itself

  const J_BLOCK = 4096, J_BLOCKS = 1200, HITS_A_RULE = 400;
  // What a journal record says happened to a name, as one number.
  const MADE = 1, GONE = 2, NAMED = 4, WAS = 8, WROTE = 16, TIMES = 32, FOLDER = 128;

  const newEvidence = () => ({ kinds: new Map(), failed: [], journal: null, prefetch: [], pfByFile: new Map(), pfByExe: new Map(),
    bin: [], hits: new Map(), hitCount: new Map(), index: "", lnk: new Map(), tasks: new Map(), sources: [], byPath: new Map(), byPlace: new Map(), open: [], sent: null, starts: null, drive: null, collector: null,
    more: { files: [], machine: [], lists: [], events: [], programs: [], accounts: new Map(), dropped: 0, zone: null } });

  // Files known by where they are. The readers in docs/evidence read these; the SECURITY hive, which holds
  // stored secrets, is left out on purpose and never read.
  // Small files with no time inside them: a reader is given the file list's times for these.
  const OWN_TIME = new Set(["consolehost_history.txt", "rclone.conf", ".rclone.conf", "known_hosts", "authorized_keys", "administrators_authorized_keys", "recentservers.xml", "sitemanager.xml", "winscp.ini", "hosts",
    "client32.ini", "client32u.ini", "ngrok.yml", "ngrok.yaml", "serviceconfig.xml"]);
  // The same, for names that say nothing without their folder, and for logs that leave the year out.
  const ownTime = (folder, low) => OWN_TIME.has(low) || (low.endsWith(".msh") || (low.endsWith(".toml") && low.startsWith("rustdesk")) || /^(?:splog|ftclog)[^\\]*\.(?:txt|log)$/.test(low)
    || (low.endsWith(".config") && /(?:^|\\)screenconnect client[^\\]*(?:\\|$)/i.test(folder)) || (/^config\.ya?ml$/.test(low) && /cloudflared$/i.test(folder)));
  const LATER = [
    ["registry", /^(?:system|software|sam)$|(?:^|\\)(?:windows\\system32\\config\\(?:system|software|sam)|ntuser\.dat|usrclass\.dat|amcache\.hve)$/],
    ["srum", /(?:^|\\)srudb\.dat$/],
    ["logs", /\.evtx$/],
    ["links", /\.(?:lnk|automaticdestinations-ms|customdestinations-ms)$/],
    ["tasks", /(?:^|\\)windows\\system32\\tasks\\[^.]+$/],
    ["history", /(?:^|\\)consolehost_history\.txt$/],
    ["ual", /(?:^|\\)logfiles\\sum\\[^\\]+\.mdb$|^(?:current|systemidentity)\.mdb$|^\{[0-9a-f-]{36}\}\.mdb$/],
    ["browser", /(?:^|\\)(?:(?:user data|opera software|ebwebview)\\(?:[^\\]+\\){1,3}history|places\.sqlite)$|^history$/],
    // IIS and the part of Windows below it, Apache, nginx and Tomcat wherever they are installed, Exchange, and a log by itself.
    ["weblog", new RegExp([/(?:^|\\)inetpub\\logs\\.*\.log$/, /(?:^|\\)system32\\logfiles\\(?:w3svc[^\\]*|httperr)\\[^\\]+\.log$/, /^(?:u_|n_|u_n)?(?:ex|in|nc)\d{6,8}(?:_x)?\.log$|^httperr\d+\.log$/,
      /(?:^|\\)(?:xampp|wamp\d*|apache[^\\]*|httpd[^\\]*|nginx[^\\]*|[^\\]*tomcat[^\\]*)\\(?:.*\\)?logs?\\[^\\]*(?:access|error|log)[^\\]*$/, /(?:^|\\)var\\log\\(?:apache2|httpd|nginx)\\[^\\]*log[^\\]*$/,
      /(?:^|\\)exchange server\\v\d+\\logging\\(?:httpproxy|ecp|owa)\\.*\.log$/, /^(?:.*[._-])?(?:access|error)[._-]log(?:[._-][\w.-]+)?$|^(?:.*[._-])?access\.log[^\\]*$|^localhost_access_log.*\.txt$/].map((x) => x.source).join("|"))],
    ["tools", /(?:^|\\)(?:connection_trace\.txt|ad(?:_svc)?\.trace|connections_incoming\.txt|\.?rclone\.conf|setupapi\.dev(?:\.[0-9_]+)?\.log|known_hosts|(?:administrators_)?authorized_keys|recentservers\.xml|sitemanager\.xml|winscp\.ini|[^\\]+\.rdp)$|(?:^|\\)teamviewer[^\\]*\\connections\.txt$|^connections\.txt$|(?:^|\\)drivers\\etc\\hosts$|^hosts$/],
    // Every other log or settings file the text reader knows. It keeps the list.
    ["tools", { test: (at) => { const reader = (self.TRAWL_READ || {}).text; return !!(reader && reader.knows && reader.knows(at)); } }],
  ];

  // Where a collected file came from, and what kind it is. Collectors keep the path, each under folders of
  // its own (C\Windows, uploads\auto\C%3A\Windows), so what follows the drive letter is the path on the machine.
  function placeOf(given) {
    let p = given;
    if (p.includes("%")) { try { p = decodeURIComponent(p); } catch (e) { /* not that kind of name */ } }
    const parts = p.replaceAll("/", "\\").split("\\").filter((x) => x && x !== ".");
    let drive = -1;
    for (let i = 0; i < Math.min(5, parts.length - 1) && drive < 0; i++) if (/^[a-z]:?$/i.test(parts[i])) drive = i;
    const kept = parts.slice(drive + 1), name = kept.pop() || "", low = name.toLowerCase(), letter = drive < 0 ? "" : parts[drive][0].toLowerCase();
    const folder = kept.join("\\"), whole = (folder ? folder + "\\" : "").toLowerCase() + low;
    let kind = "other";
    if (/^live\\[^\\]+\.csv$/.test(whole) && low !== "files.csv") kind = "live"; // what Trawl's own collector noted of the running machine
    else if (low === "$mft") kind = "index";
    else if (low === "$j" || /^\$usnjrnl.{0,3}\$j$/.test(low)) kind = "journal";
    else if (low.endsWith(".pf")) kind = "prefetch";
    else if (/^\$i[a-z0-9]{6}(?:\..*)?$/.test(low)) kind = "bin";
    else for (const [k, rx] of LATER) if (rx.test(whole)) { kind = k; break; }
    return { kind, folder, name, drive: letter };
  }

  // Which record each folder is, so a journal record's parent can be turned into a path. A deleted record's
  // sequence number went up by one when it was freed.
  function noteDir(entry, seq, id, gone, path) {
    if (!(entry >= 0 && entry < 4294967295)) return;
    const was = gone ? (seq + 65535) & 0xffff : seq;
    if (id >= 0) { L.dirs.f.set(entry, id); L.dirs.seq.set(entry, was); }
    else L.dirs.lost.set(entry, [was, copy(path)]);
  }
  // The folder a record number and sequence stand for: D.f is its number or -1, D.path its path, and D.known
  // is false when the file list has no such folder (no $MFT was given, or the record has been used again).
  const D = { f: -1, path: "", known: false };
  function dirOf(entry, seq) {
    D.f = -1; D.path = ""; D.known = false;
    const d = L.dirs;
    if (!d) return;
    const f = d.f.get(entry);
    if (f >= 0 && d.seq.get(entry) === seq) { D.f = f; D.path = L.paths[f]; D.known = true; return; }
    const lost = d.lost.get(entry);
    if (lost && lost[0] === seq) { D.path = lost[1]; D.known = true; }
  }

  // FILETIME (100 ns since 1601) as Unix seconds. Past 2^53 a float drops a few of the 100 ns, which is far below a second.
  const fileTime = (b, o) => Math.floor((u32(b, o + 4) * 4294967296 + u32(b, o)) / 1e7) - 11644473600;
  const sane = (s) => s > 315532800 && s < 4102444800; // 1980 to 2100

  // ---- the change journal
  // The journal is a run of records, each a change to one name: USN_RECORD_V2 or V3. One change writes
  // several, and the last (CLOSE) lists everything that happened, so that one is kept, with the record of
  // a name before it was renamed. They are kept in time order in blocks, and the oldest blocks are dropped
  // once there are too many for the browser.
  function newJournal() {
    return { blocks: [], open: null, seen: 0, kept: 0, dropped: 0, other: 0, first: 0, last: 0, days: new Map(), files: 0, bytes: 0, cut: false };
  }
  function journalKeep(j, t, what, entry, seq, parent, pseq, name) {
    let c = j.open;
    if (!c || c.n === J_BLOCK) {
      if (c) { c.text = c.names.join(""); c.names = null; }
      c = j.open = { t: new Uint32Array(J_BLOCK), what: new Uint8Array(J_BLOCK), entry: new Uint32Array(J_BLOCK), seq: new Uint16Array(J_BLOCK),
        parent: new Uint32Array(J_BLOCK), pseq: new Uint16Array(J_BLOCK), ends: new Uint32Array(J_BLOCK), names: [], text: "", n: 0, min: t, max: t, size: 0 };
      j.blocks.push(c);
      if (j.blocks.length > J_BLOCKS) { j.dropped += j.blocks.shift().n; j.first = 0; }
    }
    const i = c.n++;
    c.t[i] = t; c.what[i] = what; c.entry[i] = entry; c.seq[i] = seq; c.parent[i] = parent; c.pseq[i] = pseq;
    c.names.push(name);
    c.size += name.length; c.ends[i] = c.size;
    if (t < c.min) c.min = t;
    if (t > c.max) c.max = t;
    j.kept++;
    if (!j.first || t < j.first) j.first = t;
    if (t > j.last) j.last = t;
    const day = Math.floor(t / 86400);
    j.days.set(day, (j.days.get(day) || 0) + 1);
  }
  const journalName = (c, i) => (c.names ? c.names[i] : c.text.substring(i ? c.ends[i - 1] : 0, c.ends[i]));

  // A name the journal saw that an Investigate rule is about. ``other`` is the name it had before or after a rename.
  function journalSpot(name, parent, pseq, t, what, other) {
    const low = name.toLowerCase();
    dirOf(parent, pseq);
    const hits = rulesFor(D.f, D.path, low);
    if (!hits) return null;
    // Folders the file list no longer has are one place: a name seen in twenty of them is one finding, not twenty.
    const path = D.known ? D.path.toLowerCase() : "?", wrote = [];
    for (const i of hits) {
      const r = A.rules[i];
      if (r.check === "copy" && D.known) L.copies.add(rootOf(D.path)); // a copy that has been deleted since
      if (r.many || skips(r, low) || (r.outsideRx && D.known && r.outsideRx.test(path)) || (r.needs_folder && !D.known)) continue;
      const key = i + "|" + path + "\\" + low;
      let hit = E.hits.get(key);
      if (!hit) {
        const n = E.hitCount.get(i) || 0;
        if (n >= HITS_A_RULE) continue;
        E.hitCount.set(i, n + 1);
        hit = { rule: i, f: D.f, folder: copy(D.path), known: D.known, name: copy(name), n: 0, first: t, last: t, made: 0, gone: 0, log: [], places: D.known ? null : new Set() };
        E.hits.set(key, hit);
      }
      hit.n++;
      if (hit.places && hit.places.size < 1000) hit.places.add(parent);
      if (t > hit.last) hit.last = t;
      if (what & MADE) { if (!hit.made) hit.made = t; hit.gone = 0; }
      if (what & NAMED) hit.gone = 0;
      if (what & (GONE | WAS)) hit.gone = t;
      // The first eight and the newest eight.
      if (hit.log.length === 16) hit.log.splice(8, 1);
      hit.log.push([t, what, other ? copy(other) : ""]);
      wrote.push(hit);
    }
    return wrote;
  }

  function journalReader(j) {
    const utf16 = new TextDecoder("utf-16le", { ignoreBOM: true });
    let carry = null, was = null; // ``was`` is the last name seen just before a rename
    // Some collectors cut the start of a journal part way through a record, and then none of its records start on
    // eight bytes. Until one is found, and again after a long stretch without one, every byte is tried.
    let found = false, lost = 0, base = 0;
    const had = { records: false, data: false };
    const starts = (b, p) => u16(b, p + 6) === 0 && (u16(b, p + 4) === 2 ? u16(b, p + 58) === 60 : u16(b, p + 4) === 3 && p + 76 <= b.length && u16(b, p + 74) === 76);
    function record(b, p, len) {
      const major = u16(b, p + 4);
      let at, parentAt, timeAt, reasonAt, attrsAt, nameAt;
      if (major === 2) { at = p + 8; parentAt = p + 16; timeAt = p + 32; reasonAt = p + 40; attrsAt = p + 52; nameAt = p + 56; }
      else if (major === 3) { at = p + 8; parentAt = p + 24; timeAt = p + 48; reasonAt = p + 56; attrsAt = p + 68; nameAt = p + 72; }
      else return major === 4; // version 4 only says which parts of a file changed
      const nameLen = u16(b, nameAt), from = p + u16(b, nameAt + 2), t = fileTime(b, timeAt);
      if (!nameLen || (nameLen & 1) || from < nameAt + 4 || from + nameLen > p + len || !sane(t)) return false;
      j.seen++;
      const reason = u32(b, reasonAt), close = reason >>> 31, old = !close && (reason & 0x1000);
      if (!close && !old) return true;
      const what = (reason & 0x100 ? MADE : 0) | (reason & 0x200 ? GONE : 0) | (close && reason & 0x2000 ? NAMED : 0) | (old ? WAS : 0)
        | (reason & 0x77 ? WROTE : 0) | (reason & 0x8000 ? TIMES : 0);
      if (!what) { j.other++; return true; }
      const entry = u16(b, at + 4) ? 4294967295 : u32(b, at), seq = u16(b, at + 6);
      const parent = u16(b, parentAt + 4) ? 4294967295 : u32(b, parentAt), pseq = u16(b, parentAt + 6);
      const name = utf16.decode(b.subarray(from, from + nameLen)), folder = u32(b, attrsAt) & 0x10 ? FOLDER : 0;
      journalKeep(j, t, what | folder, entry, seq, parent, pseq, name);
      if (folder) return true;
      // A rename is the old name, then the new one: each is written beside the other.
      const pair = what & NAMED && was && was.entry === entry ? was : null;
      if (pair) for (const hit of pair.hits) hit.log[hit.log.length - 1][2] = copy(name);
      const wrote = A ? journalSpot(name, parent, pseq, t, what, pair ? pair.name : "") : null;
      was = what & WAS ? { entry, name, hits: wrote || [] } : null;
      return true;
    }
    return async (next) => {
      for (let chunk; (chunk = await next());) {
        j.bytes += chunk.length;
        let b = chunk, p = 0;
        if (carry) { b = join([carry, chunk], carry.length + chunk.length); carry = null; }
        const n = b.length;
        while (p + 8 <= n) {
          // Records start on eight bytes. Most of a journal is empty, and reads as zeros.
          if (!b[p] && !b[p + 1] && !b[p + 2] && !b[p + 3]) { p += found ? 8 : b[p + 4] || b[p + 5] || b[p + 6] || b[p + 7] ? 3 : 7; continue; }
          had.data = true;
          const len = u32(b, p), fits = len >= 64 && len <= 8192 && !(len & 7);
          if (fits && p + len > n) break;
          if (fits && (found || starts(b, p)) && record(b, p, len)) {
            if (!had.records && ((base + p) & 7)) j.cut = true;
            found = had.records = true;
            lost = 0;
            p += len;
          } else if (found) {
            p += 8;
            if ((lost += 8) > 65536) found = false;
          } else p++;
        }
        base += p;
        if (p < n) carry = b.slice(p);
      }
      return had;
    };
  }

  // ---- Prefetch
  // Windows 10 and later compress a Prefetch file: "MAM", its true size, then LZXPRESS Huffman data
  // (MS-XCA 2.2), which is blocks of 65,536 bytes that each start with 512 four-bit code lengths.
  function xpressHuffman(src, from, size) {
    const out = new Uint8Array(size), table = new Uint16Array(32768), lens = new Uint8Array(512);
    let at = from, o = 0;
    const bad = () => new Error("The compressed data is damaged.");
    while (o < size) {
      if (at + 256 > src.length) throw bad();
      for (let i = 0; i < 256; i++) { lens[i * 2] = src[at + i] & 15; lens[i * 2 + 1] = src[at + i] >> 4; }
      at += 256;
      // Canonical codes: the shorter first, then in symbol order. Every 15 bits read leads to a symbol and its length.
      let filled = 0;
      for (let len = 1; len <= 15; len++) {
        for (let sym = 0; sym < 512; sym++) {
          if (lens[sym] !== len) continue;
          const span = 1 << (15 - len);
          if (filled + span > 32768) throw bad();
          table.fill(sym | (len << 9), filled, filled + span);
          filled += span;
        }
      }
      table.fill(0, filled);
      let bits = ((u16(src, at) << 16) | u16(src, at + 2)) >>> 0, extra = 16;
      at += 4;
      const end = o + 65536;
      while (o < end && o < size) {
        const found = table[bits >>> 17], len = found >> 9;
        if (!len || at > src.length + 8) throw bad();
        let sym = found & 511;
        bits = (bits << len) >>> 0; extra -= len;
        if (extra < 0) { bits = (bits | (u16(src, at) << -extra)) >>> 0; extra += 16; at += 2; }
        if (sym < 256) { out[o++] = sym; continue; }
        sym -= 256;
        let count = sym & 15;
        const wide = sym >> 4;
        if (count === 15) {
          count = src[at++];
          if (count === 255) {
            count = u16(src, at); at += 2;
            if (!count) { count = u32(src, at); at += 4; }
            if (count < 15) throw bad();
            count -= 15;
          }
          count += 15;
        }
        count += 3;
        const back = (wide ? bits >>> (32 - wide) : 0) + (1 << wide);
        if (wide) { bits = (bits << wide) >>> 0; extra -= wide; }
        if (extra < 0) { bits = (bits | (u16(src, at) << -extra)) >>> 0; extra += 16; at += 2; }
        if (back > o) throw bad();
        for (let k = 0; k < count && o < size; k++, o++) out[o] = out[o - back];
      }
    }
    return out;
  }

  // One Prefetch file: the program, how many times it ran, its last run times (eight from Windows 8 on) and
  // the files it loaded in its first ten seconds. Null when it is not one.
  function readPrefetch(bytes, file, all) {
    let b = bytes;
    if (b.length >= 8 && b[0] === 0x4d && b[1] === 0x41 && b[2] === 0x4d && (b[3] & 0x7f) === 4) {
      const size = u32(b, 4);
      if (size < 84 || size > 64 * 1024 ** 2) return null;
      b = xpressHuffman(b, b[3] & 0x80 ? 12 : 8, size); // with the high bit there is a checksum first
    }
    if (b.length < 224 || u32(b, 4) !== 0x41434353) return null; // "SCCA"
    const version = u32(b, 0);
    if (![17, 23, 26, 30, 31].includes(version)) return null;
    const utf16 = new TextDecoder("utf-16le", { ignoreBOM: true });
    const exe = utf16.decode(b.subarray(16, 76)).split("\0")[0];
    const runs = [];
    let count;
    if (version === 17) { runs.push(fileTime(b, 120)); count = u32(b, 144); }
    else if (version === 23) { runs.push(fileTime(b, 128)); count = u32(b, 152); }
    else {
      for (let i = 0; i < 8; i++) runs.push(fileTime(b, 128 + i * 8));
      // Later Windows 10 and Windows 11 moved the count up by eight bytes, and their first table starts earlier.
      count = u32(b, u32(b, 84) === 296 ? 200 : 208);
    }
    const from = u32(b, 100), size = Math.min(u32(b, 104), 4 * 1024 ** 2);
    const names = from >= 84 && from + size <= b.length ? utf16.decode(b.subarray(from, from + (size & ~1))).split("\0").filter(Boolean) : [];
    // A path starts with the volume, as \VOLUME{...} or \DEVICE\HARDDISKVOLUME2. Leave that out.
    const plain = (path) => path.replace(/^\\(?:VOLUME\{[^}]*\}|DEVICE\\[^\\]+)\\/i, "");
    const wanted = "\\" + exe.toUpperCase(), own = names.find((n) => n.toUpperCase().endsWith(wanted));
    const outside = names.map(plain).filter((n) => !/^(?:WINDOWS|PROGRAM FILES(?: \(X86\))?)\\/i.test(n) && !n.toUpperCase().endsWith(wanted));
    return { file, exe, hash: u32(b, 76).toString(16).toUpperCase().padStart(8, "0"), version, count,
      runs: runs.filter(sane).sort((x, y) => y - x), path: own ? plain(own) : "", loaded: names.length, ...(all ? { names: names.map(plain) } : {}), outside: outside.slice(0, 40), more: Math.max(0, outside.length - 40) };
  }

  // ---- Recycle Bin
  // A $I file holds what the file was: its size, when it was deleted and where from. The file itself is the $R beside it.
  function readBin(b, file, sid) {
    if (b.length < 28) return null;
    const version = u32(b, 0);
    if (u32(b, 4) || (version !== 1 && version !== 2)) return null;
    const at = fileTime(b, 16), utf16 = new TextDecoder("utf-16le", { ignoreBOM: true });
    const from = version === 2 ? 28 : 24, len = version === 2 ? Math.min(u32(b, 24) * 2, b.length - 28) : Math.min(520, b.length - 24);
    const path = utf16.decode(b.subarray(from, from + (len & ~1))).split("\0")[0];
    if (!path || !sane(at)) return null;
    return { file, sid, at, size: u64(b, 8), path };
  }

  // ---- records from the readers in docs/evidence
  // The registry, event logs, SRUM, shortcuts and scheduled tasks each have a reader of their own, handed to
  // the worker as self.TRAWL_READ. A reader gives back plain facts, events and programs. What those mean for
  // Investigate is decided here, in one place, so every reader is held to the same rules.
  const READERS = self.TRAWL_READ || {};
  const READER_OF = { registry: "registry", srum: "srum", ual: "srum", logs: "evtx", links: "links", tasks: "links", history: "links", browser: "browser", tools: "text", weblog: "weblog", live: "text" };
  const READ_ORDER = ["registry", "logs", "srum", "ual", "links", "tasks", "history", "browser", "tools", "weblog", "live"];
  const SAID_BY = { registry: "Registry", srum: "SRUM", ual: "User Access Logging", logs: "Event log", links: "Shortcuts", tasks: "Scheduled tasks", history: "PowerShell history", browser: "Browser history", tools: "Tool logs and settings", weblog: "Web server logs", live: "Running when collected" };
  const READING = { registry: "the registry", srum: "SRUM", ual: "User Access Logging", logs: "the event logs", links: "shortcuts and jump lists", tasks: "scheduled tasks", history: "PowerShell history", browser: "browser history", tools: "tool logs and settings", weblog: "web server logs", live: "what was running" };
  // Which kind of record something came from, for the filters on Investigate. Amcache is a registry hive with a name of its own.
  const chipOf = (e) => (e.src === "registry" && (e.by === "amcache" || /^amcache/i.test(e.from)) ? "amcache" : e.src);
  const MOST_WHOLE = 768 * 1024 ** 2, MOST_EVENTS = 600000, SAID_A_FINDING = 40, MOST_SMALL = { links: 6000, tasks: 3000, history: 200, browser: 400, tools: 4000, weblog: 4000 };
  // The logs with something Trawl looks for. The rest are counted and left alone.
  const LOGS_READ = /^(?:security|system|windows powershell|microsoft-windows-(?:powershell|terminalservices-(?:localsessionmanager|remoteconnectionmanager|rdpclient)|windows defender|taskscheduler|bits-client|sysmon)(?:%4|%254|-)operational)\.evtx$/;

  // A path as a record gives it, as a folder and a name on the drive: no quotes, arguments, drive or device.
  const KNOWN_FOLDERS = { "{6d809377-6af0-444b-8957-a3773f02200e}": "Program Files", "{7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e}": "Program Files (x86)",
    "{1ac14e77-02e7-4e5d-b744-2eb1ae5198b7}": "Windows\\System32", "{d65231b0-b2f1-4857-a4ce-a8e7c6ea7d27}": "Windows\\SysWOW64", "{f38bf404-1d43-42f2-9305-67de0b28fc23}": "Windows" };
  const RUNS = /\.(?:exe|com|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|msi|dll|sys|cpl|pif)(?=["\s,]|$)/i;
  function tidy(raw, user) {
    let p = String(raw || "").trim();
    if (!p) return null;
    if (p[0] === '"') { const end = p.indexOf('"', 1); p = end > 0 ? p.slice(1, end) : p.slice(1); }
    else if (/\s/.test(p)) { const m = RUNS.exec(p); if (m) p = p.slice(0, m.index + m[0].length); }
    p = p.replaceAll("/", "\\");
    const unc = /^\\\\[^?.\\]/.test(p);
    const home = user ? "Users\\" + user : "Users\\(account)";
    p = p.replace(/^\\\?\?\\/, "").replace(/^\\\\[?.]\\/, "").replace(/^\\device\\harddiskvolume\d+\\/i, "").replace(/^\\systemroot\\/i, "Windows\\")
      .replace(/^%(?:systemroot|windir)%\\?/i, "Windows\\").replace(/^%programfiles\(x86\)%\\?/i, "Program Files (x86)\\").replace(/^%programfiles%\\?/i, "Program Files\\")
      .replace(/^%(?:programdata|allusersprofile)%\\?/i, "ProgramData\\").replace(/^%public%\\?/i, "Users\\Public\\").replace(/^%userprofile%\\?/i, home + "\\")
      .replace(/^%appdata%\\?/i, home + "\\AppData\\Roaming\\").replace(/^%localappdata%\\?/i, home + "\\AppData\\Local\\").replace(/^%te?mp%\\?/i, home + "\\AppData\\Local\\Temp\\")
      .replace(/^%systemdrive%\\?/i, "").replace(/^[a-z]:(?:\\|$)/i, "");
    if (/^system32\\/i.test(p)) p = "Windows\\" + p;
    const g = /^\{[0-9a-f-]{36}\}/i.exec(p);
    if (g && KNOWN_FOLDERS[g[0].toLowerCase()]) p = KNOWN_FOLDERS[g[0].toLowerCase()] + p.slice(g[0].length);
    const bare = !/[\\:]/.test(p) && !/[\\/:]/.test(String(raw).replace(/^["\s]+/, "").split(/["\s]/)[0]);
    p = cleanPath(p);
    if (!p) return null;
    const cut = p.lastIndexOf("\\");
    return { bare, folder: copy((unc ? "\\\\" : "") + (cut < 0 ? "" : p.slice(0, cut))), name: copy(cut < 0 ? p : p.slice(cut + 1)) };
  }

  // Keeps what one reader said of one file.
  function take(s, got, where) {
    const X = E.more, text = (v, most) => String(v === undefined || v === null ? "" : v).slice(0, most);
    const at = ((where.folder || "") + "\\" + (where.name || s.name)).toLowerCase();
    X.files.push({ at, kind: s.kind, path: s.path, name: s.name, what: text(got.what || s.name, 120), records: got.records || 0, from: got.from || 0, to: got.to || 0,
      notes: (got.notes || []).slice(0, 8).map((n) => text(n, 400)), counts: (got.counts || []).slice(0, 40), events: (got.events || []).length });
    if (got.task) {
      const x = got.task, p = tidy(x.program, s.user);
      E.tasks.set(at, { t: where.modified || 0, src: "tasks", kind: "task", what: "Scheduled task", who: text(x.author, 120), runsAs: text(x.runsAs, 120), task: text(x.name, 200), folder: p ? p.folder : "", name: p ? p.name : "", command: text(x.command, 4000), decoded: "", host: "", handler: !!x.handler,
        detail: [x.when, x.hidden && "hidden", x.off && "turned off"].filter(Boolean).join("; ").slice(0, 400), from: whole(where.folder, where.name), sent: 0, received: 0, path: s.path });
    }
    for (const a of got.accounts || []) if (a && a.sid && (a.name || a.folder)) X.accounts.set(String(a.sid).toUpperCase(), text(a.name || a.folder, 80));
    if (got.zone && Number.isFinite(got.zone.bias) && Math.abs(got.zone.bias) <= 900) X.zone = { bias: Math.round(got.zone.bias), name: text(got.zone.name, 80) };
    for (const f of got.machine || []) {
      if (X.machine.length >= 300 || !f || X.machine.some((m) => m.label === f.label && m.value === f.value)) continue;
      X.machine.push({ at, i: X.machine.length, label: text(f.label, 80), value: text(f.value, 300), from: text(f.from, 200) });
    }
    for (const l of got.lists || []) {
      if (X.lists.length >= 400 || !l || !(l.rows || []).length) continue;
      X.lists.push({ kind: s.kind, title: text(l.title, 80), who: text(l.who || s.user, 80), from: text(l.from, 200), t: l.t > 0 ? Math.floor(l.t) : where.modified || 0,
        rows: l.rows.slice(0, 200).map((r) => (typeof r === "string" ? { text: r.slice(0, 500), note: "" } : { text: text(r && r.text, 500), note: text(r && r.note, 120) })) });
    }
    for (const e of got.events || []) {
      if (!e || !(e.t > 0) || e.t > 4102444800) continue;
      const p = tidy(e.path, e.who && !/^S-1-/i.test(e.who) ? e.who : s.user);
      X.events.push({ t: Math.floor(e.t), src: s.kind, kind: text(e.kind, 30), what: e.kind === "browsed" && e.visit === false ? "Folder known to File Explorer (the folder's own time, not a visit)" : text(e.what, 120), who: text(e.who, 120), folder: p ? p.folder : "", name: p ? p.name : "", bare: !!p && p.bare,
        detail: text(e.detail, 400), from: text(e.from, 200), command: text(e.command, 4000), decoded: text(e.decoded, 4000), browser: text(e.browser, 40), profile: text(e.profile, 60), sent: e.sent > 0 ? e.sent : 0, received: e.received > 0 ? e.received : 0, local: !!e.local, host: text(e.host, 120), began: e.first > 0 ? Math.floor(e.first) : 0,
        ...(s.kind === "weblog" ? { path: s.path, page: text(e.page, 300), sign: text(e.sign, 30), level: text(e.level, 10), after: e.after > 0, times: e.count > 0 ? e.count : 0 } : {}) });
    }
    for (const g of got.programs || []) {
      const p = g && tidy(g.path, g.who && !/^S-1-/i.test(g.who) ? g.who : s.user);
      if (!p || !p.name || X.programs.length >= 400000) continue;
      X.programs.push({ src: s.kind, by: text(g.by, 20), who: text(g.who || s.user, 120), folder: p.folder, name: p.name, bare: p.bare, first: g.first > 0 ? Math.floor(g.first) : 0, last: g.last > 0 ? Math.floor(g.last) : 0,
        count: g.count > 0 ? g.count : 0, facts: (g.facts || []).slice(0, 8).map((f) => ({ label: text(f.label, 60), value: text(f.value, 200) })), from: text(g.from, 200),
        sent: g.sent > 0 ? g.sent : 0, received: g.received > 0 ? g.received : 0 });
    }
  }

  // What a record of a program is called, and whether its last time is a time the program ran.
  const BY = { userassist: ["UserAssist", "Started by this account"], bam: ["BAM", "Ran"], shimcache: ["ShimCache", ""], amcache: ["Amcache", ""], srum: ["SRUM", "Counted using the network or the disk"],
    muicache: ["MuiCache", ""], task: ["Scheduled task", ""], pca: ["PCA", "Started from the desktop"], mplog: ["Defender's log", ""] };
  const byName = (g) => (BY[g.by] ? BY[g.by][0] : g.by || SAID_BY[g.src]);

  // After every file is read: account numbers become names, a program's last run becomes an event, and the
  // events go in time order.
  function orderMore() {
    const X = E.more;
    const KNOWN = { "S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE" };
    const named = (who) => (/^S-1-/i.test(who) ? X.accounts.get(who.toUpperCase()) || KNOWN[who.toUpperCase()] || who : who);
    const ended = (words) => (words ? words.replace(/[.\s]*$/, ". ") : "");
    for (const e of X.events) {
      e.who = named(e.who);
      // A time the machine wrote as its own clock showed it. With the registry's time zone it becomes UTC.
      if (!e.local) continue;
      if (X.zone) { e.t += X.zone.bias * 60; if (e.began) e.began += X.zone.bias * 60; e.detail = ended(e.detail) + "Written in the machine's local time and turned into UTC with the time zone in its registry."; }
      else e.detail = ended(e.detail) + "This is the machine's local time, not UTC: its time zone is not in this collection, so it can be hours out against the other records.";
      e.detail = e.detail.slice(0, 600);
      e.local = false;
    }
    for (const g of X.programs) {
      g.who = named(g.who);
      const ran = BY[g.by] && BY[g.by][1];
      if (ran && g.last) X.events.push({ t: g.last, src: g.src, kind: "ran", what: ran, who: g.who, folder: g.folder, name: g.name, detail: `${byName(g)}${g.count ? `, ${g.count.toLocaleString("en-GB")} times in all` : ""}. This is the last time.`,
        from: g.from, command: "", sent: 0, received: 0, again: true });
      if (g.by === "amcache" && g.first && !g.bare) X.events.push({ t: g.first, src: g.src, kind: "seen", what: "Recorded by Windows as a program", who: "", folder: g.folder, name: g.name, detail: "Amcache. The time is when the entry was written, usually soon after the program first ran or was installed.",
        from: g.from, command: "", sent: 0, received: 0, again: true });
    }
    const side = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
    // The same order whichever order the files came in: by kind, then by where each file was on the machine.
    const HIVES = ["system", "software", "sam", "amcache.hve", "ntuser.dat", "usrclass.dat"], hive = (m) => { const i = HIVES.indexOf(m.at.slice(m.at.lastIndexOf("\\") + 1)); return i < 0 ? HIVES.length : i; };
    X.files.sort((a, b) => READ_ORDER.indexOf(a.kind) - READ_ORDER.indexOf(b.kind) || hive(a) - hive(b) || side(a.at, b.at));
    X.machine.sort((a, b) => hive(a) - hive(b) || side(a.at, b.at) || a.i - b.i);
    for (const x of [...X.files, ...X.machine]) { delete x.at; delete x.i; }
    X.events.sort((a, b) => a.t - b.t || side(a.kind, b.kind) || side(a.what, b.what) || side(a.name, b.name) || side(a.who, b.who) || side(a.detail, b.detail) || side(a.src, b.src));
    X.programs.sort((a, b) => a.last - b.last || side(a.by, b.by) || side(a.name, b.name) || side(a.folder, b.folder) || side(a.who, b.who));
    if (X.events.length > MOST_EVENTS) { X.dropped = X.events.length - MOST_EVENTS; X.events = X.events.slice(X.dropped); }
    X.lists.sort((a, b) => b.t - a.t);
    // The time a task was made is in its own file, when it has one.
    for (const e of X.events) if (e.src === "tasks" && e.kind === "task") { const x = E.tasks.get(e.from.split(",")[0].toLowerCase()); if (x) x.t = e.t; }
  }

  // The first event at or after a time.
  function eventAt(t) {
    const ev = E.more.events;
    let lo = 0, hi = ev.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (ev[mid].t < t) lo = mid + 1; else hi = mid; }
    return lo;
  }

  // ---- what an event means by itself
  // A rule here is about something that happened, not about a file. ``pick`` says whether an event is one of
  // its kind and gives the words that make two events the same thing; ``keep`` can ask for more than one.
  const PRIVATE = /^(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0$|::1$|fe80:|f[cd][0-9a-f]{2}:)/i;
  const addressOf = (text) => { const m = /\b(?:\d{1,3}\.){3}\d{1,3}\b|(?:[0-9a-f]{1,4}:){4,7}[0-9a-f]{1,4}|[0-9a-f:]*::[0-9a-f:]+/i.exec(text || ""); return m ? m[0] : ""; };
  const outside = (e) => { const a = addressOf(e.detail); return !!a && !PRIVATE.test(a); };
  const outsideHost = (e) => { const a = addressOf(e.host); return !!a && !PRIVATE.test(a); };
  const ODD_PLACE = /^(?:users\\|programdata\\|windows\\temp(?:\\|$)|windows\\tasks(?:\\|$)|temp(?:\\|$)|perflogs(?:\\|$)|\$recycle\.bin\\|\\\\)/i;
  const SCRIPTED = /\b(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|curl|msiexec)(?:\.exe)?\b/i;
  const odd = (e) => (e.name && ODD_PLACE.test(e.folder + "\\")) || SCRIPTED.test(e.command || e.name);
  // Windows keeps its own virus protection under ProgramData, and its installer service is msiexec itself.
  const oddService = (e) => (e.name && ODD_PLACE.test(e.folder + "\\") && !/^programdata\\microsoft\\/i.test(e.folder + "\\")) ||
    /\b(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|curl)(?:\.exe)?\b/i.test(e.command || e.name);
  const PS_WORTH = /-e(?:nc|ncodedcommand)?\s+[a-z0-9+\/=]{20,}|downloadstring|downloadfile|invoke-webrequest|start-bitstransfer|\biwr\b|\biex\b|invoke-expression|frombase64string|add-mppreference|set-mppreference|amsiutils|wevtutil\s+cl|clear-eventlog|vssadmin|shadowcopy|\b(?:rclone|ngrok|plink|mimikatz|rubeus|sharphound|psexec)\b|net1?\s+(?:user|localgroup)\b.*\/add|-windowstyle\s+hidden|bypass/i;
  // Whether a command is worth reading. Setting the execution policy for one script is what every guide says to
  // do, so it does not count by itself. An encoded command is judged by what it says once decoded, and the script
  // Windows makes for its own Defender commands names every setting there is without changing one.
  const saidBy = (e) => e.decoded || e.command || e.detail;
  const OWN_MODULE = /Cmdletization|MSFT_Mp(?:Preference|Threat|Scan|ComputerStatus)/i;
  const worth = (e) => { const text = saidBy(e); return !(OWN_MODULE.test(text) && /\[Parameter\(|\$script:ClassName|ParameterSetName/i.test(text)) && PS_WORTH.test(text.replace(/-ex\w*\s+bypass/gi, "")); };
  const TOOLS = "anydesk|teamviewer|screenconnect|connectwise control|splashtop|atera|rustdesk|logmein|gotoassist|goto resolve|ammyy|netsupport|remote utilities|remote manipulator|tightvnc|ultravnc|realvnc|vnc server|supremo|ultraviewer|dwagent|dwservice|hoptodesk|simplehelp|mesh ?agent|meshcentral|tactical ?rmm|tactical agent|fleetdeck|action1|syncro|pulseway|ninjarmm|ninjaone|zoho ?assist|zohomeeting|radmin|litemanager|aeroadmin|awesun|todesk|getscreen|isl ?(?:light|online|alwayson)|remotepc|superops|pdq connect|pdqconnectagent|centrastage|parsec|nomachine|chrome remote desktop|rclone|megasync|megacmd|megatools|winscp|filezilla|azcopy|s5cmd|s3 ?browser|goodsync|restic|cyberduck|freefilesync|ngrok|cloudflared|tailscale|zerotier|netbird|twingate|ligolo|frpc|wstunnel|proxifier|localxpose|chisel|plink|putty|advanced ip scanner|advanced port scanner|angry ip scanner|nmap|rustscan|masscan|netscan|softperfect|psexec|mimikatz|lazagne|rubeus|sharphound|bloodhound|azurehound|snaffler|kerbrute|nanodump|netexec|crackmapexec|adfind|procdump|pchunter|powertool|gmer|defender ?control|edrsandblast|7z\\d{4}";
  const TOOL_NAMES = new RegExp("\\b(?:" + TOOLS + ")\\b", "i");
  // A downloaded file's name has dots, dashes and underscores where the words end.
  const toolFile = (e) => TOOL_NAMES.test((e.name + " " + e.host).replace(/[_.\-]+/g, " "));
  const RUNS_OR_PACKS = /\.(?:exe|msi|msix|dll|scr|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|iso|img|vhd|vhdx|zip|7z|rar|cab|jar|py|appx|appinstaller)$/i;
  const SHARE_SITES = /(?:^|\.)(?:mega\.nz|mega\.io|transfer\.sh|gofile\.io|file\.io|anonfiles\.com|wetransfer\.com|we\.tl|pastebin\.com|paste\.ee|temp\.sh|catbox\.moe|pixeldrain\.com|sendspace\.com|mediafire\.com|dropmefiles\.com|filebin\.net|easyupload\.io|bashupload\.com|0x0\.st|oshi\.at|ufile\.io|krakenfiles\.com|workupload\.com|uguu\.se|send\.cm|filetransfer\.io|swisstransfer\.com|fromsmash\.com|termbin\.com|rentry\.co|privatebin\.net|webhook\.site|ngrok\.io|ngrok\.app|ngrok-free\.app|trycloudflare\.com|pinggy\.link|loca\.lt|serveo\.net|devtunnels\.ms)$/i;
  // Where Windows and the common updaters fetch their own files from. Not the parts of the same companies where
  // anyone can keep a file, such as blob.core.windows.net, storage.googleapis.com and OneDrive.
  const VENDOR_SITES = /^(?:(?:[\w-]+\.)*(?:microsoft\.com|windowsupdate\.com|windows\.com|msn\.com|cdn\.office\.net|sfx\.ms|gvt1\.com|cdn\.mozilla\.net)|g\.live\.com|(?:dl|tools|clients\d?|redirector)\.google\.com|(?:update|optimizationguide-pa)\.googleapis\.com|(?:ardownload\d?|armdl|agsupdate|ccmdls?|swupmf|swupdl)\.adobe\.com|(?:aus\d|download|download-installer)\.mozilla\.(?:org|net))$/i;
  const siteOf = (e) => { const m = /^[a-z][a-z0-9+.-]*:\/\/([^/:?#\s]+)/i.exec(e.host || e.detail || ""); return m ? m[1] : e.host || ""; };
  // Services and drivers from where Windows and installed programs keep them. One that is a known remote control
  // or copying tool is still a finding of its own, and so is one straight in the Windows folder, where PsExec puts its.
  const USUAL_SERVICE = /^(?:program files(?: \(x86\))?\\|windows\\(?:system32|syswow64|winsxs|microsoft\.net|servicing|systemapps|uus)\\|programdata\\microsoft\\)/i;
  const usualService = (e) => !!e.name && !oddService(e) && USUAL_SERVICE.test(e.folder + "\\") && !TOOL_NAMES.test((e.folder + " " + e.name + " " + e.detail).replace(/[_.\-]+/g, " "));
  // Programs that can be told to run anything, so where they live says nothing.
  const RUNS_ANYTHING = /^(?:ssh|scp|sftp|msbuild|installutil|regasm|regsvcs|wmic|forfiles|pcalua|python\w*|node|deno|bun|java\w*|bash|wsl|conhost|scriptrunner|cdb|dnx|rcsi|hh|control|explorer|msdt|presentationhost|odbcconf|cmstp|ieexec|mavinject)(?:\.exe)?$/i;
  // What a harmless command line of a task or service does not have: an address, a script, or code.
  const ARGUMENT_WORTH = /https?:|\\\\[\w.$-]+\\|\b\d{1,3}(?:\.\d{1,3}){3}\b|\.(?:ps1|vbs|vbe|jse?|wsf|hta|bat|cmd|sct|py)\b|\s-(?:e|en|enc\w*|connect|R)\s|\\(?:users|programdata|temp|perflogs)\\[^\"]*\.(?:exe|dll|com|scr|cpl|ocx|xml)\b/i;
  const usualTask = (e) => /^"?(?:c:\\windows|%windir%|%systemroot%)\\explorer\.exe"? \/nouaccheck$/i.test((e.command || "").trim()) || (USUAL_SERVICE.test(e.folder + "\\") || !!usualApp(e)) && !SCRIPTED.test(e.command || e.name) && !RUNS_ANYTHING.test(e.name) && !ARGUMENT_WORTH.test((e.command || "").replace(/^\s*(?:"[^"]*"|\S+)/, "")) && !toolFile(e);
  // A task worth a finding of its own: a script, a program out of its place, or one of the above given work to do.
  const oddTask = (e) => odd(e) || (!!e.name && (!!e.folder || /^\s*"?[a-z]:\\[^\\]+$/i.test(e.command || "")) && !USUAL_SERVICE.test(e.folder + "\\") && !usualApp(e)) || (RUNS_ANYTHING.test(e.name) && /\s\S/.test((e.command || "").trim().replace(/^(?:"[^"]*"|\S+)/, "")) );
  // Programs that put themselves in a data folder. The whole path has to fit, down to the program's own name.
  const USUAL_APP = new RegExp(("^(?:users/[^/]+/appdata/(?:" + ["discord", "slack", "githubdesktop"].map((x) => `local/${x}/(?:app-[\\d.]+/)?(?:update|${x})`).join("|")
    + "|(?:local|roaming)/spotify/spotify(?:migrator|launcher)?|local/microsoft/onedrive/(?:[\\d.]+/)?(?:onedrive\\w*|filecoauth|filesynchelper|microsoft\\.sharepoint)|local/microsoft/teams/(?:current/|stage/)?(?:update|teams)"
    + "|local/microsoft/edgeupdate/(?:[\\d.]+/)?microsoftedgeupdate\\w*|local/microsoft/windowsapps/(?:[\\w.]+/)?(?:ms-teams\\w*|msteams\\w*|olk)|local/google/chrome/application/chrome|local/google/(?:update|googleupdater)/(?:[\\d.]+/)?(?:googleupdate\\w*|updater)|local/bravesoftware/brave-browser/application/brave"
    + "|local/programs/(?:microsoft vs code/code|ollama/ollama(?: app)?|opera/(?:[\\d.]+/)?(?:opera|launcher)|" + ["bitwarden", "obsidian", "notion", "signal-desktop", "cursor"].map((x) => `${x}/${x}`).join("|") + ")"
    + "|roaming/zoom/(?:bin/)?zoom(?:launcher)?|roaming/telegram desktop/(?:telegram|updater)|local/anthropicclaude/(?:app-[\\d.]+/)?(?:claude|update)|roaming/claude/claude-code/[\\d.]+/(?:[0-9a-f]+/)?claude)"
    + "|programdata/(?:squirrelmachineinstalls/(?:slack|teams|discord|githubdesktop|postman|figma)|battle\\.net(?:_components)?/(?:[^/]+/)*(?:battle\\.net[\\w .-]*|agent(?:helper)?|blizzard[\\w .]*)|gog\\.com/(?:[^/]+/)*(?:gog|galaxy)\\w*|nvidia corporation/(?:[^/]+/)*(?:nv|nvidia)[\\w. ]*|cpuid software/(?:[^/]+/)*cpuz\\w*"
    + "|package cache/\\{[0-9a-f-]{36}\\}[^/]*/(?:vc_?redist[\\w.]*|[\\w .-]*(?:setup|bootstrapper|installer|runtime|sdk|redist)[\\w .-]*)|dropbox/(?:[^/]+/)*dropbox\\w*|adobe/(?:[^/]+/)*(?:adobe|acro|armsvc|ags)\\w*))\\.(?:exe|sys)$").replace(/\//g, "\\\\"), "i");
  const usualApp = (e) => (USUAL_APP.test(e.folder + "\\" + e.name) && !SCRIPTED.test(e.command || e.name)
    ? "This is where this program normally installs itself. That does not prove the file is the real one: check its signature if anything near it looks wrong." : "");
  // The same program under another version number is one program.
  const programOf = (e) => (e.folder + "\\" + e.name).toLowerCase().replace(/\\(?:app-)?\d+(?:\.\d+)+[^\\]*(?=\\)|\\[0-9a-f]{8,}(?=\\)/g, "\\*");
  // Programs whose work is to send, by name. Browsers and sync tools only up to a point: they can also carry data away.
  const usualSender = (g) => {
    const name = g.e.name.toLowerCase(), safe = USUAL_SERVICE.test(g.e.folder + "\\");
    // A name is easy to copy, so it counts only where the real program is kept.
    // SRUM gives a service by its own name, with no folder and no ending.
    if (!safe && !usualApp(g.e) && (g.e.folder || /\.exe$/.test(name))) return "";
    if (/^programdata\\battle\.net\\/i.test(g.e.folder) && g.sent < 5 * GB) return "Calls, chat and games send this much in ordinary use.";
    if (g.sent < (safe ? 20 : 5) * GB && /^(?:ms-teams|teams|zoom|discord|slack|skype|webex\w*|steam|steamwebhelper)\.exe$/.test(name)) return "Calls, chat and games send this much in ordinary use.";
    if (/^(?:nordvpn-service|expressvpnd?|mullvad-daemon|protonvpnservice|openvpnserv2?)(?:\.exe)?$/.test(name)) return "A VPN carries what the other programs send, so this is their traffic counted a second time.";
    // Little by little over weeks is how a program in daily use looks; a copy going out comes in a burst. Not said of
    // anything that runs other people's scripts or copies files for a living.
    if (g.n >= 100 && g.sent / g.n < 0.05 * GB && g.sent < 20 * GB && !/^(?:python\w*|node|deno|bun|java\w*|powershell|pwsh|cmd|[cw]script|ssh|scp|sftp|curl|wget|program \d+)(?:\.exe)?$/.test(name) && !TOOL_NAMES.test(name.replace(/[_.\-]+/g, " ")))
      return `Spread over ${g.n.toLocaleString("en-GB")} hours, about ${Math.max(1, Math.round(g.sent / g.n / 1024 ** 2))} MB an hour. A copy going out usually comes in one burst.`;
    if (g.sent >= 5 * GB) return "";
    if (/^(?:chrome|msedge|firefox|brave|opera|msedgewebview2)\.exe$/.test(name)) return "A browser reaches this in a month of ordinary use. The sites it went to are in its history.";
    if (/^(?:onedrive|dropbox|googledrivefs|iclouddrive|icloudservices)\.exe$/.test(name)) return "Copying files to its own cloud service is this program's job. Check whose account it is signed in to.";
    if (/^(?:svchost|system|mssense|msmpeng|mpdefendercoreservice)(?:\.exe)?$/.test(name)) return "Part of Windows. Updates shared with other machines, backups and Defender all count here.";
    return "";
  };
  // Scanning, and attacks that were all refused.
  const webNoise = (e) => e.kind === "web-scan" || (e.kind === "web-attack" && e.sign === "refused");
  const rdpIn = (e) => e.kind === "rdp-in" || (e.kind === "logon" && /remote desktop/i.test(e.what + " " + e.detail));
  const GB = 1e9;
  // Sizes in thousands, as the page and the readers write them, so the same amount reads the same everywhere.
  const sizeText = (v) => { const units = ["bytes", "KB", "MB", "GB", "TB"]; let i = 0, x = v || 0; while (x >= 1000 && i < units.length - 1) { x /= 1000; i++; } return (i ? x.toFixed(1) : String(x)) + " " + units[i]; };
  const signedIn = (e) => !/disconnect|signed out|logged off|ended|over\b/i.test(e.what), LOOPBACK = /^(?:127\.|::1$)/, BUILT_IN = /^(?:Guest|DefaultAccount|WDAGUtilityAccount)$/i;
  const EV_RULES = [
    { id: "ev-log-cleared", question: "traces", weight: 3, needs: "logs", learn: "log-cleared", title: "An event log was cleared",
      shows: "Someone emptied an event log. Windows writes one last record of it: which log, when, and the account that did it.",
      cannot: "What the log held before. Some set-up and test tools clear logs too.",
      next: "Note the account and the minute. Zoom the time line in on it and read what the change journal and Prefetch have just before.",
      pick: (e) => e.kind === "log-cleared" && (e.from + " " + e.who) },
    { id: "ev-web-shell", question: "persist", weight: 3, needs: "weblog", learn: "weblog", title: "A page on the web server was used like a web shell",
      shows: "The web server's log has requests to a script page that behave like someone giving orders through it: sent data again and again, by one or two addresses, with hardly any ordinary visitors. An intruder leaves a page like this to come back through.",
      cannot: "What was sent to it. Web logs keep the page and the address, not what was typed. An upload form or a program's own page can look alike.",
      next: "Open the page's file on the server in a text editor and read it. Then follow the address through the whole log, from its first request.",
      pick: (e) => e.kind === "web-shell" && e.level !== "low" && e.page },
    { id: "ev-web-attack", question: "remote", weight: 3, needs: "weblog", learn: "weblog", title: "An attack on the web site was answered",
      shows: "A request that is a known attack got an answer that is not a refusal. The kind of attack is named beside it.",
      cannot: "That it worked. Some sites answer every request the same way, and a scanner can look like this.",
      next: "Read what the same address asked for in the minutes after. A visit to a page nobody else uses, or a new file in the site's folders, means it probably worked.",
      pick: (e) => e.kind === "web-attack" && e.level === "high" && (e.what + " from " + e.host) },
    { id: "ev-web-login", question: "remote", weight: 3, needs: "weblog", learn: "weblog", title: "Passwords were guessed on the web site, and one may have worked",
      shows: "One address sent a sign-in page a long run of tries, then got the answer a good password gets.",
      cannot: "That it was the right answer to a guess: some sites send people on after a failure too.",
      next: "Look at what the address did next in the log. Find the account, change its password and end its sessions.",
      pick: (e) => e.kind === "web-login" && e.level !== "low" && e.after && ("from " + e.host) },
    { id: "ev-web-big", question: "left", weight: 2, needs: "weblog", learn: "weblog", title: "A great deal was sent out through the web site",
      shows: "The web server sent one address far more than it sent others, or an archive or database copy only that address asked for.",
      cannot: "What was in it. A backup service or a search engine can take this much too.",
      next: "Read which pages it fetched. If a file is named, look for when it was made on this machine and by what.",
      pick: (e) => e.kind === "web-big" && e.level !== "low" && ("to " + e.host) },
    { id: "ev-web-tried", question: "remote", weight: 2, needs: "weblog", learn: "weblog", title: "The web site was attacked, or passwords were guessed on it",
      shows: "Requests that are known attacks, or long runs of sign-in tries, with nothing here that says one worked.",
      cannot: "That none did. The answer the log keeps does not always tell.",
      next: "Check the site's software was up to date on that day, and read the same address's other requests.",
      pick: (e) => (e.kind === "web-attack" || e.kind === "web-login") && e.level === "medium" && !e.after && (e.what + " from " + e.host) },
    { id: "ev-web-page", question: "persist", weight: 2, needs: "weblog", learn: "weblog", title: "A script page was first asked for part way through the log",
      shows: "A page that can run code answered for the first time after the log had been going for a while, and hardly anyone asks for it. A page an intruder adds looks like this. So does an ordinary update.",
      cannot: "When the file was made, or by whom.",
      next: "Find the file in Triage and compare its created time with its first visit here.",
      pick: (e) => e.kind === "web-new-page" && e.level !== "low" && e.page },
    // Every web server on the internet is scanned all day, so these are one finding, and an ordinary-looking one.
    { id: "ev-web-low", question: "remote", weight: 1, needs: "weblog", learn: "weblog", title: "Something on the web site that is a weak sign by itself",
      shows: "A page hardly anyone else uses was sent data, an attack got an answer from inside the network, or a large file went out. Each has an ordinary explanation more often than not.",
      cannot: "Which it is. The log has the page and the address, not what was sent.",
      next: "Read it beside the findings above: the same address or the same page in a stronger one makes this one matter.",
      pick: (e) => /^web-/.test(e.kind) && !webNoise(e) && e.level === "low" && (e.what + " " + e.page + " from " + e.host) },
    { id: "ev-web-noise", question: "remote", weight: 1, needs: "weblog", learn: "weblog", title: "The web site was scanned from outside",
      shows: "Addresses asked for pages that are not there, or tried attacks that were refused.",
      cannot: "Whether any of them came back another way, or from another address.",
      next: "Read the list in the Toolkit if a finding above names an address: it may have scanned the site first.",
      pick: (e) => webNoise(e) && "scan", many: "addresses or signs of scanning",
      calm: () => "Every web site that can be reached from the internet is scanned like this all day long." },
    { id: "ev-rdp-outside", question: "remote", weight: 3, needs: "logs", learn: "rdp-in", title: "Remote Desktop sign-in from an internet address",
      shows: "An account signed in to this machine by Remote Desktop, and the other end was a public internet address.",
      cannot: "Who was at the other end. Behind a VPN or a gateway the address is that device, not the person.",
      next: "Look the address up. Check the same account and address for failed sign-ins before it, and for what ran in the session after it.",
      pick: (e) => rdpIn(e) && outside(e) && (e.who + " from " + addressOf(e.detail)), lead: signedIn },
    { id: "ev-rdp-tunnel", question: "remote", weight: 3, needs: "logs", learn: "rdp-in", title: "Remote Desktop sign-in from the machine itself",
      shows: "A Remote Desktop session came from this machine's own loopback address. That is what a tunnel looks like: ngrok, plink, chisel or a similar tool brings the connection in and hands it on.",
      cannot: "Where the person really was. The tunnel hides the address. A few management tools do this on purpose.",
      next: "Find the tunnelling program: look at what ran just before, at services and tasks, and at what SRUM says was using the network at that time.",
      pick: (e) => rdpIn(e) && LOOPBACK.test(addressOf(e.detail)) && (e.who + " from " + addressOf(e.detail)), lead: signedIn },
    { id: "ev-rdp-in", question: "remote", weight: 2, needs: "logs", learn: "rdp-in", title: "Signed in by Remote Desktop",
      shows: "An account signed in to this machine by Remote Desktop from an address inside the network, or one the log does not give.",
      cannot: "That the person was who the account says. An intruder already inside moves between machines this way.",
      next: "Ask whether this account is expected to use Remote Desktop here, and from that machine. Then look at the machine it came from.",
      pick: (e) => rdpIn(e) && !outside(e) && !LOOPBACK.test(addressOf(e.detail)) && (e.who + " from " + (addressOf(e.detail) || "an address not given")), lead: signedIn },
    { id: "ev-server-outside", question: "remote", weight: 3, needs: "ual", learn: "ual", title: "An account reached this server from an internet address",
      shows: "Windows Server counted an account using one of its roles, such as file sharing, from a public internet address.",
      cannot: "What was done, or that it was the account's owner. Behind a VPN or a gateway the address is that device, not the person.",
      next: "Look the address up, and look for the same account and address among the sign-ins in the Security log. Start at the first day it appears.",
      pick: (e) => e.kind === "server-access" && outsideHost(e) && ("from " + addressOf(e.host)), names: true },
    // One finding for all of them: a busy server has thousands of accounts and addresses, and the list is on the Evidence page.
    { id: "ev-server-access", question: "remote", weight: 1, needs: "ual", learn: "ual", title: "Accounts reached this server over the network",
      shows: "Windows Server counted each account using one of its roles from each address, with the first day, the last day and how many times.",
      cannot: "What was opened or changed. It is one count for each account and address, written about once a day.",
      next: "Read the User Access Logging file in the Toolkit for accounts and addresses that do not belong, and for one that first appears on a day of the break-in.",
      pick: (e) => e.kind === "server-access" && !outsideHost(e) && !e.who.endsWith("$") && !LOOPBACK.test(e.host) && "inside", names: true, many: "accounts and addresses reached this server" },
    { id: "ev-logon-failed", question: "remote", weight: 2, needs: "logs", learn: "logon", title: "Many failed sign-ins",
      shows: "Twenty or more sign-ins failed from the same place. That is what guessing passwords looks like.",
      cannot: "Whether any guess worked. A service with an old password fails over and over too.",
      next: "Look for a sign-in that worked from the same address, or for the same account, soon after the failures stop.",
      // From the machine itself, twenty spread over weeks is a person mistyping. Twenty in an hour is not.
      pick: (e) => e.kind === "logon-failed" && ("from " + (addressOf(e.detail) || "this machine or an address not given")), keep: (g) => g.burst || (g.n >= 20 && !!addressOf(g.e.detail)), burst: 20, names: true },
    { id: "ev-account", question: "persist", weight: 3, needs: "logs registry", learn: "accounts", title: "An account was created or changed",
      shows: "An account was made, switched on, had its password reset or was put in a group. Intruders make accounts so they can come back.",
      cannot: "Why. Help desks do the same things every day.",
      next: "Check who did it and whether there is a ticket for it. An account made minutes after a strange sign-in is worth a call.",
      pick: (e) => (e.kind === "account" || e.kind === "group") && e.src !== "registry" && (e.what + " " + e.who + " " + e.detail) },
    { id: "ev-account-local", question: "persist", weight: 1, needs: "registry", learn: "accounts", title: "A local account on this machine",
      shows: "The machine's own list of accounts has this one, with when it was made, when its password was last set and when it last signed in.",
      cannot: "Who made it. Administrator, Guest and a few others are made when Windows is installed. Accounts of a domain are not in this list.",
      next: "Compare the day each account was made with the day Windows was installed. One made on a day of the break-in comes first.",
      pick: (e) => e.kind === "account" && e.src === "registry" && e.who, keep: (g) => g.n > 1 || !BUILT_IN.test(g.e.who) },
    { id: "ev-service", question: "persist", weight: 2, needs: "logs", learn: "service-installed", title: "A service was installed",
      shows: "A new service was registered. A service starts by itself and usually runs as SYSTEM, so remote tools and intruders both use them.",
      cannot: "That it is harmful. Software updates install services too.",
      next: "Read the program the service runs and where it lives. One in a user or temporary folder, or with a random name, comes first.",
      pick: (e) => e.kind === "service-installed" && !usualService(e) && (oddService(e) && e.folder.split("\\").length > 2 ? e.folder : e.name || e.detail), files: true, calm: (g) => usualApp(g.e) },
    { id: "ev-service-usual", question: "persist", weight: 1, needs: "logs", learn: "service-installed", title: "Services installed in the usual folders",
      shows: "Services and drivers whose program is in Program Files or a Windows system folder, counted together. Updates and new hardware add them all the time.",
      cannot: "That every one is harmless. An intruder with administrator rights can write to these folders too.",
      next: "Read the list in the Toolkit, under Event logs, for a name that means nothing to you on a day that matters.",
      pick: (e) => e.kind === "service-installed" && usualService(e) && "usual", many: "services and drivers were installed", tool: "logs", each: (e) => `${stampOf(e.t)}  ${e.folder}\\${e.name}  ${e.detail.slice(0, 120)}` },
    { id: "ev-service-odd", question: "persist", weight: 2, needs: "registry", learn: "services", title: "A service runs a script, or a program from an unusual folder",
      shows: "A service on this machine starts a script host, or a program kept where services do not normally live. A service starts by itself and usually runs as SYSTEM.",
      cannot: "When it was added. The time is when the service's registry key last changed, and an update changes it too.",
      next: "Open SYSTEM in Registry Explorer and read the service's ImagePath. Then find the file it names and check when it arrived.",
      pick: (e) => e.kind === "service" && oddService(e) && (e.folder + "\\" + e.name + " " + e.command.slice(0, 80)), calm: (g) => usualApp(g.e) },
    { id: "ev-task", question: "persist", weight: 2, needs: "logs tasks", learn: "tasks", title: "A scheduled task runs a script, or a program from an unusual folder",
      shows: "A task is set to run something by itself: a script host such as PowerShell, a program that can be told to run anything, or one kept where programs do not normally live.",
      cannot: "That it is harmful. Updaters for some ordinary software look the same.",
      next: "Open the task's file in Windows\\System32\\Tasks and read the whole command. Check who made it and when.",
      pick: (e) => e.kind === "task" && oddTask(e) && (e.folder + "\\" + e.name + " " + (/\s/.test(e.command.trim()) ? e.command.slice(0, 80) : "")).toLowerCase() },
    { id: "ev-autostart", question: "persist", weight: 2, needs: "registry", learn: "autostart", title: "Starts by itself, from an unusual folder or through a script",
      shows: "The registry tells Windows to start this at sign-in or start-up, and it is a script host or lives where programs do not normally live.",
      cannot: "When it was added. The time is the registry key's, which every entry in that key shares.",
      next: "Open the key in Registry Explorer and read the whole command. Then find the file it names and check when it arrived.",
      pick: (e) => e.kind === "autostart" && odd(e) && (e.folder + "\\" + e.name + " " + e.detail.slice(0, 60)), calm: (g) => usualApp(g.e) },
    { id: "ev-defender-off", question: "traces", weight: 3, needs: "logs registry", learn: "defender", title: "Virus protection was turned off, or told to skip something",
      shows: "Windows Defender's protection was switched off, or a folder, file type or program was put on its list of things not to scan.",
      cannot: "Who did it, from the registry alone. Some software asks for an exclusion when it installs.",
      next: "See what is in the excluded place. Tools are often dropped into a folder right after it is excluded.",
      pick: (e) => (e.kind === "defender-off" || e.kind === "defender-exclusion" || e.kind === "service-stopped") && (e.what + " " + e.detail) },
    { id: "ev-defender-found", question: "ran", weight: 3, needs: "logs", learn: "defender", title: "Windows Defender found something",
      shows: "Defender reported a threat by name, with the file it was in.",
      cannot: "That it was stopped, or that it was the only one. A tool that was caught is often followed by one that was not.",
      next: "Read the threat name and the path. Look at what was made in the same folder in the minutes around it.",
      pick: (e) => e.kind === "defender-found" && ((/\b[A-Z][A-Za-z]+:[\w./!-]+/.exec(e.detail) || [e.detail])[0]), files: true },
    { id: "ev-powershell", question: "ran", weight: 2, needs: "logs", learn: "powershell", title: "A PowerShell command worth reading",
      shows: "PowerShell ran a command that downloads, hides what it does, changes virus protection, clears records or names a known tool.",
      cannot: "That it worked. The log has what was run, not what came back.",
      next: "Read the whole script in the PowerShell log, event 4104. If it is encoded, decode the Base64 and read that.",
      pick: (e) => e.kind === "powershell" && worth(e) && saidBy(e).slice(0, 160) },
    { id: "ev-usb", question: "devices", weight: 2, needs: "registry tools", learn: "usb", title: "A USB storage device was plugged in",
      shows: "A USB drive was connected to this machine. The registry keeps its make, model and serial number.",
      cannot: "What was copied to or from it. Look for shortcuts and jump lists that point at its drive letter.",
      next: "Match the serial number to a device you can ask about. Check the Recent shortcuts for files opened from a removable drive.",
      pick: (e) => e.kind === "usb" && (e.src !== "tools" || e.what.startsWith("USB drive")) && (e.detail || e.what) },
    { id: "ev-rdp-out", question: "remote", weight: 2, needs: "logs registry", learn: "rdp-out", title: "This machine connected out by Remote Desktop",
      shows: "An account on this machine used Remote Desktop to reach another one.",
      cannot: "What was done there. That is in the other machine's records.",
      next: "Collect from the machine it names. Moving from one machine to the next is how an intruder spreads.",
      pick: (e) => e.kind === "rdp-out" && e.src !== "tools" && (e.who + " to " + (e.detail || e.name)) },
    { id: "ev-rdp-saved", question: "remote", weight: 1, needs: "tools", learn: "rdp-out", title: "A Remote Desktop connection was saved as a file",
      shows: "Someone saved the settings for a Remote Desktop connection: the machine to reach and often the account to use.",
      cannot: "That it was used. The time is when the file was last changed.",
      next: "Check whether the machine it names is one this account should reach. Then look in that machine's own records for a sign-in.",
      pick: (e) => e.kind === "rdp-out" && e.src === "tools" && (e.who + " " + e.detail) },
    { id: "ev-share", question: "devices", weight: 1, needs: "logs registry", learn: "shares", title: "A network share was used",
      shows: "This account connected to a shared folder on another machine.",
      cannot: "Which files were read or copied.",
      next: "If the share holds sensitive files, check its own server for what was opened and when.",
      pick: (e) => e.kind === "share" && (e.who + " " + e.folder + "\\" + e.name + " " + e.detail) },
    { id: "ev-sent-most", question: "left", weight: 3, needs: "srum", learn: "srum", title: "A program sent a great deal of data",
      shows: "Windows counted 5 GB or more leaving this machine through one program.",
      cannot: "Where it went or what it was. Backups, sync tools and video calls send a lot too.",
      next: "Read the hours it happened in. If the program is a copying tool, look for its settings file: rclone.conf names where the data went.",
      pick: (e) => e.kind === "network-use" && e.name && programOf(e), keep: (g) => g.sent >= 5 * GB, total: true, calm: usualSender },
    { id: "ev-sent", question: "left", weight: 2, needs: "srum", learn: "srum", title: "A program sent a lot of data",
      shows: "Windows counted between 500 MB and 5 GB leaving this machine through one program.",
      cannot: "Where it went or what it was. Browsers and sync tools reach this in ordinary use.",
      next: "Ask whether this program should be sending that much. Compare the hours with the other findings.",
      pick: (e) => e.kind === "network-use" && e.name && programOf(e), keep: (g) => g.sent >= 0.5 * GB && g.sent < 5 * GB, total: true, calm: usualSender },
    { id: "ev-installed", question: "remote", weight: 2, needs: "registry", learn: "registry", title: "A remote access, copying or scanning program was installed",
      shows: "The list of installed programs has one that gives remote control, copies files away or scans a network.",
      cannot: "Who installed it or whether it was used. Many are ordinary tools for IT staff.",
      next: "Ask whether IT put it there. Then look for it in Prefetch, UserAssist and SRUM to see if and when it ran.",
      pick: (e) => e.kind === "installed" && TOOL_NAMES.test(e.what + " " + e.detail + " " + e.name) && (e.detail || e.name || e.what) },
    { id: "ev-process", question: "ran", weight: 2, needs: "logs", learn: "process", title: "A command worth reading was run",
      shows: "The log of programs starting has a command that downloads, hides what it does, changes virus protection, clears records or names a known tool.",
      cannot: "That it worked. Windows only writes these records when that kind of logging is turned on, so their absence means nothing.",
      next: "Read the whole command and the program that started it. Then follow that account through the minutes around it.",
      pick: (e) => e.kind === "process" && (worth(e) || TOOL_NAMES.test(e.name.replace(/[_.\-]+/g, " "))) && (e.command || e.folder + "\\" + e.name).slice(0, 160) },
    { id: "ev-bits", question: "ran", weight: 2, needs: "logs", learn: "logs", title: "Windows' background transfer service fetched a file",
      shows: "BITS, the service Windows uses for its own updates, was given a file to download. bitsadmin and PowerShell can ask it to fetch anything.",
      cannot: "Who asked, from this record alone. Windows Update, browsers and many updaters use BITS all day.",
      next: "Read the address. One that is not Microsoft's or a known vendor's is worth following to the file it left.",
      pick: (e) => e.kind === "download" && e.src === "logs" && !VENDOR_SITES.test(siteOf(e)) && (e.detail || e.name) },
    { id: "ev-startup-link", question: "persist", weight: 2, needs: "links", learn: "links", title: "A shortcut in the Startup folder",
      shows: "A shortcut in an account's Startup folder runs what it points at every time that account signs in.",
      cannot: "That it is harmful. Some ordinary programs put a shortcut there when they are installed.",
      next: "Read what it runs and with which arguments. A script host, or a program in a user or temporary folder, comes first.",
      pick: (e) => e.kind === "shortcut" && /\\startup(?:$|,|\\)/i.test(e.from) && (e.from + " " + e.folder + "\\" + e.name) },
    { id: "ev-opened-away", question: "devices", weight: 2, needs: "links", learn: "links", title: "A file was opened from a USB drive or a network share",
      shows: "A shortcut or jump list on this machine points at a file on a removable drive or on another machine's share.",
      cannot: "That the file was copied. It shows the file was opened from there, with the drive's label and serial number.",
      next: "Match the drive's serial number to the USB drives in the registry. Sensitive names on a removable drive are worth a call.",
      pick: (e) => e.kind === "opened" && (e.src === "links") && /removable drive|network share/i.test(e.detail) && (e.folder + "\\" + e.name).toLowerCase() },
    { id: "ev-browsed-away", question: "devices", weight: 2, needs: "registry", learn: "shellbags", title: "A folder on a USB drive or a network share was browsed",
      shows: "File Explorer remembers this account opening a folder that is not on the machine's own drive. It keeps the record after the drive is unplugged.",
      cannot: "Which files were opened or copied. Only the newest folder in each branch has the time it was opened.",
      next: "Read the whole list of folders in the Toolkit, under Typed, searched and recent. Match a drive letter to the USB drives the registry lists.",
      pick: (e) => e.kind === "browsed" && (/^On drive [abd-z]\b/i.test(e.detail) || e.folder.startsWith("\\\\")) && (e.who + " " + (e.folder.startsWith("\\\\") ? e.folder.split("\\").slice(0, 4).join("\\") : e.detail.slice(0, 10))).toLowerCase(), files: true, away: "folders" },
    { id: "ev-remote-saved", question: "left", weight: 2, needs: "registry", learn: "ssh", title: "A connection to another server was saved in PuTTY or WinSCP",
      shows: "This account saved a session in PuTTY or WinSCP: the server to reach and the name to sign in with. WinSCP copies files; PuTTY also opens tunnels.",
      cannot: "That it was used, or what was sent. The time is when the saved session last changed.",
      next: "Ask whether the server is one of yours. If it is not, look in SRUM for how much the program sent.",
      pick: (e) => e.kind === "remote-out" && (e.who + " " + e.what + " " + e.detail) },
    { id: "ev-remote-in", question: "remote", weight: 3, needs: "tools", learn: "remote-tools", title: "A remote control session came in",
      shows: "A remote control tool wrote down a session from another computer to this one. Most give a number, name or address for the other side.",
      cannot: "What was done in it, or who was there. The number belongs to the other computer's copy of the tool, not to a person.",
      next: "Match its times to the files made and opened in the same minutes. Ask the tool's maker, through the proper channel, who the number is registered to.",
      pick: (e) => e.kind === "remote-session" && /came in|accepted a connection/.test(e.what) && (e.what + " " + e.detail.replace(/, until [^,]+/, "")) },
    { id: "ev-remote-files", question: "left", weight: 3, needs: "tools", learn: "remote-tools", title: "Files were sent through a remote control tool",
      shows: "A remote control tool's log has a file transfer in it. Files sent this way leave no copying tool behind: the log is often the only record.",
      cannot: "How much was sent, in most tools. AnyDesk's log names at most the folder the files were taken from.",
      next: "List the files in that folder that were last opened in the same minutes. Check how large the log is against a quiet day.",
      pick: (e) => e.kind === "remote-session" && /file transfer/.test(e.what) && (e.what + " " + e.folder + "\\" + e.name) },
    { id: "ev-remote-refused", question: "remote", weight: 2, needs: "tools", learn: "remote-tools", title: "A remote control session was turned away",
      shows: "Someone tried to connect with a remote control tool and was refused, by a person at the machine or by the tool.",
      cannot: "Whether the same caller got in another way.",
      next: "Look for a session from the same number that was accepted, before or after.",
      pick: (e) => e.kind === "remote-session" && /turned away/.test(e.what) && (e.what + " " + e.detail) },
    { id: "ev-remote-out", question: "remote", weight: 1, needs: "tools", learn: "remote-tools", title: "A remote control session went out from here",
      shows: "This machine was used to control another one with a remote control tool.",
      cannot: "What was done on the other machine.",
      next: "If the other machine is yours, collect from it too. Moving from one machine to the next is how an intruder spreads.",
      pick: (e) => e.kind === "remote-session" && /went out/.test(e.what) && (e.what + " " + e.detail.replace(/, until [^,]+/, "")) },
    { id: "ev-tunnel", question: "remote", weight: 3, needs: "tools", learn: "remote-tools", title: "A tunnel was opened from this machine to the internet",
      shows: "ngrok or Cloudflare Tunnel gave this machine an address of its own on the internet. Anyone with the address can reach what is behind it, past the firewall, because the machine called out first.",
      cannot: "Who used it. The tool's own log has the tunnel, not what went through it.",
      next: "Ask whether somebody set it up for a reason. If not, find what started it: look for a service, a task or a command with the same name in the minutes before.",
      pick: (e) => e.kind === "tunnel" && !/closed$/.test(e.what) && (e.what + " " + e.host) },
    { id: "ev-remote-ran", question: "ran", weight: 3, needs: "tools", learn: "remote-tools", title: "A remote management tool ran commands on this machine",
      shows: "Someone signed in to the tool's console sent a command to this machine, and its log kept it.",
      cannot: "Who sent it. The console's own audit list, kept by the tool's maker, has the account.",
      next: "Read the commands in the Toolkit. If the company does not use this tool, treat each one as the intruder's.",
      pick: (e) => e.src === "tools" && (e.kind === "process" || e.kind === "installed") && e.what },
    { id: "ev-crash", question: "ran", weight: 2, needs: "tools", learn: "process", title: "A program from an unusual folder crashed",
      shows: "Windows wrote an error report for a program kept where programs do not normally live, or one with a known tool's name. A crash is proof that it ran.",
      cannot: "Why it crashed, or that it did any harm. Attack tools crash often, and so do unfinished programs of your own.",
      next: "Open the report for the program's full path and version, then look for the file itself.",
      pick: (e) => e.kind === "crash" && e.name && (ODD_PLACE.test(e.folder + "\\") || toolFile(e)) && (e.folder + "\\" + e.name).toLowerCase(), calm: (g) => usualApp(g.e) },
    { id: "ev-transfer-setup", question: "left", weight: 3, needs: "tools", learn: "rclone", title: "A copying tool was set up with somewhere to send to",
      shows: "rclone's settings file names the storage it was set up to copy to. Intruders use rclone a great deal to take files.",
      cannot: "What was copied, or whether a copy finished. The time is when the settings were last changed.",
      next: "Note each place it names. Then see how much rclone sent in SRUM, and which folders were opened in the same hours.",
      pick: (e) => e.kind === "transfer-setup" && (e.who + " " + e.what + " " + e.detail) },
    { id: "ev-download-tool", question: "ran", weight: 3, needs: "browser", learn: "browser", title: "A remote access, copying or password tool was downloaded",
      shows: "A browser on this machine downloaded a file with the name of a known tool, or from that tool's own site.",
      cannot: "That it was run. A download is a file arriving, nothing more. IT staff download these tools too.",
      next: "Look for the same name in Prefetch and the other records of programs. Then read the pages visited just before the download.",
      pick: (e) => e.kind === "download" && e.src === "browser" && toolFile(e) && (e.folder + "\\" + e.name).toLowerCase() },
    { id: "ev-download-flagged", question: "ran", weight: 2, needs: "browser", learn: "browser", title: "The browser warned about a download",
      shows: "The browser marked a downloaded file as dangerous or uncommon. Its record says whether the person kept it anyway.",
      cannot: "That the file was harmful, or that it was run.",
      next: "Find the file on the time line and see what ran in the minutes after it arrived.",
      pick: (e) => e.kind === "download" && e.src === "browser" && !toolFile(e) && /flagged as/.test(e.detail) && (e.folder + "\\" + e.name).toLowerCase() },
    { id: "ev-download", question: "ran", weight: 1, needs: "browser", learn: "browser", title: "Programs, scripts or archives were downloaded",
      shows: "Browsers on this machine downloaded files of a kind that can run, or that pack other files inside them. This is the newest, and how many there are.",
      cannot: "That any was opened or run. Installers and updates are downloaded all the time.",
      next: "Read the list in the Toolkit, under Browser history. One that arrives minutes before a new program first runs is worth following.",
      pick: (e) => e.kind === "download" && e.src === "browser" && !toolFile(e) && !/flagged as/.test(e.detail) && RUNS_OR_PACKS.test(e.name) && "downloads", many: "programs, scripts and archives were downloaded", tool: "browser" },
    { id: "ev-visit-share", question: "left", weight: 2, needs: "browser", learn: "browser", title: "A file sharing or paste site was visited",
      shows: "A browser on this machine went to a site made for passing files or text to someone else, often with no account.",
      cannot: "That anything was uploaded. History keeps the address of a page, not what was sent to it.",
      next: "Read the visits around it. An upload page opened in the hours when files were packed into an archive is worth following.",
      pick: (e) => e.kind === "visit" && SHARE_SITES.test(e.host) && (e.who + " " + e.host.toLowerCase()) },
  ];
  // The lists a person can read whole: typed commands with something in them worth a look.
  const LIST_RULE = { id: "ev-typed", question: "ran", weight: 2, needs: "history", learn: "powershell", title: "PowerShell commands typed here are worth reading",
    shows: "The history PowerShell keeps for this account has commands that download, hide what they do, change virus protection or name a known tool.",
    cannot: "When each was typed. The file is a plain list with no times; only the file's own last change is known.",
    next: "Read the whole list in the Toolkit, newest first. The commands just before and after the marked ones tell the story." };

  // The way from an event finding to its own records in the Toolkit.
  function wayTo(r, g, e, many) {
    const tool = r.tool || toolOf(e), stretch = { from: Math.max(1, Math.min(g.first, g.last) - 1), to: g.last + 1 };
    if (!tool) return null;
    if (tool === "network") return { tool, q: many ? "" : e.name };
    if (tool === "web") return { tool, filters: many ? { kind: [WEB_SIGNS[e.kind]] } : { kind: [WEB_SIGNS[e.kind]], host: [e.host] } };
    if (tool === "starts") return many ? { tool, ...stretch } : { tool, q: e.name };
    return { tool, ...stretch, filters: { [tool === "browser" ? "kind" : "what"]: [e.what] } };
  }

  // Findings that are events: the same thing happening many times is one finding.
  function eventFindings(startId) {
    const X = E.more, have = new Set(X.files.map((f) => f.kind)), found = [], totals = {}, rules = [];
    const wanted = (r) => r.needs.split(" ").some((k) => have.has(k));
    for (const r of EV_RULES) {
      if (!wanted(r)) continue;
      rules.push(r);
      const groups = new Map();
      for (const e of X.events) {
        const key = r.pick(e);
        if (!key) continue;
        let g = groups.get(key);
        if (!g) groups.set(key, g = { key, n: 0, first: e.t, last: e.t, sent: 0, received: 0, e, head: null, who: new Set() });
        g.n++; g.sent += e.sent; g.received += e.received;
        // So many within one hour. Events come in time order.
        if (r.burst && !g.burst) { (g.times || (g.times = [])).push(e.t); if (g.times.length > r.burst) g.times.shift(); g.burst = g.times.length === r.burst && e.t - g.times[0] <= 3600; }
        if (r.files && e.name && (g.files || (g.files = new Set())).size < 50) g.files.add((e.folder ? e.folder + "\\" : "") + e.name);
        if (r.each) { (g.each || (g.each = [])).push(r.each(e)); if (g.each.length > 200) g.each.shift(); }
        if (e.t >= g.last) { g.last = e.t; g.e = e; }
        // The event a finding is named after: the newest one the rule leads with, such as the sign-in and not the sign-out.
        if (r.lead && r.lead(e)) g.head = e;
        if (r.names && e.who && g.who.size < 200) g.who.add(e.who);
        // In a count of many, the one that began last: the newest account or address to appear.
        if (r.many && (!g.fresh || (e.began || e.t) >= (g.fresh.began || g.fresh.t))) g.fresh = e;
        if (r.many && e.began && e.began < g.first) g.first = e.began;
      }
      const kept = [...groups.values()].filter((g) => !r.keep || r.keep(g)).sort((a, b) => b.last - a.last);
      if (!kept.length) continue;
      totals[r.id] = kept.length;
      for (const g of kept.slice(0, R.artefacts.cap)) {
        const e = g.head || g.e, names = [...g.who].sort();
        const many = r.many && g.n > 1 && g.fresh;
        const what = r.total ? `Sent ${sizeText(g.sent)}, received ${sizeText(g.received)}, over ${g.n.toLocaleString("en-GB")} ${g.n === 1 ? "hour" : "hours"}` : many ? `${g.n.toLocaleString("en-GB")} ${r.many}` : e.what;
        const who = r.names && names.length > 1 ? `${names.length >= 200 ? "200 or more" : names.length} account names, among them ${names.slice(0, 4).join(", ")}` : e.who;
        const kept = many ? g.fresh : e, newest = kept.name ? (r.names ? kept.who || "no account name" : kept.name) : kept.who || "no account name";
        const inFiles = g.files && g.files.size > 1 ? ` In ${g.files.size >= 50 ? "50 or more" : g.files.size} ${r.away || "files"}: ${[...g.files].slice(0, 4).join("; ")}${g.files.size > 4 ? " and others" : ""}.` : "";
        found.push({ id: startId + found.length, key: findingKey(r.id, g.key), rule: r.id, folder: many ? "" : e.folder, name: many ? "" : e.name, size: 0, created: "", modified: "", changed: "", born: "", accessed: "", gone: 0, flags: "",
          calm: r.calm ? r.calm(g) : "", when: stampOf(g.head ? e.t : g.last), files: 1, first: g.n > 1 ? stampOf(g.first) : "", names: many && g.each ? g.each.reverse() : [], source: "event",
          event: { by: SAID_BY[e.src], src: chipOf(e), open: wayTo(r, g, e, many), what, who, detail: many ? `The newest: ${newest}. ${kept.detail}` : e.detail + (inFiles ? (/[.]$/.test(e.detail) ? "" : ".") + inFiles : ""), from: e.from, command: many ? "" : e.command.slice(0, 1200), decoded: many ? "" : (e.decoded || "").slice(0, 1200), n: g.n, sent: g.sent, received: g.received,
            ...(e.src === "weblog" && !many ? { host: e.host, times: e.times } : {}) } });
      }
    }
    if (have.has("history")) {
      rules.push(LIST_RULE);
      const lists = X.lists.filter((l) => l.kind === "history" && l.rows.some((row) => row.note));
      if (lists.length) totals[LIST_RULE.id] = lists.length;
      for (const l of lists) {
        const marked = l.rows.filter((row) => row.note);
        found.push({ id: startId + found.length, key: findingKey(LIST_RULE.id, l.from, l.who), rule: LIST_RULE.id, calm: "", folder: "", name: "", size: 0, created: "", modified: "", changed: "", born: "", accessed: "", gone: 0, flags: "",
          when: stampOf(l.t), files: 1, first: "", source: "event",
          event: { by: SAID_BY.history, src: "history", open: { tool: "lists", filters: { worth: ["Marked"], who: l.who ? [l.who] : [] } }, what: `${marked.length.toLocaleString("en-GB")} of ${l.rows.length.toLocaleString("en-GB")} commands are marked`, who: l.who, detail: marked[0].note + ": " + marked[0].text.slice(0, 200),
            from: l.from, command: marked.slice(0, 8).map((row) => row.text).join("\n").slice(0, 1200), n: 1, sent: 0, received: 0 } });
      }
    }
    return { found, totals, rules };
  }

  // What the other records say of one finding's file, in plain rows.
  function saidRows(row) {
    const out = [];
    for (const it of row.said) {
      if (it.kind !== undefined) out.push({ by: SAID_BY[it.src], src: chipOf(it), kind: it.kind, t: stampOf(it.t), what: it.what, who: it.who, detail: it.detail, from: it.from, command: (it.command || "").slice(0, 400) });
      else {
        const parts = [];
        if (it.count) parts.push(`${it.count.toLocaleString("en-GB")} ${it.count === 1 ? "time" : "times"}`);
        if (it.first) parts.push("first " + stampOf(it.first));
        if (it.last && it.first && it.last !== it.first) parts.push("last " + stampOf(it.last));
        for (const f of it.facts) parts.push(f.label + ": " + f.value);
        out.push({ by: byName(it), src: chipOf(it), learn: it.by, t: stampOf(it.last || it.first), what: BY[it.by] && BY[it.by][1] ? BY[it.by][1] : "Listed, which is not proof it ran", who: it.who, detail: parts.join(", "), from: it.from,
          n: it.count || 0, first: stampOf(it.first), sent: it.sent || 0, received: it.received || 0 });
      }
    }
    return out.sort((a, b) => (a.t < b.t ? -1 : a.t > b.t ? 1 : 0));
  }

  // ---- reading a collection
  // Whether a collected file is one Trawl reads, besides the file list.
  const willRead = (s) => s.kind === "journal" || s.kind === "prefetch" || s.kind === "bin" ||
    (!!READERS[READER_OF[s.kind]] && (s.kind !== "logs" || LOGS_READ.test(s.name.toLowerCase())));

  // What a reader is told about a file. A registry hive that was in use has its last changes in two logs beside it.
  async function whereOf(s, onRead = () => {}) {
    const user = /^users\\([^\\]+)\\/i.exec(s.folder + "\\"), own = E.lnk.get((s.folder + "\\" + s.name).toLowerCase());
    s.user = user && !/^(?:public|default|default user|all users)$/i.test(user[1]) ? user[1] : "";
    const where = { path: s.path, folder: s.folder, name: s.name, size: s.size, user: s.user, created: own ? secondsOf(own[0]) || 0 : 0, modified: own ? secondsOf(own[1]) || 0 : 0 };
    if (s.kind === "registry") {
      where.logs = [];
      for (const end of [".LOG1", ".LOG2"]) {
        const log = E.byPath.get(s.path + end) || E.byPath.get(s.path + end.toLowerCase());
        if (log && log.size && log.size <= 256 * 1024 ** 2) { try { where.logs.push(await wholeOf(log, 256 * 1024 ** 2, onRead)); } catch (e) { if (e instanceof RangeError) throw e; } }
      }
    }
    return where;
  }

  // The collector's own check of what is still set to run on the machine (Live/persistence.csv).
  async function stillSet(sources) {
    const s = sources.find((x) => /(?:^|[\\/])live[\\/]persistence\.csv$/i.test(x.path)), rows = [];
    if (!s || !s.size || s.size > 32 * 1024 ** 2) return null;
    let head = null, total = 0, ordinary = 0;
    // The collector hides passwords before it writes them. Another tool's file, or a changed one, may not have.
    const safe = (text) => (READERS.text && READERS.text.hide ? READERS.text.hide(text) : "(hidden)");
    const parse = csvParser(",", (cells) => {
      if (!head) { head = cells.map((x) => x.replace(/^\ufeff/, "").trim().toLowerCase()); return; }
      const of = (name) => String(cells[head.indexOf(name)] || "").slice(0, 600);
      const rank = of("rank").toLowerCase();
      total++;
      if (rank !== "first" && rank !== "look") { ordinary++; return; }
      if (rows.length < 2000) rows.push({ rank, kind: of("kind"), name: safe(of("name")), runs: safe(of("runs")), where: of("where"), who: of("account"), t: of("setuputc"), signed: of("signed"), running: of("running"), why: safe(of("why")), off: of("turnoff") });
    });
    for (const line of new TextDecoder().decode(await wholeOf(s, 32 * 1024 ** 2, () => {})).split(/\r?\n/)) parse(line, "\n");
    parse.end();
    const shown = rows.sort((a, b) => (a.rank === "first" ? 0 : 1) - (b.rank === "first" ? 0 : 1)).slice(0, 100);
    return { path: s.path, ordinary, more: total - ordinary - shown.length, rows: shown };
  }

  async function readEvidence(sources, onRead, say, drive) {
    const failed = (s, e) => { if (E.failed.length < 20) E.failed.push({ path: s.path, why: e instanceof ListingError ? e.message : "It could not be read." }); };
    const count = (kind) => (E.kinds.get(kind) || E.kinds.set(kind, { files: 0, read: 0, bytes: 0 }).get(kind));
    for (const s of sources) { const k = count(s.kind); k.files++; k.bytes += s.size; }

    const journals = sources.filter((s) => s.kind === "journal");
    if (journals.length) {
      say("Reading the change journal");
      E.journal = newJournal();
      // Record numbers belong to one drive: a journal from another would be given the wrong folders.
      // A file list that does not say its drive is taken to be C:, or the first drive there is a journal from.
      const drives = [...new Set(journals.map((s) => s.drive).filter(Boolean))].sort();
      if (!drive && drives.length > 1) drive = drives.includes("c") ? "c" : drives[0];
      for (const s of journals) {
        if (drive && s.drive && s.drive !== drive) { failed(s, new ListingError(`Not read: it is from drive ${s.drive.toUpperCase()}, and the file list is from drive ${drive.toUpperCase()}.`)); continue; }
        try {
          const had = await journalReader(E.journal)(await openSource(s, onRead, Infinity));
          if (!had.records) throw new ListingError(had.data ? "It has data in it, but no change records Trawl can read." : "It is empty: it holds nothing but zeros.");
          E.journal.files++;
          count("journal").read++;
        }
        catch (e) { if (e instanceof RangeError) throw e; failed(s, e); }
      }
      if (!E.journal.seen) E.journal = null;
    }
    // What Trawl's own collector says it looked for, and what it left where it was.
    const own = sources.find((s) => s.name.toLowerCase() === "collection.json" && s.size && s.size < 64 * 1024 ** 2);
    if (own) {
      try {
        const m = JSON.parse(new TextDecoder().decode(await wholeOf(own, 64 * 1024 ** 2, () => {}))), list = (x) => (Array.isArray(x) ? x : []), words = (x, most) => String(x === undefined || x === null ? "" : x).slice(0, most), number = (x) => (x > 0 ? Math.floor(x) : 0);
        if (/^trawl-collect/i.test(words(m.tool, 40))) E.collector = { tool: words(m.tool, 40), version: words(m.version, 20), started: words(m.startedUtc, 30), ended: words(m.endedUtc, 30), elevated: !!m.elevated, notes: list(m.notes).slice(0, 40).map((x) => words(x, 400)), files: list(m.files).length,
          looked: list(m.looked).slice(0, 400).map((x) => ({ id: words(x && x.id, 40), found: number(x && x.found), copied: number(x && x.copied), bytes: number(x && x.bytes), unreadable: number(x && x.unreadable), skipped: words(x && x.skipped, 200) })),
          left: list(m.notCollected).slice(0, 500).map((x) => ({ source: words(x && x.source, 300), reason: words(x && x.reason, 300) })),
          still: await stillSet(sources),
          errors: list(m.errors).slice(0, 200).map((x) => ({ step: words(x && x.step, 80), target: words(x && x.target, 300), message: words(x && x.message, 300) })) };
      } catch (e) { if (e instanceof RangeError) throw e; }
    }
    const some = sources.filter((s) => s.kind === "prefetch" || s.kind === "bin");
    if (some.length) say("Reading Prefetch and the Recycle Bin");
    for (const s of some) {
      try {
        if (s.size > 16 * 1024 ** 2) continue;
        const bytes = await wholeOf(s, 16 * 1024 ** 2, onRead);
        if (s.kind === "prefetch") {
          const pf = readPrefetch(bytes, s.name);
          if (!pf) continue;
          pf.source = s.path;
          E.prefetch.push(pf);
          E.pfByFile.set(s.name.toLowerCase(), pf);
          const key = pf.exe.toLowerCase();
          if (!E.pfByExe.has(key)) E.pfByExe.set(key, []);
          E.pfByExe.get(key).push(pf);
        } else {
          const sid = /(?:^|\\)\$recycle\.bin\\([^\\]+)$/i.exec(s.folder);
          const rec = readBin(bytes, s.name, sid ? sid[1] : "");
          if (!rec) continue;
          E.bin.push(rec);
        }
        count(s.kind).read++;
      } catch (e) { if (e instanceof RangeError) throw e; failed(s, e); }
    }

    // The files with a reader of their own, the registry first: it has the names of the accounts.
    const given = { links: 0, tasks: 0, history: 0, browser: 0, tools: 0, weblog: 0 };
    let saying = "";
    for (const kind of READ_ORDER) {
      const reader = READERS[READER_OF[kind]];
      if (!reader) continue;
      for (const s of sources) {
        if (s.kind !== kind || !s.size) continue;
        if (kind === "logs" && !LOGS_READ.test(s.name.toLowerCase())) continue;
        if (kind in given && ++given[kind] > MOST_SMALL[kind]) continue;
        if (kind === "live") { if (opens(s)) count(kind).read++; continue; } // tables of the machine as it was: the Toolkit opens them, and nothing in them has a time of its own
        if (saying !== kind) { saying = kind; say("Reading " + READING[kind]); }
        try {
          const where = await whereOf(s, onRead);
          let got;
          if (reader.open && (s.size > 32 * 1024 ** 2 || !reader.read)) {
            const next = await openSource(s, onRead, Infinity), into = reader.open(where);
            for (let chunk; (chunk = await next());) into.push(chunk);
            got = into.end();
          } else {
            if (s.size > MOST_WHOLE) throw new ListingError("Not read: it is too large to hold in the browser.");
            got = reader.read(await wholeOf(s, MOST_WHOLE, onRead), where);
          }
          if (!got) continue;
          take(s, got, where);
          count(kind).read++;
        } catch (e) {
          failed(s, e instanceof RangeError ? new ListingError("Not read: the browser ran out of memory for it.") : e instanceof ListingError ? e : new ListingError(String(e && e.message || "It could not be read.").slice(0, 200)));
        }
      }
    }
    orderMore();
  }

  // A name in the evidence that a rule is about. One the file list has too gets what was seen added to it;
  // one it does not have is a finding of its own. Called before the folders are numbered again.
  function settle() {
    if (!E || !A) return;
    const blank = { size: 0, created: "", modified: "", changed: "", born: "", accessed: "", flags: "" };
    // A journal read without a $MFT has names but not folders. Its records go with the files of the same name.
    let named = null;
    const sameName = (rule, low) => {
      if (!named) {
        named = new Map();
        for (const row of L.spots.values()) { const k = row.rule + "|" + row.name.toLowerCase(); if (!named.has(k)) named.set(k, []); named.get(k).push(row); }
      }
      return named.get(rule + "|" + low) || [];
    };
    for (const [key, hit] of E.hits) {
      const r = A.rules[hit.rule], live = L.spots.get(key + "|0"), dead = L.spots.get(key + "|1");
      if (live) live.log = hit;
      if (dead) dead.log = hit;
      if (!hit.known) {
        const rows = sameName(hit.rule, hit.name.toLowerCase());
        for (const row of rows) if (!row.log) row.log = hit;
        if (rows.length) continue;
      }
      // With no size or times of its own, a journal name cannot be held to a rule that needs them.
      if (live || dead || r.min_size || r.check) continue;
      L.spots.set(key + "|j", { ...blank, rule: hit.rule, f: hit.f, folder: hit.folder, name: hit.name, created: stampOf(hit.made),
        gone: hit.gone ? 1 : 0, at: stampOf(hit.gone || hit.last), source: "journal", log: hit });
    }
    for (const rec of E.bin) {
      const cut = rec.path.lastIndexOf("\\"), name = rec.path.slice(cut + 1), low = name.toLowerCase();
      const folder = cleanPath(rec.path.slice(0, Math.max(0, cut)).replace(/^[a-z]:/i, "")), path = folder.toLowerCase();
      const known = L.byPath.get(folder), f = known === undefined ? -1 : known;
      for (const i of rulesFor(f, folder, low) || []) {
        const r = A.rules[i];
        if (r.many || r.check || skips(r, low, rec.size) || rec.size < r.min_size || (r.outsideRx && r.outsideRx.test(path))) continue;
        L.spots.set(i + "|" + path + "\\" + low + "|b" + rec.file, { ...blank, rule: i, f, folder: copy(folder), name: copy(name), size: rec.size,
          gone: 1, at: stampOf(rec.at), source: "bin", binned: rec.file });
      }
    }
    E.hits = null;

    // A program or file another record names. One the file list has gets what was said added to it; one it
    // does not have is a finding of its own: the registry, a log or SRUM can remember a file the drive forgot.
    const X = E.more;
    if (!X.events.length && !X.programs.length) return;
    let lower = null;
    const folderId = (folder) => {
      const exact = L.byPath.get(folder);
      if (exact !== undefined) return exact;
      if (!lower) { lower = new Map(); for (const [path, id] of L.byPath) lower.set(path.toLowerCase(), id); }
      const id = lower.get(folder.toLowerCase());
      return id === undefined ? -1 : id;
    };
    const note = (item) => {
      if (!item.name) return;
      const low = item.name.toLowerCase(), f = item.folder.startsWith("\\\\") ? -1 : folderId(item.folder), folder = f >= 0 ? L.paths[f] : item.folder, path = folder.toLowerCase();
      const hits = rulesFor(f, folder, low);
      if (!hits) return;
      for (const i of hits) {
        const r = A.rules[i];
        if (r.many || r.check || r.min_size || skips(r, low) || (r.outsideRx && r.outsideRx.test(path)) || (r.needs_folder && item.bare)) continue;
        const key = i + "|" + path + "\\" + low;
        let rows = [L.spots.get(key + "|0"), L.spots.get(key + "|1"), L.spots.get(key + "|j"), L.spots.get(key + "|x")].filter(Boolean);
        if (!rows.length && !folder) rows = sameName(i, low);
        if (!rows.length) {
          const row = { ...blank, rule: i, f, folder: copy(folder), name: copy(item.name), gone: 0, at: "", source: "record", said: [] };
          L.spots.set(key + "|x", row);
          rows = [row];
        }
        for (const row of rows) {
          if (!row.said) row.said = [];
          if (row.said.length < SAID_A_FINDING) row.said.push(item); else row.saidMore = (row.saidMore || 0) + 1;
        }
      }
    };
    for (const e of X.events) if (!e.again && e.kind !== "network-use") note(e); // ``again`` is a program's own record, said once below; so is an hour of SRUM
    for (const g of X.programs) note(g);
    for (const row of L.spots.values()) {
      if (row.source !== "record") continue;
      let first = Infinity, last = 0;
      for (const it of row.said) for (const t of [it.t, it.first, it.last]) if (t > 0) { if (t < first) first = t; if (t > last) last = t; }
      row.at = stampOf(last);
      row.created = first < Infinity ? stampOf(first) : "";
    }
  }

  // What Investigate is told about one finding from the evidence.
  function attach(row, r) {
    row.source = r.source || "";
    if (r.binned) row.binned = r.binned;
    const held = E.byPlace.get((r.folder + "\\" + r.name).toLowerCase());
    if (held && opens(held)) row.open = held.path;
    if (r.said) { row.said = saidRows(r); if (r.saidMore) row.saidMore = r.saidMore; }
    if (r.log) {
      const h = r.log;
      row.log = { n: h.n, known: h.known, places: h.places ? h.places.size : 0, made: stampOf(h.made), gone: stampOf(h.gone), events: h.log.map(([t, what, other]) => [stampOf(t), sayWhat(what), other]) };
    }
    const low = r.name.toLowerCase(), one = E.pfByFile.get(low);
    const list = one ? [one] : /\.(?:exe|com|scr)$/.test(low) ? E.pfByExe.get(low.slice(0, 29)) || [] : [];
    if (list.length) {
      const runs = [...new Set(list.flatMap((pf) => pf.runs))].sort((a, b) => b - a).slice(0, 8);
      row.ran = { count: list.reduce((n, pf) => n + pf.count, 0), runs: runs.map(stampOf), files: list.map((pf) => ({ file: pf.file, count: pf.count, path: pf.path })),
        outside: list[0].outside, more: list[0].more, loaded: list[0].loaded };
    }
  }

  // For a kind of record that was not collected: how many of its files the drive's own file list has. So the page
  // can say "there are none on this drive" and not only "not here". Deleted files do not count.
  const ON_DRIVE = { prefetch: ["prefetch"], bin: ["bin"], registry: ["registry"], srum: ["srum"], ual: ["ual"], logs: ["logs"], links: ["links"], tasks: ["tasks"], history: ["history"], browser: ["browser"], tools: ["tools"], weblog: ["weblog"] };
  function onDrive() {
    if (E.drive || !FORMATS[E.index] || !L || !L.sorted) return E.drive;
    const missing = new Set(Object.keys(ON_DRIVE).filter((k) => !(E.kinds.get(k) || {}).files)), out = {};
    if (!missing.size) return (E.drive = {});
    for (const k of missing) out[k] = { n: 0, first: "" };
    for (let at = 0; at < L.sorted.length; at++) {
      const i = L.sorted[at];
      if (L.status.a[i] === 1) continue;
      const name = L.names.get(i).toLowerCase();
      if (!/^\$i|\.(?:pf|evtx|lnk|mdb|dat|hve|txt|log|trace|conf|xml|ini|rdp|sqlite)$|^[^.]+$|-ms$/.test(name)) continue;
      const folder = L.paths[L.folder.a[i]].toLowerCase(), whole = (folder ? folder + "\\" : "") + name;
      const kind = name.endsWith(".pf") ? (folder === "windows\\prefetch" ? "prefetch" : "") : /^\$i[a-z0-9]{6}(?:\..*)?$/.test(name) ? (folder.startsWith("$recycle.bin") ? "bin" : "") : (LATER.find(([, rx]) => rx.test(whole)) || [""])[0];
      if (!missing.has(kind)) continue;
      if (!out[kind].n++) out[kind].first = whole.length > 160 ? name : (folder ? L.paths[L.folder.a[i]] + "\\" : "") + L.names.get(i);
    }
    return (E.drive = out);
  }
  // Which Windows this is, from the registry.
  const windowsName = () => { const m = E.more.machine.find((x) => /^windows(?: version| edition)?$/i.test(x.label)); return m ? m.value.replace(/\s*\(.*$/, "") : ""; };

  // What the collection held, for the Evidence page.
  function evidence() {
    if (!E) return { ready: false };
    const kind = (k) => E.kinds.get(k) || { files: 0, read: 0, bytes: 0 }, j = E.journal;
    return { ready: true, index: FORMATS[E.index] || "", files: [...E.kinds.values()].reduce((n, k) => n + k.files, 0), failed: E.failed,
      kinds: Object.fromEntries(["index", "journal", "prefetch", "bin", "registry", "srum", "ual", "logs", "links", "tasks", "history", "browser", "tools", "weblog", "live", "other"].map((k) => [k, kind(k)])),
      readers: Object.fromEntries(Object.entries(READER_OF).map(([k, id]) => [k, !!READERS[id]])),
      more: { files: E.more.files.map((f) => ({ ...f, from: stampOf(f.from), to: stampOf(f.to) })), machine: E.more.machine, dropped: E.more.dropped,
        lists: E.more.lists.map((l) => ({ ...l, t: stampOf(l.t) })), events: E.more.events.length, programs: E.more.programs.length },
      journal: j ? { seen: j.seen, kept: j.kept - j.dropped, dropped: j.dropped, first: stampOf(j.first || j.blocks.reduce((t, c) => Math.min(t, c.min), Infinity)), last: stampOf(j.last), paths: L.dirs.f.length > 6 || L.dirs.lost.size > 0, ...(j.cut ? { cut: true } : {}) } : null,
      prefetch: { programs: E.prefetch.length, runs: E.prefetch.reduce((n, pf) => n + pf.runs.length, 0) },
      bin: { records: E.bin.length }, drive: onDrive(), windows: windowsName(), collector: E.collector };
  }

  // Everything the evidence says happened between two times (Unix seconds), oldest first: journal changes,
  // program runs and files sent to the Recycle Bin. ``q`` is part of a name.
  const WORDS = [[MADE | GONE, "Created and deleted"], [MADE, "Created"], [GONE, "Deleted"], [NAMED, "Renamed"], [WAS, "Renamed away"], [WROTE, "Changed"], [TIMES, "Times or attributes changed"]];
  const sayWhat = (what) => { for (const [bits, words] of WORDS) if ((what & bits) === bits) return words; return "Changed"; };
  function journalRows(from, to, q, limit, each) {
    const j = E.journal, counts = { total: 0, shown: 0 };
    if (!j) return counts;
    for (const c of j.blocks) {
      if (c.max < from || c.min > to) continue;
      for (let i = 0; i < c.n; i++) {
        const t = c.t[i];
        if (t < from || t > to) continue;
        let what = c.what[i], name = journalName(c, i), other = "";
        // A rename is two records: the old name, then the new. Shown as one.
        if (what & WAS) {
          let pair = -1;
          for (let k = i + 1; k < Math.min(c.n, i + 4) && pair < 0; k++) if (c.entry[k] === c.entry[i] && c.what[k] & NAMED) pair = k;
          if (pair >= 0) continue;
        } else if (what & NAMED) {
          for (let k = i - 1; k >= Math.max(0, i - 3) && !other; k--) if (c.entry[k] === c.entry[i] && c.what[k] & WAS) other = journalName(c, k);
        }
        if (q && !name.toLowerCase().includes(q) && !other.toLowerCase().includes(q)) continue;
        counts.total++;
        if (counts.shown >= limit) continue;
        counts.shown++;
        dirOf(c.parent[i], c.pseq[i]);
        each(t, what, name, other, D.path, D.known);
      }
    }
    return counts;
  }
  function events({ from, to, limit = 300, q = "", sources = null }) {
    if (!E) return { rows: [], total: 0 };
    const want = (k) => !sources || sources.includes(k), low = q.toLowerCase(), rows = [];
    let total = 0, upTo = Infinity;
    if (want("journal")) {
      const counts = journalRows(from, to, low, limit, (t, what, name, other, folder, known) => rows.push({ t, source: "journal", what: sayWhat(what) + (what & FOLDER ? " folder" : ""), name, other, folder, known }));
      total += counts.total;
      // When the journal's rows were cut short, the others stop at the same time.
      if (counts.total > counts.shown && rows.length) upTo = rows[rows.length - 1].t;
    }
    const others = [];
    if (want("prefetch")) for (const pf of E.prefetch) for (const t of pf.runs) if (t >= from && t <= to && (!low || pf.exe.toLowerCase().includes(low))) others.push({ t, source: "prefetch", what: "Ran", name: pf.exe, other: "", folder: pf.path.slice(0, Math.max(0, pf.path.lastIndexOf("\\"))), known: !!pf.path, count: pf.count });
    if (want("bin")) for (const rec of E.bin) if (rec.at >= from && rec.at <= to && (!low || rec.path.toLowerCase().includes(low))) { const cut = rec.path.lastIndexOf("\\"); others.push({ t: rec.at, source: "bin", what: "Sent to the Recycle Bin", name: rec.path.slice(cut + 1), other: "", folder: rec.path.slice(0, Math.max(0, cut)), known: true }); }
    const ev = E.more.events;
    for (let i = eventAt(from); i < ev.length && ev[i].t <= to; i++) {
      const e = ev[i], chip = chipOf(e);
      if (!want(chip)) continue;
      if (low && !e.name.toLowerCase().includes(low) && !e.who.toLowerCase().includes(low) && !e.detail.toLowerCase().includes(low) && !e.what.toLowerCase().includes(low)) continue;
      others.push({ t: e.t, source: chip, what: e.what, name: e.name, other: "", folder: e.folder, known: true, who: e.who, detail: e.detail, from: e.from, tool: toolOf(e) });
    }
    total += others.length;
    for (const row of others) if (row.t <= upTo) rows.push(row);
    rows.sort((a, b) => a.t - b.t);
    return { rows: rows.map((r) => ({ ...r, t: stampOf(r.t) })), total };
  }

  // ---------------------------------------------------------------- the Toolkit
  // Every kind of record that was read, as a table to search, filter and sort, and any one collected file opened
  // whole. The tables come from what is already held; a file is read again from the collection when it is opened.

  // One table. ``t`` says how: ``rows`` are the records, ``cols`` [id, label, type, value(row)], ``facets`` [id, label,
  // value(row), words(value)] the things to filter by, ``text(row)`` what a search looks in and ``time(row)`` its time.
  const MOST_OPTIONS = 400, STEPS_OF = [3600, 21600, 86400, 604800, 2629800, 31557600];
  // How a set of times is spread, for a strip of bars: ``from`` and ``step`` in seconds, ``n`` a count for each step.
  // A few very old times would squash the rest, so the strip starts where the bulk of them do and ``before`` counts the others.
  function spread(times) {
    if (!times.length) return null;
    const all = Float64Array.from(times).sort(), last = all[all.length - 1], at = (part) => all[Math.floor(all.length * part)];
    let first = at(.01);
    for (const part of [.05, .1, .25, .5]) if (last - first > 6 * Math.max(86400, last - at(part))) first = at(part);
    const step = STEPS_OF.find((s) => (last - first) / s <= 120) || STEPS_OF[STEPS_OF.length - 1], from = Math.floor(first / step) * step, n = new Array(Math.floor((last - from) / step) + 1).fill(0);
    let before = 0;
    for (const t of all) { if (t < from) before++; else n[Math.floor((t - from) / step)]++; }
    return { from, step, n, before };
  }
  function tableView(t, ask) {
    const q = (ask.q || "").toLowerCase(), from = ask.from || 0, to = ask.to || Infinity, offset = Math.max(0, ask.offset || 0), limit = Math.min(2000, Math.max(1, ask.limit || 200));
    const facets = (t.facets || []).map(([id, label, of, words]) => ({ id, label, of, words, want: new Set((ask.filters && ask.filters[id]) || []), counts: new Map() }));
    const found = [], times = [];
    for (const row of t.rows) {
      if (q && !t.text(row).toLowerCase().includes(q)) continue;
      // A row that fails one filter only still counts beside that filter's choices, so they say what clicking gives.
      let fails = 0, where = null;
      for (const f of facets) { f.now = f.of(row); if (f.want.size && !f.want.has(f.now)) { fails++; where = f; if (fails > 1) break; } }
      if (fails > 1) continue;
      if (t.time) {
        const at = t.time(row);
        if (!fails && at > 0) times.push(at); // the strip shows every date, with the part looked at marked on it
        if ((from || to < Infinity) && (at < from || at > to)) continue;
      }
      for (const f of facets) if (!fails || f === where) f.counts.set(f.now, (f.counts.get(f.now) || 0) + 1);
      if (!fails) found.push(row);
    }
    const col = t.cols.find((c) => c[0] === ask.sort) || t.cols.find((c) => c[0] === t.sort) || t.cols[0], desc = ask.sort ? !!ask.desc : t.desc !== false, dir = desc ? -1 : 1;
    const keys = new Map(found.map((row) => { const v = col[3](row); return [row, typeof v === "string" ? v.toLowerCase() : v || 0]; }));
    found.sort((a, b) => { const x = keys.get(a), y = keys.get(b); return x < y ? -dir : x > y ? dir : 0; });
    return { title: t.title || "", when: spread(times), columns: t.cols.map(([id, label, type]) => ({ id, label, type })), total: found.length, sort: col[0], desc,
      rows: found.slice(offset, offset + limit).map((row) => ({ cells: t.cols.map((c) => { const v = c[3](row); return typeof v === "string" && v.length > 300 ? v.slice(0, 299) + "\u2026" : v; }), more: t.more ? t.more(row).filter((m) => m && m.value !== "" && m.value !== 0 && m.value !== undefined) : [], ...(t.way ? t.way(row) : {}) })),
      filters: facets.map((f) => ({ id: f.id, label: f.label, options: [...f.counts].filter(([v]) => v !== "" && v !== undefined).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, MOST_OPTIONS).map(([v, n]) => ({ value: v, label: f.words ? f.words(v) : v, n })) }))
        .filter((f) => f.options.length > 1 || facets.find((x) => x.id === f.id).want.size), notes: t.notes || [] };
  }
  const whole = (folder, name) => (folder && name ? folder + "\\" + name : folder || name || "");
  const dayName = (t) => stampOf(t).slice(0, 10);

  // A table of events. ``wanted`` picks them; ``extra`` adds columns before the last one.
  const eventCells = {
    t: ["t", "When", "time", (e) => e.t], what: ["what", "What happened", "text", (e) => e.what], file: ["file", "File or program", "path", (e) => whole(e.folder, e.name)],
    who: ["who", "Account", "text", (e) => e.who], detail: ["detail", "More", "text", (e) => e.detail], command: ["command", "Command", "code", (e) => e.decoded || e.command || e.detail],
    host: ["host", "Other end", "text", (e) => e.host || addressOf(e.detail)],
  };
  const eventFacets = { what: ["what", "What happened", (e) => e.what], who: ["who", "Account", (e) => e.who], from: ["from", "Read from", (e) => e.from.split(/,| \(/)[0]] };
  const eventTable = (wanted, cols, facets, more = {}) => ({ rows: E.more.events.filter(wanted), cols, facets, time: (e) => e.t, sort: "t", text: (e) => [e.what, e.folder, e.name, e.who, e.detail, e.command, e.decoded, e.host].join("\n"),
    more: (e) => [{ label: "Command", value: e.command, type: "code" }, { label: "Decoded", value: e.decoded, type: "code" }, { label: "Other end", value: e.host }, { label: "Sent", value: e.sent, type: "size" }, { label: "Received", value: e.received, type: "size" },
      { label: "First", value: e.began, type: "time" }, { label: "Read in", value: e.from }],
    way: (e) => ({ folder: e.folder, name: e.name, t: e.t, ...(e.path && E.byPath.has(e.path) ? { open: e.path } : {}) }), ...more });
  const programCells = {
    last: ["last", "Last time", "time", (g) => g.last], first: ["first", "First time", "time", (g) => g.first], name: ["name", "Program", "text", (g) => g.name], count: ["count", "Times", "number", (g) => g.count || ""],
    who: ["who", "Account", "text", (g) => g.who], folder: ["folder", "Folder", "path", (g) => g.folder], by: ["by", "Record", "text", (g) => byName(g)],
  };
  const programTable = (wanted, cols, facets, more = {}) => ({ rows: E.more.programs.filter(wanted), cols, facets, time: (g) => g.last || g.first, sort: cols[0][0], text: (g) => [g.name, g.folder, g.who, ...g.facts.map((f) => f.value)].join("\n"),
    more: (g) => [...g.facts, { label: "Sent", value: g.sent, type: "size" }, { label: "Received", value: g.received, type: "size" }, { label: "Read in", value: g.from }], way: (g) => ({ folder: g.folder, name: g.name, t: g.last || g.first }), ...more });
  // The tool that shows an event best.
  const toolOf = (e) => (isCommand(e) ? "commands" : SIGNED.has(e.kind) ? "signins" : DRIVES.has(e.kind) ? "drives" : e.src === "tasks" || e.kind === "service" || e.kind === "autostart" ? "starts" : isOpened(e) ? "opened" : e.kind === "network-use" ? "network" : e.src === "browser" ? "browser" : e.src === "tools" ? "remote" : e.src === "weblog" ? "web" : e.src === "logs" ? "logs" : "");
  const factOf = (g, label) => { const f = g.facts.find((x) => x.label === label); return f ? f.value : ""; };

  const SIGNED = new Set(["logon", "logon-failed", "logoff", "rdp-in", "rdp-out", "server-access", "account", "group", "explicit-logon"]);
  const DRIVES = new Set(["usb", "share", "device", "volume", "mounted"]);
  // The tools, in the order they are shown. ``rows`` counts without building the table; ``made`` is what a collection
  // needs for it; ``kinds`` are the collected files behind it, which can each be opened.
  const TOOLKIT = [
    { id: "prefetch", group: "What ran", name: "Prefetch", what: "Every program with a Prefetch file: how often it ran, its last eight runs, and what it loaded.", unit: "programs", learn: "prefetch", made: "Prefetch folder", kinds: ["prefetch"],
      n: () => E.prefetch.length, table: () => ({ rows: E.prefetch, sort: "t", time: (p) => p.runs[0] || 0, text: (p) => p.exe + "\n" + p.path,
        cols: [["t", "Last run", "time", (p) => p.runs[0] || 0], ["name", "Program", "text", (p) => p.exe], ["count", "Runs", "number", (p) => p.count], ["first", "Earliest run kept", "time", (p) => p.runs[p.runs.length - 1] || 0], ["folder", "Ran from", "path", (p) => p.path], ["outside", "Loaded from elsewhere", "number", (p) => p.outside.length + p.more]],
        facets: [["place", "Ran from", (p) => placeName(p.path)], ["runs", "Runs", (p) => (p.count === 1 ? "Once" : p.count < 10 ? "2 to 9 times" : "10 or more times")]],
        more: (p) => [{ label: "All runs kept", value: p.runs.map(stampOf).join("\n") }, { label: "Loaded from outside Windows and Program Files", value: p.outside.join("\n") }, { label: "Prefetch file", value: p.file }],
        way: (p) => ({ folder: p.path.slice(0, Math.max(0, p.path.lastIndexOf("\\"))), name: p.exe, t: p.runs[0] || 0, open: p.source }) }) },
    { id: "amcache", group: "What ran", name: "Amcache", what: "Programs Windows has seen on this machine, with the SHA-1 hash of each and, where it was kept, the maker and version.", unit: "programs", learn: "amcache", made: "Amcache.hve", from: /amcache\.hve$/i, kinds: ["registry"],
      n: () => count(E.more.programs, (g) => g.by === "amcache"), table: () => programTable((g) => g.by === "amcache", [["first", "Recorded", "time", (g) => g.first || g.last], programCells.name, ["maker", "Maker", "text", (g) => factOf(g, "Publisher") || factOf(g, "Company") || factOf(g, "Maker")], ["sha1", "SHA-1", "code", (g) => factOf(g, "SHA-1")], programCells.folder],
        [["place", "Folder", (g) => placeName(g.folder + "\\")], ["maker", "Maker", (g) => factOf(g, "Publisher") || factOf(g, "Company") || factOf(g, "Maker")]]) },
    { id: "remembered", group: "What ran", name: "Programs Windows remembers", what: "UserAssist, BAM and ShimCache in the registry, Windows 11's list of programs started from the desktop, and Defender's own log.", unit: "records", learn: "userassist", made: "registry hives", kinds: ["registry"],
      n: () => count(E.more.programs, isRemembered), table: () => programTable(isRemembered, [programCells.last, programCells.name, programCells.by, programCells.who, programCells.count, programCells.folder],
        [["by", "Record", (g) => byName(g)], ["who", "Account", (g) => g.who], ["place", "Folder", (g) => placeName(g.folder + "\\")]]) },
    { id: "commands", group: "What ran", name: "PowerShell and commands", what: "Scripts and commands from the PowerShell and process logs. Encoded ones are shown decoded.", unit: "commands", learn: "powershell", made: "event logs", kinds: ["history"],
      n: () => count(E.more.events, isCommand), table: () => eventTable(isCommand, [eventCells.t, eventCells.what, eventCells.command, eventCells.who], [["worth", "Worth reading", (e) => (worth(e) ? "Worth reading" : "Ordinary")], eventFacets.what, eventFacets.who]) },
    { id: "journal", group: "What changed", name: "Change journal", what: "Every file made, renamed, changed or deleted over the last days or weeks. It still names files that are gone.", unit: "changes", learn: "journal", made: "change journal ($J)",
      n: () => (E.journal ? E.journal.kept - E.journal.dropped : 0), view: journalView },
    { id: "bin", group: "What changed", name: "Recycle Bin", what: "What was deleted from the desktop, when, and where it had been.", unit: "files", learn: "bin", made: "Recycle Bin records ($I files)", kinds: ["bin"],
      n: () => E.bin.length, table: () => ({ rows: E.bin, sort: "t", time: (r) => r.at, text: (r) => r.path, cols: [["t", "Deleted", "time", (r) => r.at], ["path", "It was", "path", (r) => r.path], ["size", "Size", "size", (r) => r.size], ["who", "Account", "text", (r) => E.more.accounts.get(r.sid.toUpperCase()) || r.sid]],
        facets: [["type", "Type", (r) => typeOf(r.path)], ["who", "Account", (r) => E.more.accounts.get(r.sid.toUpperCase()) || r.sid]], more: (r) => [{ label: "Record", value: r.file }, { label: "The file itself, if it is still there", value: r.file.replace(/^\$I/i, "$R") }],
        way: (r) => { const p = cleanPath(r.path.replace(/^[a-z]:/i, "")), cut = p.lastIndexOf("\\"); return { t: r.at, folder: p.slice(0, Math.max(0, cut)), name: p.slice(cut + 1) }; } }) },
    { id: "signins", group: "Who was here", name: "Sign-ins and accounts", what: "Who signed in, from where, who failed to, and accounts that were made or changed.", unit: "events", learn: "logon", made: "Security event log",
      n: () => count(E.more.events, (e) => SIGNED.has(e.kind)), table: () => eventTable((e) => SIGNED.has(e.kind), [eventCells.t, eventCells.what, eventCells.who, eventCells.host, eventCells.detail], [eventFacets.what, eventFacets.who, ["host", "Other end", (e) => e.host || addressOf(e.detail)], eventFacets.from]) },
    { id: "logs", group: "Who was here", name: "Event logs", what: "The records Trawl keeps from the event logs. Any log can also be opened whole from its list of files.", unit: "events", learn: "logs", made: "event logs", kinds: ["logs"],
      n: () => count(E.more.events, (e) => e.src === "logs" || isNoted(e)), table: () => eventTable((e) => e.src === "logs" || isNoted(e), [eventCells.t, eventCells.what, eventCells.file, eventCells.who, eventCells.detail], [["log", "Log", (e) => e.from.split(", ")[0].replace(/\.evtx$/i, "").replace(/%4/g, "/")], eventFacets.what, eventFacets.who]) },
    { id: "remote", group: "Who was here", name: "Remote control tools", what: "Sessions, tunnels and file transfers from the logs of AnyDesk, TeamViewer and some 20 other tools, and where copying tools were set up to send to.", unit: "records", learn: "remote-tools", made: "log from a remote control or copying tool", kinds: ["tools"],
      n: () => count(E.more.events, isRemote), table: () => eventTable(isRemote, [eventCells.t, eventCells.what, eventCells.host, eventCells.who, eventCells.detail], [eventFacets.what, eventFacets.from]) },
    { id: "browser", group: "In and out", name: "Browser history", what: "Pages visited, files downloaded and words searched for, in every browser that was collected.", unit: "records", learn: "browser", made: "browser history file", kinds: ["browser"],
      n: () => count(E.more.events, (e) => e.src === "browser"), table: () => eventTable((e) => e.src === "browser", [eventCells.t, eventCells.what, ["page", "Page, file or search", "text", (e) => (e.name ? e.name + ". " : "") + e.detail], ["host", "Site", "text", (e) => e.host], eventCells.who, ["browser", "Browser", "text", (e) => e.browser]],
        [["kind", "Kind", (e) => e.what], ["browser", "Browser", (e) => e.browser], ["who", "Account", (e) => e.who], ["profile", "Profile", (e) => e.profile], ["host", "Site", (e) => e.host]]) },
    { id: "network", group: "In and out", name: "Data sent by each program", what: "How much each program sent and received over the last month or two, from SRUM.", unit: "programs", learn: "srum", made: "SRUDB.dat", kinds: ["srum"],
      n: () => sentBy().length, table: () => ({ rows: sentBy(), sort: "sent", time: (g) => g.last, text: (g) => g.name + "\n" + g.folder + "\n" + g.who, cols: [["sent", "Sent", "size", (g) => g.sent], ["received", "Received", "size", (g) => g.received], ["name", "Program", "text", (g) => g.name], ["who", "Account", "text", (g) => g.who], ["hours", "Hours", "number", (g) => g.n], ["last", "Last time", "time", (g) => g.last], ["folder", "Folder", "path", (g) => g.folder]],
        facets: [["who", "Account", (g) => g.who], ["place", "Folder", (g) => placeName(g.folder + "\\")]], more: (g) => [{ label: "First time", value: g.first, type: "time" }, { label: "Most in one record", value: `${sizeText(g.most)} sent, ${stampOf(g.mostAt)} UTC` }], way: (g) => ({ folder: g.folder, name: g.name, t: g.mostAt }) }) },
    { id: "drives", group: "In and out", name: "USB drives and shares", what: "Drives that were plugged in and shared folders that were used.", unit: "records", learn: "usb", made: "registry hives",
      n: () => count(E.more.events, (e) => DRIVES.has(e.kind)), table: () => eventTable((e) => DRIVES.has(e.kind), [eventCells.t, eventCells.what, eventCells.detail, eventCells.who, ["src", "Record", "text", (e) => SAID_BY[e.src]]], [eventFacets.what, ["src", "Record", (e) => SAID_BY[e.src]]]) },
    { id: "opened", group: "In and out", name: "Files and folders opened", what: "From shortcuts, jump lists and the folders File Explorer remembers, on any drive.", unit: "records", learn: "links", made: "shortcuts, jump lists or registry hives", kinds: ["links"],
      n: () => count(E.more.events, isOpened), table: () => eventTable(isOpened, [eventCells.t, eventCells.what, eventCells.file, eventCells.who, eventCells.detail], [["where", "Where it was", (e) => (/removable|USB/i.test(e.detail) ? "Removable drive" : e.folder.startsWith("\\\\") || /network/i.test(e.detail) ? "Network share" : "This machine")], eventFacets.what, eventFacets.who, ["type", "Type", (e) => typeOf(e.name)]]) },
    { id: "web", group: "In and out", name: "Web server logs", what: "Requests worth reading from the logs of IIS, Apache, nginx or Tomcat. Each log can be opened whole.", unit: "records", learn: "weblog", made: "web server log", kinds: ["weblog"],
      n: () => count(E.more.events, (e) => e.src === "weblog"), table: () => eventTable((e) => e.src === "weblog", [eventCells.t, eventCells.what, ["page", "Page", "path", (e) => e.page], ["host", "From", "text", (e) => e.host], ["times", "Requests", "number", (e) => e.times], eventCells.detail], [["kind", "Kind", (e) => WEB_SIGNS[e.kind] || e.what], ["host", "From", (e) => e.host], ["level", "Weight", (e) => ({ high: "Look at first", medium: "Worth a look" })[e.level] || "Usual on the internet"]],
        { text: (e) => [e.what, e.page, e.host, e.who, e.detail].join("\n"), way: (e) => ({ t: e.t, mark: e.level === "high" ? "Look at this first" : e.level === "medium" ? "Worth a look" : "", ...(E.byPath.has(e.path) && opens(E.byPath.get(e.path)) ? { open: e.path } : {}) }) }) },
    { id: "starts", group: "Set to start", name: "Starts by itself", what: "Services, sign-in programs, start-up shortcuts and scheduled tasks, in one list.", unit: "entries", learn: "autostart", made: "registry hives or scheduled tasks", kinds: ["tasks"],
      n: () => startRows().length, table: () => ({ rows: startRows(), sort: "t", time: (r) => r.t, text: (r) => [r.kind, r.name, r.command, r.path, r.who, r.detail].join("\n"), cols: [["t", "Set up or changed", "time", (r) => r.t], ["kind", "Kind", "text", (r) => r.kind], ["name", "Name", "text", (r) => r.name], ["command", "Runs", "code", (r) => r.command || r.path], ["who", "As", "text", (r) => r.who]],
        facets: [["kind", "Kind", (r) => r.kind], ["place", "Runs from", (r) => placeName(r.path)], ["odd", "Worth a look", (r) => (r.odd ? "A script, or an unusual folder" : "Usual")]], more: (r) => [{ label: "Program", value: r.path }, { label: "More", value: r.detail }, { label: "Read in", value: r.from }],
        way: (r) => { const cut = r.path.lastIndexOf("\\"); return { t: r.t, folder: r.path.slice(0, Math.max(0, cut)), name: r.path.slice(cut + 1), mark: r.odd ? "It runs a script, or a program from an unusual folder" : "", ...(E.byPath.has(r.open) ? { open: r.open } : {}) }; } }) },
    { id: "lists", group: "What people did", name: "Typed, searched and recent", what: "Lists Windows keeps for each account: the Run box, typed paths, recent files and typed commands.", unit: "lines", learn: "mru", made: "registry hives or PowerShell history", kinds: ["history"],
      n: () => E.more.lists.reduce((n, l) => n + l.rows.length, 0), table: () => ({ rows: E.more.lists.flatMap((l) => l.rows.map((r, i) => ({ l, r, i }))), sort: "t", time: (x) => x.l.t, text: (x) => x.l.title + "\n" + x.r.text + "\n" + x.l.who, cols: [["t", "List last changed", "time", (x) => x.l.t], ["list", "List", "text", (x) => x.l.title], ["text", "Entry", "code", (x) => x.r.text], ["who", "Account", "text", (x) => x.l.who], ["note", "Why it is marked", "text", (x) => x.r.note]],
        facets: [["list", "List", (x) => x.l.title], ["who", "Account", (x) => x.l.who], ["worth", "Worth reading", (x) => (x.r.note ? "Marked" : "Not marked")]], more: (x) => [{ label: "Place in the list, newest first", value: x.i + 1 }, { label: "Read in", value: x.l.from }], way: (x) => ({ mark: x.r.note || "" }) }) },
    { id: "machine", group: "The machine", name: "About this machine", what: "Name, Windows version, time zone, networks and accounts, from the registry.", unit: "facts", learn: "registry", made: "registry hives", kinds: ["registry"],
      n: () => E.more.machine.length, table: () => ({ rows: E.more.machine.map((m, i) => ({ ...m, i })), sort: "i", desc: false, text: (m) => m.label + "\n" + m.value, cols: [["i", "", "number", (m) => m.i + 1], ["label", "What", "text", (m) => m.label], ["value", "Value", "text", (m) => m.value], ["from", "Read in", "text", (m) => m.from]], facets: [["label", "What", (m) => m.label]] }) },
    { id: "live", group: "The machine", name: "Running when collected", what: "Programs, connections, services and more as they were at the moment of collection. Open a table to read it.", unit: "tables", learn: "collection", made: "Live folder, which Trawl's own collector writes", kinds: ["live"],
      n: () => E.sources.filter((s) => s.kind === "live").length, table: () => fileTable((s) => s.kind === "live") },
    { id: "collected", group: "The machine", name: "Every file collected", what: "All the files in the collection. Most open here: registry hives, logs, databases, settings and text.", unit: "files", learn: "collection", made: "collection",
      n: () => E.sources.length, table: () => fileTable(() => true) },
  ];
  const WEB_SIGNS = { "web-shell": "Web shell", "web-attack": "Attack", "web-scan": "Scan", "web-login": "Password guessing", "web-big": "Large amount sent", "web-new-page": "New script page" };
  const count = (list, test) => { let n = 0; for (const x of list) if (test(x)) n++; return n; };
  const isRemembered = (g) => (g.src === "registry" && g.by !== "amcache") || g.src === "tools";
  // What the text logs say of the machine itself, not of a remote tool.
  const isNoted = (e) => e.src === "tools" && (e.kind === "crash" || e.kind.startsWith("defender")), isRemote = (e) => e.src === "tools" && !isNoted(e) && e.kind !== "usb" && e.kind !== "powershell";
  const isCommand = (e) => e.kind === "powershell" || e.kind === "process";
  const isOpened = (e) => (e.src === "links" && e.kind !== "task") || e.kind === "browsed" || e.kind === "opened";
  const typeOf = (name) => { const m = /\.([a-z0-9]{1,8})$/i.exec(name || ""); return m ? "." + m[1].toLowerCase() : "No ending"; };
  // The kind of place a program was in, for filtering.
  const PLACES = [[/^(?:windows\\(?:temp|tasks)|temp|users\\[^\\]+\\appdata\\local\\temp)\\/i, "A temporary folder"], [/^windows\\/i, "Windows"], [/^program files(?: \(x86\))?\\/i, "Program Files"], [/^users\\public\\/i, "Public folder"], [/^users\\[^\\]+\\downloads\\/i, "Downloads"],
    [/^users\\[^\\]+\\(?:desktop|documents)\\/i, "Desktop or Documents"], [/^users\\[^\\]+\\appdata\\/i, "A user's program data"], [/^users\\/i, "Elsewhere in a user's folder"], [/^programdata\\/i, "ProgramData"], [/^\\\\/, "Another machine"]];
  const placeName = (path) => { if (!path || path === "\\") return "Not recorded"; const p = PLACES.find(([rx]) => rx.test(path)); return p ? p[1] : "Somewhere else"; };

  // What each program sent, added up from SRUM's hours.
  function sentBy() {
    if (E.sent) return E.sent;
    const by = new Map();
    for (const e of E.more.events) {
      if (e.kind !== "network-use") continue;
      const key = (e.folder + "\\" + e.name + "|" + e.who).toLowerCase();
      let g = by.get(key);
      if (!g) by.set(key, g = { name: e.name || "(not named)", folder: e.folder, who: e.who, sent: 0, received: 0, n: 0, first: e.t, last: e.t, most: -1, mostAt: e.t });
      g.sent += e.sent; g.received += e.received; g.n++; g.last = e.t;
      if (e.sent > g.most) { g.most = e.sent; g.mostAt = e.t; }
    }
    return (E.sent = [...by.values()]);
  }
  // Everything set to start by itself: from the registry, the Startup folders and the task files.
  function startRows() {
    if (E.starts) return E.starts;
    const out = [];
    for (const e of E.more.events) {
      const kind = e.kind === "autostart" ? "Starts at sign-in" : e.kind === "service" ? (/driver/i.test(e.what) ? "Driver" : "Service") : e.kind === "shortcut" && /\\startup(?:$|,|\\)/i.test(e.from) ? "Startup folder" : "";
      if (kind) out.push({ t: e.t, kind, name: (/^Named "([^"]*)"/.exec(e.detail) || /^([^:.;]{1,80}):/.exec(e.detail) || ["", e.name])[1], command: e.command, path: whole(e.folder, e.name), who: e.who, detail: e.detail, from: e.from, odd: kind === "Service" || kind === "Driver" ? oddService(e) : odd(e), open: "" });
    }
    for (const x of E.tasks.values()) out.push({ t: x.t, kind: "Scheduled task", name: x.task, command: x.command, path: whole(x.folder, x.name), who: x.runsAs || x.who, detail: x.detail, from: x.from, odd: !x.handler && odd(x), open: x.path });
    return (E.starts = out);
  }
  // The files of the collection, each of which can be opened.
  const KIND_NAMES = { index: "File list ($MFT)", journal: "Change journal", prefetch: "Prefetch", bin: "Recycle Bin", registry: "Registry", srum: "SRUM", ual: "User Access Logging", logs: "Event log", links: "Shortcut or jump list", tasks: "Scheduled task", history: "PowerShell history", browser: "Browser history", tools: "Tool log or settings", weblog: "Web server log", live: "Running when collected", other: "Other" };
  const fileTable = (wanted) => ({ rows: E.sources.filter(wanted), sort: "path", desc: false, text: (s) => s.path, cols: [["name", "File", "text", (s) => s.name], ["kind", "Kind", "text", (s) => KIND_NAMES[s.kind] || s.kind], ["size", "Size", "size", (s) => s.size], ["path", "Where it was", "path", (s) => whole(s.folder, s.name)]],
    facets: [["kind", "Kind", (s) => s.kind, (k) => KIND_NAMES[k] || k], ["type", "Type", (s) => typeOf(s.name)]], more: (s) => [{ label: "In the collection", value: s.path }], way: (s) => ({ folder: s.folder, name: s.name, ...(opens(s) ? { open: s.path } : {}) }) });

  // The journal, newest first. It can hold millions of records, so only the page asked for becomes rows.
  function journalView(ask) {
    const j = E.journal, q = (ask.q || "").toLowerCase(), from = ask.from || 0, to = ask.to || Infinity, offset = Math.max(0, ask.offset || 0), limit = Math.min(2000, Math.max(1, ask.limit || 200)), desc = ask.sort ? !!ask.desc : true;
    const wantWhat = new Set((ask.filters && ask.filters.what) || []), wantType = new Set((ask.filters && ask.filters.type) || []), whats = new Map(), types = new Map(), rows = [], times = [];
    let total = 0;
    const blocks = desc ? [...j.blocks].reverse() : j.blocks;
    for (const c of blocks) {
      for (let k = 0; k < c.n; k++) {
        const i = desc ? c.n - 1 - k : k, t = c.t[i];
        if (!q && !wantWhat.size && !wantType.size) times.push(t);
        else if (t < from || t > to) { // only the strip needs it
          const name = journalName(c, i), what = c.what[i];
          if ((!q || name.toLowerCase().includes(q)) && (!wantWhat.size || wantWhat.has(sayWhat(what))) && (!wantType.size || wantType.has(what & FOLDER ? "Folder" : typeOf(name)))) times.push(t);
        }
        if (t < from || t > to) continue;
        const what = c.what[i], name = journalName(c, i);
        if (q && !name.toLowerCase().includes(q)) continue;
        const said = sayWhat(what), type = what & FOLDER ? "Folder" : typeOf(name), okWhat = !wantWhat.size || wantWhat.has(said), okType = !wantType.size || wantType.has(type);
        if (okType) whats.set(said, (whats.get(said) || 0) + 1);
        if (okWhat) types.set(type, (types.get(type) || 0) + 1);
        if (!okWhat || !okType) continue;
        if (q || wantWhat.size || wantType.size) times.push(t);
        if (total >= offset && rows.length < limit) {
          dirOf(c.parent[i], c.pseq[i]);
          rows.push({ cells: [t, said, name, D.known ? D.path || "The top of the drive" : "Not known"], more: [{ label: "File record", value: c.entry[i] === 4294967295 ? "" : c.entry[i] + "-" + c.seq[i] }, { label: "Its folder's record", value: c.parent[i] + "-" + c.pseq[i] }].filter((m) => m.value), folder: D.known ? D.path : "", name, t });
        }
        total++;
      }
    }
    const options = (map) => [...map].sort((a, b) => b[1] - a[1]).slice(0, MOST_OPTIONS).map(([v, n]) => ({ value: v, label: v, n }));
    return { title: "Change journal", when: spread(times), columns: [{ id: "t", label: "When", type: "time" }, { id: "what", label: "What happened", type: "text", fixed: true }, { id: "name", label: "Name", type: "text", fixed: true }, { id: "folder", label: "Folder", type: "path", fixed: true }], sort: "t", desc, rows, total,
      filters: [{ id: "what", label: "What happened", options: options(whats) }, { id: "type", label: "Type", options: options(types) }], notes: j.dropped ? [`The oldest ${j.dropped.toLocaleString("en-GB")} changes are counted but not held, so they are not in this list.`] : [] };
  }

  const BOARD = 42; // days on the Toolkit's first page
  // How many records each tool has on each day, all on the same days, ending on the newest one there is.
  function board() {
    if (E.board) return E.board;
    const times = new Map(TOOLKIT.filter((t) => t.n()).map((t) => {
      if (t.view) { const out = []; for (const c of E.journal.blocks) for (let i = 0; i < c.n; i++) out.push(c.t[i]); return [t.id, out]; }
      const table = t.table();
      return [t.id, table.time ? table.rows.map(table.time).filter((x) => x > 0) : []];
    }));
    // A clock that ran ahead must not push the rest off the page, so a day counts as the last only where the journal,
    // the logs or the runs reach it.
    let last = 0;
    for (const id of ["journal", "prefetch", "logs", "browser", "remembered", "network"]) for (const t of times.get(id) || []) if (t > last && t < Date.now() / 1000 + 86400) last = t;
    if (!last) for (const list of times.values()) for (const t of list) if (t > last) last = t;
    const from = last ? (Math.floor(last / 86400) - BOARD + 1) * 86400 : 0;
    const days = new Map([...times].map(([id, list]) => {
      const n = new Array(BOARD).fill(0);
      let before = 0, after = 0, newest = 0;
      for (const t of list) { const d = Math.floor((t - from) / 86400); if (d < 0) before++; else if (d >= BOARD) after++; else n[d]++; if (t > newest) newest = t; }
      return [id, { n, before, after, newest }];
    }));
    return (E.board = { from, days });
  }
  function toolkit() {
    const shown = ({ id, group, name, what, unit, learn, made }) => ({ id, group, name, what, unit, learn, made });
    // The kinds of file each tool draws on. When some were read, an empty tool means there were none, not that they are missing.
    const FROM = { signins: "logs", remembered: "registry", commands: "logs", amcache: "registry", logs: "logs", remote: "tools", browser: "browser", network: "srum", drives: "registry tools logs", opened: "links registry", web: "weblog", starts: "registry tasks", lists: "registry history", machine: "registry", bin: "bin" };
    const why = (t) => (t.id === "bin" && drive.bin && !drive.bin.n ? "The Recycle Bin was empty." : t.id === "web" && drive.weblog && !drive.weblog.n ? "There are none on this drive." : (FROM[t.id] || "").split(" ").some((k) => k && (E.kinds.get(k) || {}).read) && (t.id !== "amcache" || E.sources.some((s) => t.from.test(s.name))) ? "Looked, and there were none." : "");
    if (!E) return { ready: false, tools: TOOLKIT.map((t) => ({ ...shown(t), n: 0, files: [] })) };
    const used = new Set(E.more.files.filter((f) => f.events || f.records).map((f) => f.path)), drive = onDrive() || {}; // the files with something in them first
    const { from, days } = board();
    return { ready: true, days: from ? { from, step: 86400, n: BOARD } : null, tools: TOOLKIT.map((t) => {
      const files = E.sources.filter((s) => (t.kinds || []).includes(s.kind) && (!t.from || t.from.test(s.name)) && opens(s));
      return { ...shown(t), n: t.n(), days: days.get(t.id) || null, why: t.n() ? "" : why(t), files: files.sort((a, b) => used.has(b.path) - used.has(a.path)).slice(0, 500).map((s) => ({ path: s.path, name: s.name, folder: s.folder, size: s.size })) };
    }) };
  }
  function tool({ tool: id, ...ask }) { // not ``id``: each question to the worker has a number of that name
    const t = TOOLKIT.find((x) => x.id === id);
    if (!t) throw new ListingError("There is no such tool.");
    if (!E) return { title: t.name, columns: [], rows: [], total: 0, filters: [], notes: ["This is a file list by itself. Open a collection to use this tool."] };
    return { ...(t.view ? (t.n() ? t.view(ask) : { columns: [], rows: [], total: 0, filters: [] }) : tableView(t.table(), ask)), title: t.name };
  }

  // ---- opening one file
  // Files that hold passwords or keys are never opened, whichever collector brought them.
  const SECRET = /^(?:g?shadow-?|master\.passwd|[._]netrc|\.pgpass|pgpass\.conf|\.?htpasswd|rsyncd\.secrets|chap-secrets|pap-secrets|wp-config[^\\]*\.php|\.my\.cnf|security|ntds\.dit|login data(?: for account)?|cookies(?:\.sqlite)?|web data|key[34]\.db|logins\.json|local state|cert9\.db|id_(?:rsa|dsa|ecdsa|ed25519)|credentials|credhist)$|\.(?:ppk|pfx|p12|kdbx|psafe3|keytab|vcrd|vpol)$/i;
  const opens = (s) => !SECRET.test(s.name) && !/(?:^|\\)microsoft\\(?:protect|credentials|vault|crypto)(?:\\|$)/i.test(s.folder) && s.kind !== "index" && s.kind !== "journal" && s.size > 0 && s.size <= MOST_WHOLE;
  // A Prefetch file by itself: everything the program loaded in its first seconds.
  function lookPrefetch(bytes, name) {
    const pf = readPrefetch(bytes, name, true);
    if (!pf) return null;
    const rows = pf.names.map((path, i) => ({ path, i }));
    return { view: (ask) => ({ ...tableView({ rows, sort: "i", desc: false, text: (r) => r.path, cols: [["i", "Order", "number", (r) => r.i + 1], ["name", "File", "text", (r) => r.path.slice(r.path.lastIndexOf("\\") + 1)], ["path", "Loaded from", "path", (r) => r.path]],
      facets: [["place", "Loaded from", (r) => placeName(r.path)], ["type", "Type", (r) => typeOf(r.path)]], way: (r) => { const cut = r.path.lastIndexOf("\\"); return { folder: r.path.slice(0, Math.max(0, cut)), name: r.path.slice(cut + 1) }; } }, ask), title: "Prefetch: " + pf.exe,
      notes: [`${pf.exe} ran ${pf.count.toLocaleString("en-GB")} ${pf.count === 1 ? "time" : "times"}. The runs it keeps, newest first (UTC): ${pf.runs.map(stampOf).join(", ") || "none"}.`, "Below is every file it opened in about its first ten seconds. Look for a file in a user or temporary folder, or a document it was given."] }) };
  }
  function lookBin(bytes, name) {
    const r = readBin(bytes, name, "");
    return r && { view: () => ({ title: "Recycle Bin record", columns: [{ id: "k", label: "What", type: "text" }, { id: "v", label: "Value", type: "text" }], rows: [["It was", r.path], ["Deleted", stampOf(r.at) + " UTC"], ["Size", sizeText(r.size)], ["The file itself, if it is still there", name.replace(/^\$I/i, "$R")]].map((cells) => ({ cells })), total: 4, filters: [], notes: [] }) };
  }
  async function look({ path, ...ask }) {
    const s = E && E.byPath.get(path);
    if (!s) throw new ListingError("That file is not in this collection.");
    const said = (text) => ({ path, kind: s.kind, title: s.name, columns: [], rows: [], total: 0, filters: [], notes: [text] });
    if (SECRET.test(s.name) || !opens(s)) return said(s.kind === "index" ? "The file list is what Triage shows." : s.kind === "journal" ? "The change journal has a tool of its own." : !s.size ? "This file is empty." : s.size > MOST_WHOLE ? "This file is too large to open in the browser." : "Trawl does not open this file: it is one that holds passwords or keys.");
    let open = E.open.find((x) => x.path === path);
    if (!open) {
      const bytes = await wholeOf(s, MOST_WHOLE, () => {}), where = await whereOf(s);
      let session = s.kind === "prefetch" ? lookPrefetch(bytes, s.name) : s.kind === "bin" ? lookBin(bytes, s.name) : null;
      const order = [READER_OF[s.kind], ...(/\.evtx$/i.test(s.name) ? ["evtx"] : bytes.length > 4 && u32(bytes, 0) === 0x66676572 ? ["registry"] : []), "text"];
      for (const id of new Set(order)) {
        const reader = READERS[id];
        if (session || !reader || !reader.look) continue;
        session = await reader.look(bytes, where);
      }
      if (!session) return said("Trawl cannot show what is inside this kind of file.");
      open = { path, session };
      E.open.unshift(open);
      E.open.length = Math.min(E.open.length, 2);
    } else if (E.open[0] !== open) E.open.reverse();
    const view = await open.session.view({ at: "", q: "", filters: {}, sort: "", desc: true, offset: 0, limit: 200, ...ask });
    return { ...view, path, kind: s.kind };
  }

  // ---------------------------------------------------------------- loading

  const FORMATS = { raw: "Raw NTFS $MFT", mft: "MFTECmd $MFT CSV", chainsaw: "Chainsaw $MFT CSV", csv: "CSV file list", json: "JSON export", dir: "dir /s output",
    body: "Bodyfile", text: "Text list of paths", pack: "Trawl offline copy", collection: "Files in the collection" };

  // The listing itself: a $MFT, or one of the other ways of listing files. Returns which it was.
  async function readListing(s, includeDeleted, onRead) {
    const next = await openSource(s, onRead);
    const headParts = [];
    let headLen = 0, chunk;
    while (headLen < 262144 && (chunk = await next())) { headParts.push(chunk); headLen += chunk.length; }
    const head = join(headParts, headLen);
    if (isMft(head)) {
      await readRawMft(head, next, includeDeleted);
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

  // ``given`` is what was dropped: one listing, or the files of a collection, loose or in a zip.
  async function load(given, includeDeleted) {
    L = newListing();
    E = null;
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
    // One file that is not evidence is a listing, as before. Anything more is a collection.
    const plain = sources.length === 1 && !willRead(sources[0]);
    let index = plain ? sources[0] : null;
    if (!plain) {
      E = newEvidence();
      E.sources = sources;
      for (const s of sources) { E.byPath.set(s.path, s); E.byPlace.set((s.folder + "\\" + s.name).toLowerCase(), s); }
      L.dirs = { f: new Numbers(Int32Array, -1), seq: new Numbers(Uint16Array), lost: new Map() };
      // The file list is the largest $MFT, or failing that the one listing that came with the evidence.
      for (const s of sources) if (s.kind === "index" && (!index || s.size > index.size)) index = s;
      const lists = sources.filter((s) => s.kind === "other" && !s.tar && /\.(?:csv|tsv|txt|gz)$/i.test(s.name));
      // Trawl's own collector script has no $MFT: its file list is Live\files.csv, beside other tables.
      const own = lists.find((s) => /^live$/i.test(s.folder) && s.name.toLowerCase() === "files.csv");
      if (!index) index = own || (lists.length === 1 ? lists[0] : null);
    }
    const reading = sources.filter((s) => s === index || (!plain && s.kind !== "index" && willRead(s)));
    const total = reading.reduce((n, s) => n + s.packed, 0);
    let read = 0, posted = 0, what = "";
    const onRead = (n) => {
      read += n;
      if (performance.now() - posted < 150) return;
      posted = performance.now();
      self.postMessage({ type: "progress", fraction: soFar + (1 - soFar) * (total ? Math.min(1, read / total) : 1), files: L.names.length, what });
    };
    // Several listings together are not a collection: there is nothing to read beside them.
    if (!index && sources.every((s) => s.kind === "other" && !s.tar)) throw new ListingError(`These ${sources.length.toLocaleString("en-GB")} files have no $MFT, change journal, Prefetch files or Recycle Bin records among them. Open one listing at a time, or a collection.`);
    let format = "collection";
    if (index) format = await readListing(index, includeDeleted, onRead);
    else {
      for (const s of sources) addFile(s.folder, s.name, s.size, s.when, "", null);
      L.warnings.push("There is no $MFT in this collection, so the file list is only the files that were collected.");
    }
    if (E) {
      E.index = index ? format : "";
      await readEvidence(sources.filter((s) => s !== index), onRead, (text) => { what = text; posted = 0; onRead(0); }, index && index.kind === "index" ? index.drive : "");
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
    settle();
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
    // A finding's folder, by its new number. A deleted file's folder may have been listed after it.
    if (L.spots) {
      for (const row of L.spots.values()) {
        const f = row.f >= 0 ? row.f : L.byPath.get(row.folder);
        row.seq = f === undefined ? -1 : seqOf[f];
      }
    }
    L.hereOf = null;
    if (L.dirs) for (let i = 0; i < L.dirs.f.length; i++) if (L.dirs.f.a[i] >= 0) L.dirs.f.a[i] = seqOf[L.dirs.f.a[i]];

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
    self.postMessage({ type: "done", summary: { format: FORMATS[format], folders: n - 1, files: total, high: L.all[0], hasStatus: L.hasStatus, warnings: L.warnings, pack: from, evidence: !!E } });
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

  // The collected files behind numbers a refreshed page kept in place of their paths. The same sum as in visuals.js.
  function markOf(text) {
    let a = 0xdeadbeef, b = 0x41c6ce57;
    for (let i = 0; i < text.length; i++) { const c = text.charCodeAt(i); a = Math.imul(a ^ c, 2654435761); b = Math.imul(b ^ c, 1597334677); }
    a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909);
    b = Math.imul(b ^ (b >>> 16), 2246822507) ^ Math.imul(a ^ (a >>> 13), 3266489909);
    return 4294967296 * (2097151 & b) + (a >>> 0);
  }
  function named({ marks }) {
    const wanted = new Set(marks), found = {};
    if (E) for (const path of E.byPath.keys()) { const m = markOf(path); if (wanted.has(m)) found[m] = path; }
    return found;
  }
  // The choices made by hand, so a page that was refreshed can put them back. Folders are given by number.
  const listed = (marks) => Object.fromEntries(marks);
  function choices({ ticks, checked, relevant, aside }) {
    if (ticks) { L.ticks = new Map(ticks.filter(([seq]) => L.paths[seq] !== undefined).map(([seq, on]) => [L.paths[seq], !!on])); applyTicks(); }
    if (checked) L.checked = new Map(Object.entries(checked).map(([rule, when]) => [rule, String(when)]));
    for (const [as, given] of [["relevant", relevant], ["aside", aside]]) if (given) L[as] = new Map(Object.entries(given).map(([key, [when, why]]) => [key, [String(when), String(why)]]));
    const out = [];
    if (L.ticks.size) L.paths.forEach((path, seq) => { if (L.ticks.has(path)) out.push([seq, L.ticks.get(path)]); });
    return { custom: L.ticks.size > 0, ticks: out, checked: listed(L.checked), relevant: listed(L.relevant), aside: listed(L.aside) };
  }

  // A review is what a person did here, saved as a file to carry on from another day or on another computer: folders
  // ticked, kinds checked, findings marked, notes and the chosen dates. Folders and findings are numbers (markOf), so
  // the only words in it are the listing's name and what was typed.
  const REVIEW = "Trawl review", isTime = (x, shape) => typeof x === "string" && shape.test(x) && Number.isFinite(Date.parse(x));
  const isStamp = (x) => isTime(x, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/), isDay = (x) => isTime(x, /^\d{4}-\d\d-\d\d$/);
  const printOf = () => markOf(L.paths.length + "\n" + L.paths.join("\n"));
  function review({ name, dates = null }) {
    const made = { what: REVIEW, v: 1, saved: nowStamp(), listing: { name: String(name || ""), files: L.examined, print: printOf() },
      ticks: [...L.ticks].map(([path, on]) => [markOf(path), on]), checked: listed(L.checked), relevant: listed(L.relevant), aside: listed(L.aside), dates };
    return new Blob([JSON.stringify(made, null, 1), "\n"], { type: "application/json" });
  }
  // Put a saved review back. It could come from anywhere, so nothing in it is used that is not of the right shape.
  // One from another listing is only described, until ``sure``. What is marked here already stays, unless the file's
  // mark on the same finding is newer: two people's reviews can be put together like that.
  function restore({ text, sure = false }) {
    let r = null;
    try { r = JSON.parse(String(text).replace(/^\ufeff/, "")); } catch { /* said below */ }
    if (!r || r.what !== REVIEW) throw new ListingError("That is not a saved review. Choose a file that Save review made.");
    if (r.v !== 1) throw new ListingError("That review was saved by a newer copy of Trawl than this one. Use the newer copy to load it.");
    const pairs = (x) => (x && typeof x === "object" && !Array.isArray(x) ? Object.entries(x) : []);
    const marks = (as) => pairs(r[as]).filter(([key, v]) => /^\d{1,16}$/.test(key) && Array.isArray(v) && isStamp(v[0])).map(([key, [when, why]]) => [key, as, when, noteOf(why)]);
    const got = findings(), here = new Set(got.ready ? got.findings.map((f) => String(f.key)) : []), kinds = new Set(got.ready ? got.catalogue.rules.map((x) => x.id) : []);
    const marked = [...marks("relevant"), ...marks("aside")], fits = marked.filter(([key]) => here.has(key)).length;
    const from = r.listing && typeof r.listing === "object" ? r.listing : {};
    const same = from.print === printOf() || (marked.length > 0 && fits === marked.length);
    if (!same && !sure) return { other: true, name: String(from.name || "").slice(0, 200), files: Number(from.files) || 0, saved: isStamp(r.saved) ? r.saved : "", marks: marked.length, fits };
    for (const [key, as, when, why] of marked) {
      const now = L.relevant.get(key) || L.aside.get(key);
      if (now && now[0] > when) continue;
      L.relevant.delete(key);
      L.aside.delete(key);
      L[as].set(key, [when, why]);
    }
    let checked = 0;
    for (const [rule, when] of pairs(r.checked)) if (kinds.has(rule) && isStamp(when)) { checked++; if (!(L.checked.get(rule) > when)) L.checked.set(rule, when); }
    const ticks = new Map((Array.isArray(r.ticks) ? r.ticks : []).filter((x) => Array.isArray(x) && Number.isSafeInteger(x[0])).map(([mark, on]) => [mark, !!on]));
    let ticked = 0;
    if (ticks.size) for (const path of L.paths) { const mark = markOf(path); if (ticks.has(mark)) { L.ticks.set(path, ticks.get(mark)); ticked++; } }
    if (ticked) applyTicks();
    const day = (x) => (isDay(x) ? x : ""), d = r.dates && typeof r.dates === "object" ? { from: day(r.dates.from), to: day(r.dates.to) } : null;
    const fit = (as) => marked.filter(([key, is]) => is === as && here.has(key)).length;
    return { relevant: fit("relevant"), aside: fit("aside"), checked, ticked, missing: marked.length - fits, custom: L.ticks.size > 0, dates: d && (d.from || d.to) && !(d.from && d.to && d.from > d.to) ? d : null };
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

  // ---------------------------------------------------------------- Investigate

  // Why a finding from the file list looks ordinary, or nothing. As artefacts.calm.
  function calmOf(rule, folder, files, flags) {
    const low = folder.toLowerCase(), why = A.calm.find((c) => c.rules.includes(rule) && files >= c.files && (!c.copy || flags.includes("c")) && c.rx.test(low));
    return why ? why.why : "";
  }
  // The folder that things unpacked together share: the program's own folder, as near as the path shows it.
  const packOf = (folder) => { const parts = folder.toLowerCase().replace(/^[a-z]:\\/, "").split("\\"); return parts.slice(0, parts[0] === "programdata" ? (["microsoft", "package cache"].includes(parts[1]) ? 3 : 2) : ["programs", "temp", "packages", "microsoft"].includes(parts[4]) ? 6 : 5).join("\\"); };
  function groupsOf(rule, rows) {
    if (rule.many) return [rows];
    if (!rule.pack) return rows.map((r) => [r]);
    const packs = new Map(), of = [];
    rows.forEach((r, n) => { const p = packOf(r.folder); if (!packs.has(p)) packs.set(p, []); packs.get(p).push([n, secondsOf(r.born)]); });
    for (const pack of packs.values()) {
      let group = null, last = 0;
      for (const [n, at] of pack.sort((a, b) => a[1] - b[1])) {
        if (!group || !at || at - last > R.artefacts.together) group = [];
        group.push(n); of[n] = group; last = at;
      }
    }
    for (const group of new Set(of)) group.sort((a, b) => a - b); // newest first again
    return rows.map((r, n) => (of[n].length < rule.pack ? [r] : of[n][0] === n ? of[n].map((k) => rows[k]) : null)).filter(Boolean);
  }

  // What a finding is known by when it is marked: a number, so it says nothing of the name. It has to stay the
  // same when more evidence is added. As listings._finding_key.
  const findingKey = (...parts) => markOf(parts.join("|"));

  // As artefacts.Spotter.findings and listings.findings.
  function findings() {
    if (!L.spots || !A) return { ready: false, why: "An offline copy holds the triage results only. Open the original listing to use Investigate." };
    if (!L.found) {
      const byRule = new Map(), copies = new Set(L.copies);
      for (const row of L.spots.values()) if (A.rules[row.rule].check === "copy") copies.add(rootOf(row.folder));
      // A copy of a drive is one finding, so its files are left out of the others.
      for (let row of L.spots.values()) {
        const r = A.rules[row.rule];
        if (copies.size && r.check !== "copy" && copies.has(rootOf(row.folder))) { if (r.whereRx) continue; row = { ...row, flags: row.flags + "c" }; }
        if (!byRule.has(row.rule)) byRule.set(row.rule, []);
        byRule.get(row.rule).push(row);
      }
      const order = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
      const found = [];
      for (const i of [...byRule.keys()].sort((a, b) => a - b)) {
        const rule = A.rules[i];
        const rows = byRule.get(i).map((r) => [r, r.folder.toLowerCase(), r.name.toLowerCase()])
          .sort((a, b) => order(b[0].at, a[0].at) || order(a[1], b[1]) || order(a[2], b[2]) || a[0].gone - b[0].gone).map((x) => x[0]);
        for (const group of groupsOf(rule, rows).slice(0, R.artefacts.cap)) {
          const r = group[0], dated = group.map((x) => x.at).filter((t) => t);
          const row = { id: found.length + 1, rule: rule.id, folder: r.folder, name: r.name, size: r.size, created: r.created, modified: r.modified,
            changed: r.changed, born: r.born, accessed: r.accessed, gone: r.gone, flags: r.flags, when: r.at,
            files: group.length, first: group.length > 1 && dated.length ? dated.reduce((a, b) => (b < a ? b : a)) : "", names: group.slice(1, R.artefacts.names + 1).map((x) => x.folder + "\\" + x.name), folder_seq: r.seq, calm: calmOf(rule.id, r.folder, group.length, r.flags) };
          if (E) {
            const task = rule.id === "tasks" || rule.id === "task-softwareprotection" ? E.tasks.get((r.folder + "\\" + r.name).toLowerCase().replace(/^[a-z]:\\/, "")) : null;
            if (task) {
              if (!(r.said || []).includes(task)) r.said = [task, ...(r.said || [])];
              if (rule.id === "tasks") row.calm = task.name ? (usualTask(task) ? `Its file says it runs ${task.name}, from a folder where only an administrator can put a program.` : "")
                : task.handler && /(?:^|\\)tasks\\(?:microsoft|softlanding\\s-1-5-21-[\d-]+)(?:\\|$)/i.test(r.folder) ? "It is among Windows' own tasks and runs a part of Windows by its number. The file does not name the program." : "";
            }
            attach(row, r);
          }
          row.key = findingKey(row.rule, row.folder, row.name, row.source ? "" : row.when, row.gone);
          found.push(row);
        }
      }
      // Files last changed on each day, and High and Medium files last opened on each day.
      const days = new Map(), opened = new Map();
      for (let at = 0; at < L.sorted.length; at++) {
        const i = L.sorted[at], day = L.modified.get(i).slice(0, 10);
        if (/^\d{4}-\d\d-\d\d$/.test(day)) days.set(day, (days.get(day) || 0) + 1);
        if (L.real.severity.a[i] >= 2 && L.accessed.a[i]) { // whatever the confidence bar hides
          const when = stampOf(L.accessed.a[i]).slice(0, 10);
          opened.set(when, (opened.get(when) || 0) + 1);
        }
      }
      const sorted = (map) => [...map].sort((a, b) => order(a[0], b[0]));
      const shown = ["id", "question", "title", "shows", "cannot", "next", "weight", "clock", "many", "times", "system", "expect", "learn", "tool"];
      // Findings that are events, from the records the readers read.
      const extra = E ? eventFindings(found.length + 1) : { found: [], totals: {}, rules: [] };
      for (const row of extra.found) found.push(row);
      // What was read besides the file list, and the journal's changes on each day.
      const read = (kind) => E.more.files.some((f) => f.kind === kind);
      const has = E ? { journal: !!E.journal, prefetch: E.prefetch.length > 0, bin: E.bin.length > 0, paths: L.dirs.f.length > 6 || L.dirs.lost.size > 0,
        registry: read("registry"), logs: read("logs"), srum: read("srum"), amcache: E.more.programs.some((g) => g.by === "amcache"), links: read("links"), tasks: read("tasks"), weblog: read("weblog"), live: read("live"), history: read("history"), browser: read("browser"), tools: read("tools"), ual: read("ual") } : null;
      const changes = E && E.journal ? [...E.journal.days].sort((a, b) => a[0] - b[0]).map(([day, n]) => [stampOf(day * 86400).slice(0, 10), n]) : [];
      L.found = { findings: found, days: sorted(days), opened: sorted(opened), evidence: has, changes,
        totals: { ...Object.fromEntries([...byRule].sort((a, b) => a[0] - b[0]).map(([i, rows]) => [A.rules[i].id, rows.length])), ...extra.totals },
        catalogue: { cap: R.artefacts.cap, questions: R.artefacts.questions, rules: [...R.artefacts.rules, ...extra.rules].map((r) => Object.fromEntries(shown.map((k) => [k, r[k]]))) } };
    }
    return { ready: true, format: FORMATS[L.format], utc: ["raw", "mft", "chainsaw", "body"].includes(L.format), partial: L.format === "chainsaw",
      examined: L.examined, gone: L.goneSeen, ...L.found, checked: listed(L.checked), relevant: listed(L.relevant), aside: listed(L.aside),
      unread: E && !E.journal && E.kinds.get("journal") ? ["journal"] : [] };
  }

  const nowStamp = () => new Date().toISOString().slice(0, 19) + "Z", noteOf = (text) => String(text || "").trim().slice(0, 300);
  // Mark one finding "relevant" or "aside" (not relevant), with a note or without, or take its mark off.
  function mark({ key, as, why }) {
    L.relevant.delete(String(key));
    L.aside.delete(String(key));
    if (as === "relevant" || as === "aside") L[as].set(String(key), [nowStamp(), noteOf(why)]);
    return { relevant: listed(L.relevant), aside: listed(L.aside) };
  }

  // Kept for as long as the page is open.
  function check({ rule, on }) {
    if (on) L.checked.set(rule, new Date().toISOString().slice(0, 19) + "Z"); else L.checked.delete(rule);
    return { checked: Object.fromEntries(L.checked) };
  }

  // The same guard as the Python export: Excel must not run a name as a formula.
  function csvLine(values) {
    return values.map((v) => {
      let s = String(v);
      if (typeof v === "string" && s && "=+-@\t\r".includes(s[0])) s = "'" + s;
      return /[",\r\n]/.test(s) ? '"' + s.replaceAll('"', '""') + '"' : s;
    }).join(",") + "\r\n";
  }

  function csv({ kind, filters, scope }) {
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
    } else if (kind === "timeline" || kind === "findings") {
      const got = findings();
      if (!got.ready) throw new ListingError(got.why);
      const rules = new Map([...A.rules, ...EV_RULES, LIST_RULE].map((r) => [r.id, r])), questions = new Map(R.artefacts.questions.map((q) => [q.id, q.title]));
      const strength = ["", "Collect", "Worth a look", "Look at first"];
      const where = (f) => (f.source === "journal" ? "Change journal" : f.source === "bin" ? "Recycle Bin" : f.source === "event" ? f.event.by : f.source === "record" ? [...new Set(f.said.map((x) => x.by))].join(", ") : "File list");
      const told = (x) => [x.t, x.by + ":", x.what, x.who ? "(" + x.who + ")" : "", x.detail].filter(Boolean).join(" ");
      if (kind === "findings") {
        write(["Question", "Finding", "Strength", "Checked", "Marked", "Note", "In the chosen dates", "Folder", "File", "Size (bytes)", "When", "Created", "Last changed", "Last opened", "State", "Seen in",
          "Times run", "Last runs", "In the change journal", "Other records", "Where to look", "Shows", "Cannot show", "Next"]);
        for (const f of got.findings) {
          const r = rules.get(f.rule), kept = got.relevant[f.key], away = got.aside[f.key];
          write([questions.get(r.question), r.title, strength[r.weight], got.checked[r.id] ? "Yes" : "", kept ? "Relevant" : away ? "Not relevant" : "", (kept || away || ["", ""])[1], scope ? (scope.at[f.id] === undefined ? "No" : "Yes") : "", f.folder, f.name, f.source === "journal" ? "" : f.size, f.when, f.created, f.modified, f.accessed,
            f.source === "bin" ? "In the Recycle Bin" : f.source === "record" ? "Not in the file list" : f.gone ? "Deleted" : "", where(f) + (f.log && !f.source ? ", change journal" : "") + (f.ran ? ", Prefetch" : ""),
            f.ran ? f.ran.count : "", f.ran ? f.ran.runs.join("; ") : "", f.log ? f.log.events.map(([t, what, other]) => t + " " + what + (other ? " (" + other + ")" : "")).join("; ") : "",
            f.event ? [f.event.what, f.event.who ? "(" + f.event.who + ")" : "", f.event.detail, f.event.n > 1 ? `${f.event.n} times, first ${f.first}` : ""].filter(Boolean).join(" ") : f.said ? f.said.map(told).join("; ") : "",
            f.event ? f.event.from : f.said ? [...new Set(f.said.map((x) => x.from).filter(Boolean))].slice(0, 6).join("; ") : "",
            r.shows, r.cannot, r.next]);
        }
      } else {
        // One line for each time, oldest first, in the columns Timesketch reads.
        write(["datetime", "timestamp_desc", "message", "source", "folder", "name", "finding", "strength"]);
        const zone = got.utc ? "Z" : "", iso = (stamp, z) => stamp.slice(0, 10) + "T" + (stamp.slice(11, 19) || "00:00:00") + z;
        const rest = [];
        for (const f of got.findings) {
          const r = rules.get(f.rule), path = (f.folder ? f.folder + "\\" : "") + f.name;
          if (f.source === "event") continue; // its events are written below, each on its own line
          const times = f.source === "journal" ? [[f.when, f.gone ? "Deleted" : "Last seen in the change journal"]] : f.source === "bin" ? [[f.when, "Sent to the Recycle Bin"]]
            : f.source === "record" ? [[f.when, "Last named in another record"]]
            : [[f.created, r.times[0]], [f.modified, r.times[1]], [f.accessed, "Last opened"], [f.born && f.born !== f.created ? f.born : "", "Name written here"]];
          const seen = new Set();
          for (const [stamp, words] of times) {
            const t = secondsOf(stamp);
            if (!t || seen.has(stamp)) continue;
            seen.add(stamp);
            rest.push([t, [iso(stamp, f.source ? "Z" : zone), words, r.title + ": " + path + (f.gone && !f.source ? " (deleted record)" : ""), where(f), f.folder, f.name, r.title, strength[r.weight]]]);
          }
        }
        if (E) {
          for (const pf of E.prefetch) pf.runs.forEach((t, i) => rest.push([t, [iso(stampOf(t), "Z"), "Program ran", `${pf.exe} ran${pf.path ? " from " + pf.path : ""}. Run ${pf.runs.length - i} of the last ${pf.runs.length} kept, ${pf.count} in all.`, "Prefetch",
            pf.path.slice(0, Math.max(0, pf.path.lastIndexOf("\\"))), pf.exe, "", ""]]));
          for (const rec of E.bin) rest.push([rec.at, [iso(stampOf(rec.at), "Z"), "Sent to the Recycle Bin", "Sent to the Recycle Bin: " + rec.path, "Recycle Bin", rec.path.slice(0, Math.max(0, rec.path.lastIndexOf("\\"))), rec.path.slice(rec.path.lastIndexOf("\\") + 1), "", ""]]);
        }
        if (E) {
          const single = EV_RULES.filter((r) => !r.keep);
          for (const e of E.more.events) {
            const r = single.find((x) => x.pick(e));
            rest.push([e.t, [iso(stampOf(e.t), "Z"), e.what, [e.what + (e.name ? ": " + (e.folder ? e.folder + "\\" : "") + e.name : ""), e.who ? "(" + e.who + ")" : "", e.detail, e.from ? "[" + e.from + "]" : ""].filter(Boolean).join(" "),
              SAID_BY[e.src], e.folder, e.name, r ? r.title : "", r ? strength[r.weight] : ""]]);
          }
        }
        rest.sort((a, b) => a[0] - b[0]);
        let k = 0;
        if (E) journalRows(0, Infinity, "", Infinity, (t, what, name, other, folder, known) => {
          while (k < rest.length && rest[k][0] <= t) write(rest[k++][1]);
          const words = sayWhat(what);
          write([iso(stampOf(t), "Z"), words, words + (what & FOLDER ? " folder" : "") + ": " + (known ? (folder ? folder + "\\" : "") : "(folder not known)\\") + name + (other ? ", was " + other : ""), "Change journal", known ? folder : "", name, "", ""]);
        });
        while (k < rest.length) write(rest[k++][1]);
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

  // ---------------------------------------------------------------- the case report
  // One page of HTML to keep or print: what was read, the machine, and every finding by question with what
  // it shows, what it cannot show and what to do next. Nothing in it runs, and every name is escaped, because
  // a file name is whatever somebody chose to call a file.
  // ``scope`` is the dates chosen in Investigate, and the finding ids with a record in them, each with the time it is
  // put at. What was marked relevant by hand comes first, whatever its dates. What was set aside is left out of the
  // findings, and listed at the end.
  function report({ name, learn = {}, scope = null }) {
    const whole = findings();
    if (!whole.ready) throw new ListingError(whole.why);
    const kept = whole.findings.filter((f) => whole.relevant[f.key]), away = whole.findings.filter((f) => whole.aside[f.key]), dated_ = whole.findings.filter((f) => !scope || scope.at[f.id] !== undefined);
    const got = { ...whole, findings: dated_.filter((f) => !whole.aside[f.key]) }, part = got.findings.length < whole.findings.length;
    const atOf = (f) => (scope && scope.at[f.id]) || f.when;
    const esc = (v) => String(v === undefined || v === null ? "" : v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    const n = (v) => Number(v || 0).toLocaleString("en-GB"), many = (count, word) => `${n(count)} ${word}${count === 1 ? "" : "s"}`;
    const bytes = sizeText;
    const rules = new Map(got.catalogue.rules.map((r) => [r.id, r])), strength = ["", "Collect", "Worth a look", "Look at first"], zone = got.utc || E ? " UTC" : "";
    const ev = E ? evidence() : null, out = [], put = (...parts) => out.push(parts.join(""));
    const path = (f) => (f.folder ? f.folder + "\\" : "") + f.name;
    const state = (f) => (f.event ? f.event.by : f.source === "record" ? "Not in the file list" : f.source === "journal" ? "Only in the change journal" : f.source === "bin" ? "Recycle Bin record" : f.gone ? "Deleted record" : "");
    const what = (f) => (f.name ? path(f) : "") + (f.event ? (f.name ? ". " : "") + f.event.what + (f.event.who ? ", " + f.event.who : "") + (f.event.detail ? ", " + f.event.detail : "") : "");

    put("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n",
      "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Trawl case report: ", esc(name), "</title>\n<style>\n",
      "body{font:16px/1.55 'Segoe UI Variable Text','Segoe UI',system-ui,-apple-system,sans-serif;color:#16202e;background:#fff;max-width:940px;margin:40px auto;padding:0 24px}",
      "h1,h2,h3{font-family:'Segoe UI Variable Display','Segoe UI',system-ui,sans-serif;letter-spacing:-.01em;line-height:1.25}h1{font-size:30px;margin:0}h2{font-size:22px;margin:48px 0 6px;padding-top:18px;border-top:2px solid #16202e}",
      "h3{font-size:17px;margin:22px 0 4px}.sub{color:#506076;margin:2px 0 0}table{border-collapse:collapse;width:100%;margin:10px 0}th,td{text-align:left;vertical-align:top;padding:8px 14px 8px 0;border-bottom:1px solid #e3e9f2}",
      "th{font-size:13px;color:#506076;font-weight:600}.facts td:first-child{width:22%;min-width:8.5em;overflow-wrap:normal}.facts td:nth-child(2){width:30%;overflow-wrap:anywhere}code,.p{font-family:'Cascadia Mono',Consolas,ui-monospace,monospace;font-size:13.5px;overflow-wrap:anywhere}",
      "a{color:#1d4ed8;text-underline-offset:2px}.tag{display:inline-block;border:1px solid #8a97aa;border-radius:20px;padding:1px 9px;font-size:12.5px;line-height:1.5;margin-left:8px;white-space:nowrap;vertical-align:1px;font-weight:400;letter-spacing:0}",
      ".w3{border-color:#b4231f;color:#b4231f}.w2{border-color:#a35600;color:#a35600}.kept{border-color:#087a5d;color:#087a5d;font-weight:600}",
      // The time line: a heading for each day, a rail down the side, and a dot for each finding.
      ".day{font-size:14px;font-weight:650;letter-spacing:.04em;text-transform:uppercase;color:#506076;margin:30px 0 6px;font-family:inherit}",
      ".tl{list-style:none;margin:0;padding:0;border-left:2px solid #d8e1ed;margin-left:5px}.tl li{display:grid;grid-template-columns:84px minmax(0,1fr);gap:0 14px;padding:9px 0 9px 20px;margin:0;position:relative;break-inside:avoid;color:#16202e}",
      ".tl li::before{content:'';position:absolute;left:-7px;top:15px;width:12px;height:12px;border-radius:50%;background:#fff;border:2px solid #8a97aa;box-sizing:border-box}",
      ".tl li.w3::before{background:#b4231f;border-color:#b4231f}.tl li.w2::before{border-color:#a35600}",
      ".tl time{font-variant-numeric:tabular-nums;color:#506076;font-size:15px;padding-top:1px}.tl b{font-weight:600;font-size:16px}.tl .p{display:block;color:#506076;margin-top:2px}.tl .tag{margin-left:8px}",
      "dl{margin:6px 0 0}dt{font-size:13px;color:#506076;font-weight:600;margin-top:8px}dd{margin:0}.rule{break-inside:avoid;margin-top:18px;padding:16px 18px;border:1px solid #d8e1ed;border-radius:12px}.rule h3{margin:0}",
      "ul{margin:10px 0 0;padding-left:20px}li{margin:6px 0}small{color:#506076}.done{color:#087a5d;font-weight:600;font-size:14px}",
      "@media print{body{margin:0;max-width:none;font-size:11pt}h2{break-after:avoid}.day{break-after:avoid}}\n<", "/style>\n</head>\n<body>\n");
    put("<h1>Trawl case report</h1>\n<p class=\"sub\">", esc(name), "</p>\n<p class=\"sub\">Written ", esc(new Date().toISOString().slice(0, 16).replace("T", " ")), " UTC. ",
      got.utc ? "Every time below is UTC." : "File times are as the listing gives them" + (E ? "; times from other records are UTC." : "."), "</p>\n",
      "<p>Trawl reads names, sizes and times, and the records Windows keeps about a machine. It does not open any document. A name is not proof: each finding says what it shows and what it cannot.</p>\n");
    const dayWords = (day) => { const [y, m, d] = day.split("-"); return `${+d} ${["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"][m - 1]} ${y}`; };
    if (scope) put("<p><b>Dates chosen: ", scope.from && scope.to ? esc(dayWords(scope.from)) + " to " + esc(dayWords(scope.to)) : scope.from ? "from " + esc(dayWords(scope.from)) : "up to " + esc(dayWords(scope.to)), ".</b> ", n(dated_.length), " of the ", many(whole.findings.length, "finding"),
      " in this case ", dated_.length === 1 ? "has" : "have", " a record in those dates, or no date at all. The other ", n(whole.findings.length - dated_.length), " are not in this report", kept.some((f) => scope.at[f.id] === undefined) ? ", apart from those marked relevant" : "", ".</p>\n");
    if (kept.length) put("<p><b>", many(kept.length, "finding"), kept.length === 1 ? " was" : " were", " marked relevant by hand.</b> ", kept.length === 1 ? "It comes" : "They come", " first, with any note given.</p>\n");
    if (away.length) put("<p><b>", many(away.length, "finding"), away.length === 1 ? " was" : " were", " set aside by hand as not relevant.</b> ", away.length === 1 ? "It is" : "They are", " listed at the end, with any reason given.</p>\n");

    const byHand = (some, marks, none, did) => some.slice(0, 2000).map((f) => "<tr><td><b>" + esc(rules.get(f.rule).title) + "</b><br><span class=\"p\">" + esc(what(f)) + "</span></td><td>" + esc(f.when || "No date")
      + (marks === whole.relevant && scope && scope.at[f.id] === undefined ? "<br><small>Outside the chosen dates</small>" : "") + "</td><td>" + esc(marks[f.key][1] || none) + "<br><small>" + did + " " + esc(marks[f.key][0].slice(0, 16).replace("T", " ")) + " UTC</small></td></tr>\n").join("");
    if (kept.length) put("<h2>Marked relevant</h2>\n<p class=\"sub\">Somebody looked at each of these and marked it as part of what happened.</p>\n<table><tr><th>Finding</th><th>When</th><th>Note</th></tr>\n",
      byHand([...kept].sort((a, b) => (a.when < b.when ? -1 : a.when > b.when ? 1 : 0)), whole.relevant, "No note", "Marked"), "</table>\n");

    // In short: what the strongest findings are about, in sentences made from the findings themselves.
    const strong = got.findings.filter((f) => rules.get(f.rule).weight === 3), spans = strong.map(atOf).filter(Boolean).sort();
    put("<h2>In short</h2>\n");
    if (!strong.length) put("<p>Nothing here is marked \"Look at first\". ", got.findings.length ? many(got.findings.length, "finding") + " of less weight " + (got.findings.length === 1 ? "is" : "are") + " listed below." : part ? "No finding is left to list." : "Trawl found nothing to list.", "</p>\n");
    else {
      put("<p>", many(strong.length, "finding"), strong.length === 1 ? " is" : " are", " marked \"Look at first\"", spans.length ? ", dated from " + esc(spans[0].slice(0, 16)) + " to " + esc(spans[spans.length - 1].slice(0, 16)) + zone : "", ". By question:</p>\n<ul>\n");
      for (const q of got.catalogue.questions) {
        const titles = [...new Set(strong.filter((f) => rules.get(f.rule).question === q.id).map((f) => rules.get(f.rule).title))];
        if (titles.length) put("<li><b>", esc(q.title), ".</b> ", esc(titles.slice(0, 4).join("; ")), titles.length > 4 ? "; and " + n(titles.length - 4) + " more" : "", ".</li>\n");
      }
      put("</ul>\n");
      const sender = got.findings.filter((f) => f.event && f.event.sent > 0 && f.name).sort((a, b) => b.event.sent - a.event.sent)[0];
      if (sender) put("<p>The program that sent the most data was <span class=\"p\">", esc(sender.name), "</span>: ", bytes(sender.event.sent), ", counted by SRUM.</p>\n");
    }
    const ticked = Object.keys(got.checked || {}).filter((id) => got.checked[id]).length, kindsFound = new Set(got.findings.map((f) => f.rule)).size;
    put("<p class=\"sub\">", n(ticked), " of ", many(kindsFound, "kind"), " of finding ", ticked === 1 ? "is" : "are", " ticked as checked. A name or a record is a lead, not proof: each finding below says what it cannot show.</p>\n");

    put("<h2>What was read</h2>\n<table class=\"facts\"><tr><th>Record</th><th>What Trawl read</th></tr>\n");
    put("<tr><td>File list</td><td>", esc(FORMATS[L.format] || ""), ". ", many(got.examined, "file"), " looked at", got.gone ? ", " + n(got.gone) + " of them deleted records" : "", ".</td></tr>\n");
    if (ev) {
      if (ev.journal) put("<tr><td>Change journal</td><td>", many(ev.journal.kept, "change"), ", from ", esc(ev.journal.first), " to ", esc(ev.journal.last), ".", ev.journal.cut ? " The copy starts part way through a record, so its first record is not read." : "", "</td></tr>\n");
      if (ev.prefetch.programs) put("<tr><td>Prefetch</td><td>", many(ev.prefetch.programs, "program"), ", ", many(ev.prefetch.runs, "run time"), ".</td></tr>\n");
      if (ev.bin.records) put("<tr><td>Recycle Bin</td><td>", many(ev.bin.records, "record"), ".</td></tr>\n");
      for (const f of ev.more.files.slice(0, 60)) put("<tr><td>", esc(SAID_BY[f.kind]), "</td><td><span class=\"p\">", esc(f.name), "</span>: ", esc(f.what), f.records ? ", " + many(f.records, "record") : "",
        f.from && f.to ? ", from " + esc(f.from) + " to " + esc(f.to) : "", ".", f.notes.map((note) => "<br><small>" + esc(note) + "</small>").join(""), "</td></tr>\n");
      for (const x of ev.failed) put("<tr><td>Could not be read</td><td><span class=\"p\">", esc(x.path), "</span>: ", esc(x.why), "</td></tr>\n");
    }
    put("</table>\n");
    if (ev && ev.more.machine.length) {
      put("<h2>This machine</h2>\n<table class=\"facts\"><tr><th>What</th><th>Value</th><th>Read in</th></tr>\n");
      for (const m of ev.more.machine.slice(0, 80)) put("<tr><td>", esc(m.label), "</td><td>", esc(m.value), "</td><td><small class=\"p\">", esc(m.from), "</small></td></tr>\n");
      put("</table>\n");
    }

    // The stronger findings in the order they happened: the short version of the whole report.
    const dated = got.findings.filter((f) => atOf(f) && rules.get(f.rule).weight >= 2).sort((a, b) => (atOf(a) < atOf(b) ? -1 : atOf(a) > atOf(b) ? 1 : 0));
    if (dated.length) {
      put("<h2>In the order it happened</h2>\n<p class=\"sub\">The findings marked \"Look at first\" and \"Worth a look\", oldest first", dated.length > 400 ? ". The first 400 of " + n(dated.length) + " are listed" : "",
        ". Times are ", zone ? "UTC" : "as the listing gives them", ". The time line download has everything.</p>\n");
      const DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"], MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
      const dayOf = (stamp) => { const m = /^(\d{4})-(\d\d)-(\d\d)/.exec(stamp); if (!m) return stamp.slice(0, 10); const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])); return `${DAYS[d.getUTCDay()]} ${+m[3]} ${MONTHS[+m[2] - 1]} ${m[1]}`; };
      let day = "";
      for (const f of dated.slice(0, 400)) {
        const r = rules.get(f.rule), at = atOf(f), mine = at.slice(0, 10);
        if (mine !== day) { put(day ? "</ol>\n" : "", "<h3 class=\"day\">", esc(dayOf(at)), "</h3>\n<ol class=\"tl\">\n"); day = mine; }
        put("<li class=\"w", r.weight, "\"><time>", esc(at.slice(11, 19) || "no time"), "</time><div><b>", esc(r.title), "</b><span class=\"tag w", r.weight, "\">", strength[r.weight], "</span>", whole.relevant[f.key] ? "<span class=\"tag kept\">Marked relevant</span>" : "",
          state(f) ? "<span class=\"tag\">" + esc(state(f)) + "</span>" : "", "<span class=\"p\">", esc(what(f)), "</span>", at !== f.when && f.when ? "<small>" + (f.event ? "It first happened " + esc(f.first) + " and last " + esc(f.when) : "Put here by a record of it in the chosen dates. Its own date is " + esc(f.when)) + ".</small>" : "", "</div></li>\n");
      }
      put("</ol>\n");
    }

    const byRule = new Map();
    for (const f of got.findings) { if (!byRule.has(f.rule)) byRule.set(f.rule, []); byRule.get(f.rule).push(f); }
    for (const q of got.catalogue.questions) {
      const mine = [...byRule.keys()].map((id) => rules.get(id)).filter((r) => r.question === q.id).sort((a, b) => b.weight - a.weight);
      if (!mine.length) continue;
      put("<h2>", esc(q.title), "</h2>\n<p class=\"sub\">", esc(q.ask), "</p>\n");
      for (const r of mine) {
        const rows = byRule.get(r.id), total = part ? rows.length : got.totals[r.id] || rows.length, checked = got.checked[r.id];
        put("<div class=\"rule\"><h3>", esc(r.title), "<span class=\"tag w", r.weight, "\">", strength[r.weight], "</span>", checked ? " <span class=\"done\">Checked " + esc(checked.slice(0, 16).replace("T", " ")) + "</span>" : "", "</h3>\n",
          "<dl><dt>Shows</dt><dd>", esc(r.shows), "</dd><dt>Cannot show</dt><dd>", esc(r.cannot), "</dd><dt>Next</dt><dd>", esc(r.next), "</dd></dl>\n<ul>\n");
        for (const f of rows.slice(0, 25)) {
          const more = [];
          if (f.files > 1) more.push("the newest of " + many(f.files, "file"));
          if (f.event && f.event.n > 1) more.push("happened " + n(f.event.n) + " times, first " + f.first);
          if (f.event && (f.event.sent || f.event.received)) more.push("sent " + bytes(f.event.sent) + ", received " + bytes(f.event.received));
          if (f.ran) more.push("Prefetch: ran " + many(f.ran.count, "time") + (f.ran.runs.length ? ", last " + f.ran.runs[0] : ""));
          if (f.log) more.push("change journal: " + f.log.events.slice(0, 4).map(([t, w]) => w.toLowerCase() + " " + t).join(", "));
          for (const x of (f.said || []).slice(0, 6)) more.push(x.by + ": " + x.what.toLowerCase() + (x.who ? " (" + x.who + ")" : "") + (x.t ? " " + x.t : "") + (x.detail ? ", " + x.detail : ""));
          put("<li>", f.when ? "<b>" + esc(f.when) + "</b> " : "", "<span class=\"p\">", esc(what(f)), "</span>", !f.event && !f.source && f.size ? " <small>" + bytes(f.size) + "</small>" : "",
            whole.relevant[f.key] ? "<span class=\"tag kept\">Marked relevant</span>" : "", state(f) ? "<span class=\"tag\">" + esc(state(f)) + "</span>" : "", more.length ? "<br><small>" + esc(more.join(". ")) + ".</small>" : "",
            f.event && f.event.from ? "<br><small>Read in <span class=\"p\">" + esc(f.event.from) + "</span></small>" : "", "</li>\n");
        }
        put("</ul>\n", total > Math.min(rows.length, 25) && !r.many ? "<p><small>" + n(total - Math.min(rows.length, 25)) + " more are in the findings download.</small></p>\n" : "", "</div>\n");
      }
    }
    if (away.length) {
      put("<h2>Set aside as not relevant</h2>\n<p class=\"sub\">Somebody looked at each of these and set it aside. Nothing was deleted.</p>\n<table><tr><th>Finding</th><th>When</th><th>Why</th></tr>\n");
      put(byHand(away, whole.aside, "No reason given", "Set aside"));
      put("</table>\n");
    }
    const lists = ev ? ev.more.lists.filter((l) => l.rows.some((row) => row.note)) : [];
    if (lists.length) {
      put("<h2>Typed commands worth reading</h2>\n");
      for (const l of lists.slice(0, 20)) put("<h3>", esc(l.title), l.who ? ", " + esc(l.who) : "", "</h3>\n<ul>", l.rows.filter((row) => row.note).slice(0, 40).map((row) => "<li><code>" + esc(row.text) + "</code> <small>" + esc(row.note) + "</small></li>").join(""), "</ul>\n");
    }
    // How to check each kind of record by hand, with the tools that open it: the words of the "?" cards.
    const kinds = ["mft"];
    if (ev) {
      if (ev.journal) kinds.push("journal");
      if (ev.prefetch.programs) kinds.push("prefetch");
      if (ev.bin.records) kinds.push("bin");
      for (const f of ev.more.files) kinds.push({ registry: "registry", logs: "logs", srum: "srum", links: "links", tasks: "tasks", history: "powershell", tools: "remote-tools" }[f.kind] || f.kind);
    }
    for (const id of byRule.keys()) if (rules.get(id).learn) kinds.push(rules.get(id).learn);
    const cards = [...new Set(kinds)].map((id) => learn[id]).filter((x) => x && typeof x.name === "string");
    if (cards.length) {
      put("<h2>Check it yourself</h2>\n<p class=\"sub\">Where each kind of record lives, how to look at it by hand, and the tools that open it.</p>\n");
      for (const x of cards) {
        const links = (Array.isArray(x.more) ? x.more : []).filter((l) => Array.isArray(l) && /^https:\/\//.test(String(l[1])));
        put("<div class=\"rule how\"><h3>", esc(x.name), "</h3>\n<p>", esc(x.what), "</p>\n<dl><dt>Where it lives</dt><dd><code>", esc(x.where), "</code></dd><dt>Look for yourself</dt><dd>", esc(x.look),
          "</dd><dt>What it cannot tell you</dt><dd>", esc(x.cannot), "</dd>", links.length ? "<dt>Read more, and the tools</dt><dd>" + links.map((l) => "<a href=\"" + esc(l[1]) + "\" rel=\"noopener noreferrer\">" + esc(l[0]) + "</a>").join(" · ") + "</dd>" : "",
          "</dl></div>\n");
      }
    }
    put("<h2>Not found</h2>\n<p>Trawl looked for ", many(got.catalogue.rules.length, "kind"), " of file or event and found ", n(new Set(whole.findings.map((f) => f.rule)).size), ". Not finding one is not proof it was never there: files are renamed and deleted, and logs roll over.</p>\n</body>\n</html>\n");
    return new Blob(out, { type: "text/html" });
  }

  const operations = { folders, map, cells, hot, files, csv, tick, pack, findings, check, mark, review, restore, bar, evidence, events, toolkit, tool, look, choices, named, report };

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
