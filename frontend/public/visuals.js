"use strict";
// Charts, icons and command windows shared by the local page and docs/.
// Plain script, no libraries. File and folder names are untrusted: they only
// ever reach the page through textContent.
window.Visuals = (() => {
  const LEVELS = [3, 2, 1, 0, -1]; // the order of every list of counts
  const NAMES = { 3: "High", 2: "Medium", 1: "Low", 0: "No match", "-1": "System or program" };
  // What the two levels without a rule behind them mean.
  const ABOUT = { 0: "Nothing in the name points to personal data. The file could still hold some.",
    "-1": "Programs and system files, which do not hold personal records." };
  const SVG = "http://www.w3.org/2000/svg";
  const colour = (s) => "v" + (s < 0 ? "x" : s);
  const num = (n) => Number(n || 0).toLocaleString("en-GB");
  const size = (b) => b >= 1e9 ? (b / 1e9).toFixed(1) + " GB" : b >= 1e6 ? (b / 1e6).toFixed(1) + " MB" : num(Math.ceil((b || 0) / 1e3)) + " KB";
  const sum = (list) => list.reduce((a, b) => a + b, 0);
  const plural = (n, word) => num(n) + " " + word + (n === 1 ? "" : "s");
  const calm = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

  function el(tag, props = {}, ...kids) {
    const node = Object.assign(document.createElement(tag), props);
    node.append(...kids.filter((k) => k !== null && k !== undefined && k !== "").map((k) => k instanceof Node ? k : String(k)));
    return node;
  }
  function svg(tag, attrs = {}, text) {
    const node = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    if (text !== undefined) node.textContent = text;
    return node;
  }

  // ------------------------------------------------------------------ icons

  const ICONS = {
    chevron: "M9 5l7 7-7 7",
    paneleft: "M4 5h16v14H4zM10 5v14",
    paneright: "M4 5h16v14H4zM14 5v14",
    copy: "M9 9h10v11H9zM5 15V4h10",
    tick: "M5 13l4.5 4.5L19 7",
    up: "M12 19V5M6 11l6-6 6 6",
    back: "M19 12H5M11 6l-6 6 6 6",
    forward: "M5 12h14M13 6l6 6-6 6",
    search: "M10.5 4a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM15.5 15.5L20 20",
    drive: "M4 6h16v12H4zM4 13h16M16.5 15.5h.01",
    flag: "M6 21V4h11l-2.5 4L17 12H6",
    clock: "M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM12 8v4.5l3 2",
    pulse: "M3 12h4l2.5-6 4 12 2.5-6h5",
    close: "M6 6l12 12M18 6L6 18",
    download: "M12 4v11M7 11l5 5 5-5M5 20h14",
    book: "M5 5.5A1.5 1.5 0 0 1 6.5 4H18v13H6.5A1.5 1.5 0 0 0 5 18.5zM5 18.5A1.5 1.5 0 0 0 6.5 20H18v-3M9 8h5",
    help: "M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM9.7 9.7a2.4 2.4 0 1 1 3.5 2.1c-.8.5-1.2 1-1.2 1.9M12 16.6h.01",
    more: "M5 12h.01M12 12h.01M19 12h.01",
    add: "M12 5v14M5 12h14",
    list: "M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01",
    tiles: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
    bubbles: "M8.5 4.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9zM17 12a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7zM8.5 17a2 2 0 1 0 0 4 2 2 0 0 0 0-4z",
    blocks: "M4 4h6v16H4zM12 4h8v6h-8zM12 12h8v3h-8zM12 17h8v3h-8z",
    dots: "M5 6h.01M12 6h.01M19 6h.01M5 12h.01M12 12h.01M19 12h.01M5 18h.01M12 18h.01M19 18h.01",
    years: "M4 6h16v14H4zM4 10h16M8 3v4M16 3v4",
    types: "M4 7h12M4 12h16M4 17h7",
  };
  function icon(name) {
    const s = svg("svg", { viewBox: "0 0 24 24", class: "icon i-" + name, "aria-hidden": "true" });
    s.append(svg("path", { d: ICONS[name] }));
    return s;
  }

  // ---------------------------------------------------------------- tooltip

  const tips = new WeakMap();
  let bubble = null;
  function tip(node, title, ...lines) { tips.set(node, [title, ...lines]); return node; }
  function hideTip() { if (bubble) bubble.hidden = true; }
  function showTip(node, x, y) {
    const lines = tips.get(node);
    if (!bubble) document.body.append(bubble = el("div", { id: "tip", hidden: true, ariaHidden: "true" }));
    bubble.replaceChildren(el("b", {}, lines[0]), ...lines.slice(1).filter(Boolean).map((l) => el("span", {}, l)));
    bubble.hidden = false;
    const box = bubble.getBoundingClientRect();
    bubble.style.left = Math.max(8, Math.min(x + 16, innerWidth - box.width - 8)) + "px";
    bubble.style.top = (y + 20 + box.height > innerHeight ? Math.max(8, y - box.height - 14) : y + 20) + "px";
  }
  function find(node) {
    while (node && node !== document) { if (tips.has(node)) return node; node = node.parentNode; }
    return null;
  }
  document.addEventListener("pointermove", (e) => {
    const node = find(e.target);
    if (node) showTip(node, e.clientX, e.clientY); else hideTip();
  });
  document.addEventListener("focusin", (e) => {
    const node = find(e.target);
    if (!node || !e.target.matches(":focus-visible")) return hideTip();
    const box = node.getBoundingClientRect();
    showTip(node, box.left, box.bottom - 12);
  });
  document.addEventListener("focusout", hideTip);
  addEventListener("scroll", hideTip, true);

  // ------------------------------------------------------------ small parts

  // A thin bar split by sensitivity. ``counts`` is in LEVELS order.
  function bar(counts, share = 1) {
    const total = sum(counts), box = el("span", { className: "bar" });
    box.style.width = Math.max(share * 100, total ? 1.5 : 0) + "%";
    LEVELS.forEach((s, i) => {
      if (!counts[i]) return;
      const part = el("i", { className: colour(s) });
      part.style.flexGrow = counts[i] / total;
      box.append(part);
    });
    return tip(box, plural(total, "file"), ...LEVELS.map((s, i) => counts[i] ? NAMES[s] + ": " + num(counts[i]) : ""));
  }

  // One row of buttons where one is on.
  function choice(label, options, value, onPick) {
    const box = el("div", { className: "choice", role: "group", ariaLabel: label });
    for (const [key, text] of options) {
      const b = el("button", { type: "button", ariaPressed: String(key === value) }, text);
      b.onclick = () => {
        for (const other of box.children) other.ariaPressed = String(other === b);
        onPick(key);
      };
      box.append(b);
    }
    return box;
  }

  // Totals by sensitivity. This is also the colour key for every chart.
  function legend(counts, onPick) {
    return el("ul", { className: "legend" }, ...LEVELS.map((s, i) => el("li", {},
      el("button", { type: "button", disabled: !counts[i] || !onPick, onclick: () => onPick({ severity: s }), title: ABOUT[s] || (onPick ? "See these files" : "") },
        el("i", { className: "dot " + colour(s) }), el("span", {}, NAMES[s]), el("b", {}, num(counts[i]))))));
  }

  // One wide bar, split by sensitivity.
  function splitBar(counts, onPick) {
    const files = sum(counts), box = el("div", { className: "split-bar" });
    LEVELS.forEach((s, i) => {
      if (!counts[i]) return;
      const part = el("button", { type: "button", className: colour(s), disabled: !onPick, ariaLabel: `${NAMES[s]}: ${plural(counts[i], "file")}`, onclick: () => onPick({ severity: s }) });
      part.style.flexGrow = counts[i] / files;
      box.append(tip(part, NAMES[s], plural(counts[i], "file"), (counts[i] / files * 100).toFixed(1) + "% of these files", ABOUT[s] || ""));
    });
    return box;
  }

  // --------------------------------------------------------- folders and files

  // Colours for the folder pictures, once per page. The stops are set in CSS.
  function shades() {
    if (document.getElementById("shades")) return;
    const defs = svg("defs"), holder = svg("svg", { id: "shades", width: 0, height: 0, "aria-hidden": "true" });
    for (const name of ["back", "front"]) {
      const g = svg("linearGradient", { id: "shade-" + name, x1: 0, y1: 0, x2: 0, y2: 1 });
      g.append(svg("stop", { offset: 0, class: name + "-a" }), svg("stop", { offset: 1, class: name + "-b" }));
      defs.append(g);
    }
    holder.append(defs);
    document.body.append(holder);
  }
  // A folder with a sheet of paper for each sensitivity found inside it.
  function folderArt(counts, cls = "") {
    shades();
    const s = svg("svg", { viewBox: "0 0 96 80", class: "folder-art " + cls, "aria-hidden": "true" });
    s.append(svg("path", { d: "M6 16a7 7 0 0 1 7-7h22a7 7 0 0 1 5 2l6 6h37a7 7 0 0 1 7 7v40a7 7 0 0 1-7 7H13a7 7 0 0 1-7-7z", fill: "url(#shade-back)" }));
    const sheets = LEVELS.filter((v, i) => v > 0 && counts[i]).reverse();
    sheets.forEach((v, i) => {
      const behind = sheets.length - 1 - i, inset = 12 + behind * 4;
      s.append(svg("rect", { x: inset, y: 22 - behind * 5, width: 96 - inset * 2, height: 34, rx: 3, class: "sheet " + colour(v) }));
    });
    s.append(svg("path", { d: "M4 37a6 6 0 0 1 6-6h76a6 6 0 0 1 6 6.6l-3 29a7 7 0 0 1-7 6.4H14a7 7 0 0 1-7-6.4z", fill: "url(#shade-front)" }),
      svg("path", { d: "M10 33.5h76", class: "shine" }));
    return s;
  }
  const KINDS = { doc: "doc docx odt rtf docm dot dotx", sheet: "xls xlsx xlsm csv ods tsv xlsb", image: "jpg jpeg png gif bmp tif tiff heic svg psd",
    mail: "msg eml pst ost", zip: "zip 7z rar gz tar", slides: "ppt pptx pps ppsx", pdf: "pdf", data: "mdb accdb db sql bak xml json" };
  function fileArt(name, severity, cls = "") {
    const ext = /\.([A-Za-z0-9]{1,5})$/.exec(name)?.[1].toLowerCase() || "";
    const kind = Object.keys(KINDS).find((k) => KINDS[k].split(" ").includes(ext)) || "other";
    const s = svg("svg", { viewBox: "0 0 64 80", class: "file-art k-" + kind + " " + cls, "aria-hidden": "true" });
    s.append(svg("path", { d: "M8 9a5 5 0 0 1 5-5h26l17 17v50a5 5 0 0 1-5 5H13a5 5 0 0 1-5-5z", class: "page" }), svg("path", { d: "M39 4v12a5 5 0 0 0 5 5h12z", class: "corner" }),
      svg("path", { d: "M17 30h30M17 38h22", class: "lines" }), svg("rect", { x: 3, y: 47, width: 44, height: 19, rx: 4, class: "tag" }),
      svg("text", { x: 25, y: 61, "text-anchor": "middle" }, ext.slice(0, 4).toUpperCase() || "FILE"));
    if (severity > 0) s.append(svg("circle", { cx: 52, cy: 68, r: 9, class: "mark " + colour(severity) }));
    return s;
  }

  const ink = document.createElement("canvas").getContext("2d");
  function fit(text, width, px, weight = 400) {
    ink.font = weight + " " + px + "px 'Segoe UI', system-ui, sans-serif";
    if (ink.measureText(text).width <= width) return text;
    let lo = 0, hi = text.length;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (ink.measureText(text.slice(0, mid) + "\u2026").width <= width) lo = mid; else hi = mid - 1;
    }
    return lo > 2 ? text.slice(0, lo).trimEnd() + "\u2026" : "";
  }

  // ------------------------------------------------------------ 1,000 dots

  // Share ``room`` whole dots between groups, largest remainder first.
  function deal(groups, room) {
    const total = sum(groups.map((g) => g.files));
    const out = groups.map((g) => ({ g, exact: total ? g.files / total * room : 0 }));
    out.forEach((o) => { o.n = Math.floor(o.exact); });
    let left = Math.min(room, total) - sum(out.map((o) => o.n));
    for (const o of [...out].sort((a, b) => (b.exact - b.n) - (a.exact - a.n))) if (left-- > 0) o.n++;
    return out;
  }
  function group(cells, key) {
    const map = new Map();
    for (const c of cells) {
      const k = c[key];
      if (!map.has(k)) map.set(k, { key: k, files: 0, cells: [] });
      const g = map.get(k);
      g.files += c.files;
      g.cells.push(c);
    }
    return [...map.values()].sort((a, b) => b.files - a.files);
  }
  // Dealt a level at a time, so each sensitivity gets exactly its fair share.
  function makeDots(cells, room = 1000) {
    const total = sum(cells.map((c) => c.files)), dots = [];
    for (const a of deal(group(cells, "severity"), Math.min(room, total)))
      for (const b of deal(group(a.g.cells, "rule"), a.n))
        for (const c of deal(group(b.g.cells, "year"), b.n))
          for (let i = 0; i < c.n; i++) dots.push({ severity: a.g.key, rule: b.g.key, year: c.g.key });
    return dots.sort((a, b) => b.severity - a.severity || a.rule.localeCompare(b.rule) || a.year.localeCompare(b.year));
  }

  // [year, severity, rule, files, bytes] rows, with odd years treated as undated.
  // No year, or one that cannot be right.
  const noDate = (year) => year < "1980" || year > String(new Date().getUTCFullYear() + 1);
  function readCells(rows) {
    return rows.map(([year, severity, rule, files, bytes]) => ({ year: noDate(year) ? "" : year, severity, rule, files, bytes }));
  }
  function yearSpan(cells) {
    const seen = cells.map((c) => c.year).filter(Boolean).sort();
    if (!seen.length) return [];
    const from = Number(seen[0]), to = Number(seen[seen.length - 1]);
    return Array.from({ length: to - from + 1 }, (_, i) => String(from + i));
  }

  const LAYOUTS = {
    // Sunflower heads, one per sensitivity.
    severity(dots, cells, width, room, step = 7.6) {
      const small = step < 5.4, gap = small ? 14 : 26, spots = [], labels = [];
      const groups = LEVELS.map((s) => ({ s, dots: dots.filter((d) => d.severity === s), files: sum(cells.filter((c) => c.severity === s).map((c) => c.files)) }))
        .filter((g) => g.dots.length);
      const rows = [[]];
      let used = 0;
      for (const g of groups) {
        g.r = step * Math.sqrt(g.dots.length) + 6;
        g.w = Math.max(g.r * 2, small ? 100 : 128) + gap;
        if (used + g.w > width && rows[rows.length - 1].length) { rows.push([]); used = 0; }
        rows[rows.length - 1].push(g);
        used += g.w;
      }
      let y = 6;
      for (const row of rows) {
        const tall = Math.max(...row.map((g) => g.r)), wide = sum(row.map((g) => g.w));
        let x = (width - wide) / 2;
        for (const g of row) {
          const cx = x + g.w / 2, cy = y + tall;
          g.dots.forEach((d, i) => {
            const a = i * 2.399963, r = step * Math.sqrt(i + 0.5);
            spots.push([d, cx + r * Math.cos(a), cy + r * Math.sin(a), step * 0.68]);
          });
          labels.push({ x: cx, y: cy + g.r + 22, text: NAMES[g.s], cls: "strong", anchor: "middle" },
            { x: cx, y: cy + g.r + 42, text: plural(g.files, "file"), anchor: "middle" });
          x += g.w;
        }
        y += tall * 2 + 62;
      }
      // Too tall for the space: try again with smaller dots.
      if (y > room && step > 4.2) return LAYOUTS.severity(dots, cells, width, room, step - 0.4);
      return { spots, labels, height: y };
    },
    // One strip of dots per data type.
    rule(dots, cells, width) {
      const spots = [], labels = [], step = 13.5, side = width > 640 ? 270 : 0;
      const groups = new Map();
      const count = new Map();
      for (const d of dots) count.set(d.rule + d.severity, (count.get(d.rule + d.severity) || 0) + 1);
      for (const d of dots) {
        const name = !d.rule ? NAMES[d.severity] : count.get(d.rule + d.severity) >= 4 ? d.rule : "Other " + NAMES[d.severity].toLowerCase() + " types";
        if (!groups.has(name)) groups.set(name, { name, severity: d.severity, dots: [] });
        groups.get(name).dots.push(d);
      }
      const last = (g) => g.name.startsWith("Other ");
      const across = Math.max(8, Math.floor((width - side - 8) / step));
      let y = 4;
      for (const g of [...groups.values()].sort((a, b) => b.severity - a.severity || last(a) - last(b) || b.dots.length - a.dots.length)) {
        labels.push({ x: 0, y: y + 13, text: fit(g.name, side ? side - 20 : width, 15), full: g.name });
        const top = side ? y + 8 : y + 28;
        g.dots.forEach((d, i) => spots.push([d, side + 6 + (i % across) * step, top + Math.floor(i / across) * step, 5]));
        y = top + Math.ceil(g.dots.length / across) * step + 8;
      }
      return { spots, labels, height: y };
    },
    // Dots stacked up by the year the file was last changed.
    year(dots, cells, width) {
      const span = yearSpan(cells);
      if (dots.some((d) => !d.year)) span.push("");
      const wide = width / Math.max(span.length, 1), spots = [], labels = [];
      const piles = span.map((y) => dots.filter((d) => d.year === y)), most = Math.max(1, ...piles.map((p) => p.length));
      let step = 13.5;
      while (step > 5 && Math.ceil(most / Math.max(1, Math.floor((wide - 6) / step))) * step > 380) step -= 0.5;
      const across = Math.max(1, Math.floor((wide - 6) / step)), height = Math.ceil(most / across) * step;
      const every = Math.ceil(44 / wide);
      piles.forEach((pile, k) => {
        const left = k * wide + (wide - across * step) / 2 + step / 2;
        pile.forEach((d, i) => spots.push([d, left + (i % across) * step, height - Math.floor(i / across) * step, step * 0.38]));
        if (k % every === 0 || !span[k]) labels.push({ x: k * wide + wide / 2, y: height + 28, text: span[k] || "No date", anchor: "middle" });
      });
      return { spots, labels, height: height + 40 };
    },
  };

  function dots(box, rows, onPick, start = "severity") {
    const cells = readCells(rows), all = makeDots(cells), total = sum(cells.map((c) => c.files));
    const each = Math.round(total / Math.max(all.length, 1));
    const stage = svg("svg", { class: "dots", role: "img" }), words = svg("g"), layer = svg("g");
    stage.append(words, layer);
    for (const d of all) {
      d.node = svg("circle", { class: colour(d.severity), r: 0 });
      tip(d.node, d.rule || NAMES[d.severity], d.rule ? NAMES[d.severity] + " sensitivity" : "", d.year ? "Last changed in " + d.year : "",
        each > 1 ? "This dot stands for about " + num(each) + " files" : "One file");
      if (onPick) d.node.addEventListener("click", () => onPick({ severity: d.severity, rule: d.rule, year: d.year || "none" }));
      layer.append(d.node);
    }
    if (onPick) stage.classList.add("live");
    let by = start, run = 0;
    function draw(animate) {
      const width = Math.max(280, box.clientWidth), plan = LAYOUTS[by](all, cells, width, Math.max(330, Math.min(innerHeight - 300, width))), mine = ++run;
      stage.setAttribute("viewBox", `0 0 ${width} ${plan.height}`);
      stage.style.height = plan.height + "px";
      stage.setAttribute("aria-label", `${num(all.length)} dots standing for ${plural(total, "file")}, grouped by ${{ severity: "sensitivity", rule: "type of data", year: "year last changed" }[by]}.`);
      words.replaceChildren(...plan.labels.map((l) => {
        const t = svg("text", { x: l.x, y: l.y, class: l.cls || "", "text-anchor": l.anchor || "start" }, l.text);
        return l.full && l.full !== l.text ? tip(t, l.full) : t;
      }));
      const place = (d, x, y, r) => { d.x = x; d.y = y; d.r = r; d.node.setAttribute("cx", x.toFixed(1)); d.node.setAttribute("cy", y.toFixed(1)); d.node.setAttribute("r", r.toFixed(2)); };
      const finish = () => plan.spots.forEach(([d, x, y, r]) => place(d, x, y, r));
      if (!animate || calm()) return finish();
      const from = plan.spots.map(([d, x, y]) => d.x === undefined ? [x, y + 40, 0] : [d.x, d.y, d.r]);
      const began = performance.now(), wait = plan.spots.map((_, i) => i / plan.spots.length * 350);
      const frame = (now) => {
        if (mine !== run) return;
        let busy = false;
        plan.spots.forEach(([d, x, y, r], i) => {
          const t = Math.max(0, Math.min(1, (now - began - wait[i]) / 750)), k = 1 - Math.pow(1 - t, 3);
          if (t < 1) busy = true;
          place(d, from[i][0] + (x - from[i][0]) * k, from[i][1] + (y - from[i][1]) * k, from[i][2] + (r - from[i][2]) * k);
        });
        if (busy) requestAnimationFrame(frame);
      };
      requestAnimationFrame(frame);
      setTimeout(() => { if (mine === run) { run++; finish(); } }, 1400); // a hidden tab gets no frames
    }
    box.replaceChildren(stage);
    resized(box, () => draw(false));
    draw(true);
    return { each, group(name) { by = name; draw(true); } };
  }

  // ------------------------------------------------------------ investigate

  const MINUTE = 6e4, HOUR = 36e5, DAY = 864e5, MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const two = (n) => String(n).padStart(2, "0");
  // "2024-03-13 22:02:11" as milliseconds, or null for no date or one written another way.
  function timeOf(text) {
    const m = /^(\d{4})-(\d\d)-(\d\d)(?:[ T](\d\d):(\d\d)(?::(\d\d))?)?/.exec(text || "");
    return m ? Date.UTC(+m[1], m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)) : null;
  }
  function sayTime(ms, clock = true) {
    const d = new Date(ms);
    return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}` + (clock ? ` ${two(d.getUTCHours())}:${two(d.getUTCMinutes())}` : "");
  }
  const dayOf = (ms) => new Date(ms).toISOString().slice(0, 10);
  const WEEKDAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
  const sayDay = (ms) => WEEKDAYS[new Date(ms).getUTCDay()] + " " + sayTime(ms, false);
  // How long a stretch is, in round words: "3 days", "1 hour", "20 minutes".
  function sayLength(ms) {
    for (const [unit, name] of [[365.25 * DAY, "year"], [30.44 * DAY, "month"], [DAY, "day"], [HOUR, "hour"], [MINUTE, "minute"]]) {
      const n = ms / unit;
      if (n >= 1.95 || Math.abs(n - 1) < 0.03 || unit === MINUTE) { const k = Math.max(1, Math.round(n)); return `${k} ${name}${k === 1 ? "" : "s"}`; }
    }
  }
  // Labelled points along a stretch of time, no more than ``most`` of them.
  function ticks(from, to, most) {
    const span = to - from, out = [];
    const step = [1e4, 3e4, MINUTE, 2 * MINUTE, 5 * MINUTE, 10 * MINUTE, 15 * MINUTE, 30 * MINUTE, HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY, 2 * DAY, 7 * DAY, 14 * DAY].find((x) => span / x <= most);
    if (step) {
      for (let t = Math.ceil(from / step) * step; t <= to; t += step) {
        const d = new Date(t), date = `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]}`, clock = two(d.getUTCHours()) + ":" + two(d.getUTCMinutes());
        out.push([t, step >= DAY || t % DAY === 0 ? date : step < MINUTE ? clock + ":" + two(d.getUTCSeconds()) : clock]);
      }
      return out;
    }
    const months = [1, 3, 6, 12, 24, 60, 120].find((m) => span / (m * 30.44 * DAY) <= most) || 240, year = new Date(from).getUTCFullYear();
    for (let i = 0; ; i += months) {
      const t = Date.UTC(year, i, 1), d = new Date(t);
      if (t > to) break;
      if (t >= from) out.push([t, months >= 12 ? String(d.getUTCFullYear()) : MONTHS[d.getUTCMonth()] + " " + d.getUTCFullYear()]);
    }
    return out;
  }

  // The Investigate stage. ``model.marks`` are the findings: {q, t, from, to, gone,
  // weight, checked, tip}. ``q`` is the number of its question, ``t`` the time it
  // sits at in milliseconds or null, and ``from`` to ``to`` the stretch it covers.
  // Grey dots stand for every other file. They open in the Dots view's clusters,
  // then the findings pull out into one cluster for each question, or into lanes
  // along a time line with the other files counted by day underneath. The time line
  // zooms from years down to a minute: the wheel, a drag, a double click, or ``closer``
  // and ``wider``.
  const CLOSEST = MINUTE;
  function investigate(box, model, on) {
    const { questions, marks } = model;
    const stage = svg("svg", { class: "inv", role: "img" });
    const back = svg("g", { class: "inv-back" }), bars = svg("g", { class: "inv-bars" }), words = svg("g"), cloud = svg("g", { class: "inv-cloud" }), layer = svg("g");
    const brush = svg("rect", { class: "inv-brush", rx: 5 }), span = svg("rect", { class: "inv-span", rx: 2 }), ring = svg("rect", { class: "inv-ring" });
    const sweep = svg("line", { class: "inv-sweep" }), hit = svg("rect", { class: "inv-hit" });
    stage.append(back, hit, bars, brush, words, cloud, span, layer, ring, sweep);
    const cells = readCells(model.cells || []), total = sum(cells.map((c) => c.files));
    const grey = makeDots(cells, 140).map((d) => ({ d, round: true, node: svg("circle", { class: colour(d.severity), r: 0 }) }));
    grey.forEach((g) => cloud.append(g.node));
    const nodes = marks.map((m, i) => {
      const node = svg("rect", { class: `inv-mark q${m.q}${m.gone ? " gone" : ""}${m.checked ? " checked" : ""}` });
      tip(node, ...m.tip);
      node.addEventListener("click", () => on.pick(i));
      layer.append(node);
      return { m, i, node, off: !!m.off };
    });
    const dated = nodes.filter((n) => n.m.t !== null).sort((a, b) => a.m.t - b.m.t);
    const pad = dated.length ? Math.max(HOUR, (dated[dated.length - 1].m.t - dated[0].m.t) * 0.02) : 0;
    const full = dated.length ? [dated[0].m.t - pad, dated[dated.length - 1].m.t + pad] : null;
    let view = "open", domain = full && [...full], series = "days", picked = -1, run = 0, opened = false, plot = null, drag = null, pan = null, panned = false, queued = false;

    const put = (n, v) => {
      n.at = v;
      if (n.round) { n.node.setAttribute("cx", v.x.toFixed(1)); n.node.setAttribute("cy", v.y.toFixed(1)); n.node.setAttribute("r", (v.w / 2).toFixed(2)); }
      else {
        n.node.setAttribute("x", (v.x - v.w / 2).toFixed(1)); n.node.setAttribute("y", (v.y - v.h / 2).toFixed(1));
        n.node.setAttribute("width", v.w.toFixed(1)); n.node.setAttribute("height", v.h.toFixed(1)); n.node.setAttribute("rx", v.r.toFixed(1));
      }
      n.node.setAttribute("opacity", v.o.toFixed(2));
      n.node.classList.toggle("away", v.o < 0.05);
    };
    const text = (x, y, words_, cls = "", anchor = "start") => svg("text", { x, y, class: cls, "text-anchor": anchor }, words_);

    // The busiest stretch of this length, with a little room each side.
    function busiest(length) {
      const shown = dated.filter((n) => !n.off);
      if (!shown.length) return [...full];
      return busy(shown, length);
    }
    function busy(dated, length) {
      let best = 0, most = 0;
      for (let a = 0, b = 0; a < dated.length; a++) {
        while (b < dated.length && dated[b].m.t - dated[a].m.t <= length) b++;
        if (b - a > most) { most = b - a; best = a; }
      }
      const from = dated[best].m.t, to = dated[best + most - 1].m.t, room = Math.max((length - (to - from)) / 2, length * 0.06);
      return [from - room, to + room];
    }

    // Sunflower heads in rows, as the Dots view lays out its clusters.
    function heads(groups, width, top, step, size) {
      const rows = [[]], labels = [];
      let used = 0;
      for (const g of groups) {
        g.r = step * Math.sqrt(g.items.length) + 8;
        g.w = Math.max(g.r * 2, 150) + 22;
        if (used + g.w > width && rows[rows.length - 1].length) { rows.push([]); used = 0; }
        rows[rows.length - 1].push(g);
        used += g.w;
      }
      let y = top;
      for (const row of rows) {
        const tall = Math.max(...row.map((g) => g.r));
        let x = (width - sum(row.map((g) => g.w))) / 2;
        for (const g of row) {
          const cx = x + g.w / 2, cy = y + tall;
          g.items.forEach((n, i) => {
            const a = i * 2.399963, r = step * Math.sqrt(i + 0.5);
            n.to = { x: cx + r * Math.cos(a), y: cy + r * Math.sin(a), w: size, h: size, r: size / 2, o: 1 };
          });
          labels.push(text(cx, cy + g.r + 22, g.title, "strong", "middle"), text(cx, cy + g.r + 42, g.note, "", "middle"));
          x += g.w;
        }
        y += tall * 2 + 64;
      }
      return { labels, height: y };
    }

    function plan() {
      const width = Math.max(300, box.clientWidth), labels = [];
      back.replaceChildren(); bars.replaceChildren();
      plot = null;
      let height;
      if (view === "open") {
        // Where the Dots view would put them, with the findings hidden among the rest.
        const laid = LAYOUTS.severity(grey.map((g) => g.d), cells, width, 420);
        const spot = new Map(laid.spots.map(([d, x, y, r]) => [d, { x, y, w: r * 2, h: r * 2, r, o: 1 }]));
        grey.forEach((g) => { g.to = spot.get(g.d); });
        nodes.forEach((n, i) => { const g = grey.length ? grey[(i * 7) % grey.length].to : { x: width / 2, y: 200, w: 8, h: 8, r: 4 }; n.to = { ...g, o: 0 }; });
        laid.labels.forEach((l) => labels.push(text(l.x, l.y, l.text, l.cls || "", l.anchor)));
        height = Math.max(laid.height, 300);
      } else if (view === "question") {
        const most = Math.max(1, ...questions.map((_, q) => nodes.filter((n) => n.m.q === q && !n.off).length));
        const step = Math.max(6.5, Math.min(13, 250 / Math.sqrt(most)));
        const groups = questions.map((q, i) => ({ title: q.title, items: nodes.filter((n) => n.m.q === i && !n.off).sort((a, b) => b.m.weight - a.m.weight || (a.m.t || 0) - (b.m.t || 0)) }))
          .filter((g) => g.items.length);
        groups.forEach((g) => { g.note = plural(g.items.length, "finding"); });
        const laid = heads(groups, width, 16, step, step * 0.84);
        for (const n of nodes) if (n.off) n.to = { x: width / 2, y: 20, w: 4, h: 4, r: 2, o: 0 };
        labels.push(...laid.labels);
        // Every other file waits in a band underneath.
        const across = Math.max(1, Math.floor((width - 20) / 9));
        grey.forEach((g, i) => { g.to = { x: 14 + (i % across) * 9, y: laid.height + 14 + Math.floor(i / across) * 9, w: 5.4, h: 5.4, r: 2.7, o: 0.9 }; });
        labels.push(text(10, laid.height, "Every other file: " + num(total), ""));
        height = laid.height + 30 + Math.ceil(grey.length / across) * 9;
      } else {
        const side = width > 760 ? 176 : 0, left = side + 10, right = width - 14, top = 48, lane = side ? 48 : 62, wide = right - left;
        const x = (t) => left + (t - domain[0]) / (domain[1] - domain[0]) * wide;
        const stripTop = top + questions.length * lane + 30, stripTall = 52;
        const sx = (t) => left + (t - full[0]) / (full[1] - full[0]) * wide;
        plot = { left, right, top, bottom: top + questions.length * lane, stripTop, stripTall, t: (px) => full[0] + (Math.max(left, Math.min(right, px)) - left) / wide * (full[1] - full[0]) };
        // Up close the labels are only times, so the day is written above them.
        if (domain[1] - domain[0] <= 2 * DAY) labels.push(text(left, 15, dayOf(domain[0]) === dayOf(domain[1]) ? sayDay(domain[0]) : sayTime(domain[0], false) + " to " + sayTime(domain[1], false), "strong small"));
        for (const [t, label] of ticks(domain[0], domain[1], Math.max(2, Math.floor(wide / 96)))) {
          back.append(svg("line", { x1: x(t), x2: x(t), y1: top - 6, y2: top + questions.length * lane, class: "inv-grid" }));
          labels.push(text(x(t), top - 14, label, "", "middle"));
        }
        let shown = 0;
        questions.forEach((q, i) => {
          const y = top + i * lane, mid = y + (side ? lane / 2 : lane / 2 + 8), mine = dated.filter((n) => n.m.q === i && !n.off);
          for (const n of dated) if (n.off && n.m.q === i) n.to = { x: Math.max(left - 30, Math.min(right + 30, x(n.m.t))), y: mid, w: 6, h: 6, r: 3, o: 0 };
          back.append(svg("rect", { x: 0, y, width, height: lane, class: "inv-lane" + (i % 2 ? " odd" : "") }));
          const inside = mine.filter((n) => n.m.t >= domain[0] && n.m.t <= domain[1]);
          shown += inside.length;
          if (side) labels.push(text(12, mid + 5, q.title, inside.length ? "strong" : "faint"), text(side - 6, mid + 5, inside.length ? num(inside.length) : "", "", "end"));
          else labels.push(text(8, y + 15, q.title + (inside.length ? "  " + num(inside.length) : ""), inside.length ? "strong small" : "faint small"));
          // Marks that would sit on top of each other share a column instead.
          const room = side ? lane - 12 : lane - 26;
          for (let a = 0; a < inside.length;) {
            let b = a + 1;
            while (b < inside.length && x(inside[b].m.t) - x(inside[a].m.t) < 8) b++;
            const k = b - a, tall = Math.max(2.5, Math.min(28, room / k - 2)), each = Math.min(tall + 2, room / k);
            for (let j = a; j < b; j++) inside[j].to = { x: x(inside[a].m.t), y: mid - (k * each - (each - tall)) / 2 + (j - a) * each + tall / 2, w: 6, h: tall, r: Math.min(3, tall / 2), o: 1 };
            a = b;
          }
          for (const n of mine) if (!inside.includes(n)) n.to = { x: n.m.t < domain[0] ? left - 30 : right + 30, y: mid, w: 6, h: 20, r: 3, o: 0 };
        });
        for (const n of nodes) if (n.m.t === null) n.to = { x: right, y: top - 20, w: 6, h: 6, r: 3, o: 0 };
        // Underneath: every file counted by day, over the whole stretch, with the part in view boxed.
        const days = model[series] || [], count = Math.max(8, Math.floor(wide / 7)), bins = new Array(count).fill(0), each = (full[1] - full[0]) / count;
        for (const [day, n] of days) {
          const at = Math.floor((timeOf(day) + DAY / 2 - full[0]) / each);
          if (at >= 0 && at < count) bins[at] += n;
        }
        const most = Math.max(1, ...bins), base = stripTop + stripTall;
        bins.forEach((n, i) => { if (n) { const tall = Math.max(2, n / most * (stripTall - 4)); bars.append(tip(svg("rect", { x: left + i * wide / count + 0.5, y: base - tall, width: Math.max(1, wide / count - 1), height: tall, class: series === "opened" ? "opened" : "" }), sayTime(full[0] + i * each, false) + (each > DAY ? " to " + sayTime(full[0] + (i + 1) * each, false) : ""), plural(n, "file") + (series === "opened" ? " last opened" : " last changed"))); } });
        back.append(svg("line", { x1: left, x2: right, y1: base + 0.5, y2: base + 0.5, class: "inv-grid" }));
        labels.push(text(side ? 12 : 8, side ? stripTop + stripTall / 2 + 5 : stripTop - 8, series === "opened" ? "Sensitive files opened" : series === "changes" ? "Changes in the journal, by day" : "Every file, by day", "small"),
          text(left, base + 18, sayTime(full[0], false), "small"), text(right, base + 18, sayTime(full[1], false), "small", "end"));
        // The other files fall into the days they were last changed.
        const filled = bins.map((n, i) => [i, n]).filter(([, n]) => n);
        grey.forEach((g, i) => {
          const [bin, n] = filled.length ? filled[(i * 13) % filled.length] : [i % count, 0];
          g.to = { x: left + (bin + 0.5) * wide / count, y: base - 2 - ((i * 7) % 10) / 10 * Math.max(2, n / most * (stripTall - 6)), w: 4, h: 4, r: 2, o: 0 };
        });
        const a = Math.max(left, sx(domain[0])), b = Math.min(right, sx(domain[1]));
        for (const [k, v] of Object.entries({ x: a, y: stripTop - 4, width: Math.max(3, b - a), height: stripTall + 8 })) brush.setAttribute(k, v);
        for (const [k, v] of Object.entries({ x: left, y: stripTop - 6, width: wide, height: stripTall + 12 })) hit.setAttribute(k, v);
        height = base + 30;
        on.range?.(domain[0], domain[1], domain[0] <= full[0] && domain[1] >= full[1], shown, domain[1] - domain[0] <= CLOSEST * 1.01);
      }
      stage.dataset.view = view;
      stage.setAttribute("viewBox", `0 0 ${width} ${height}`);
      stage.style.height = height + "px";
      stage.setAttribute("aria-label", view === "time" ? `${num(nodes.filter((n) => !n.off).length)} findings on a time line, in one row for each question.` : `${num(nodes.filter((n) => !n.off).length)} findings grouped by the question each one helps to answer.`);
      words.replaceChildren(...labels);
    }

    // The ring round the chosen finding, and the stretch of time it covers.
    function showPicked() {
      const n = nodes[picked], on_ = n && n.at && n.at.o > 0.5;
      ring.setAttribute("opacity", on_ ? 1 : 0);
      span.setAttribute("opacity", 0);
      if (!on_) return;
      for (const [k, v] of Object.entries({ x: n.at.x - n.at.w / 2 - 4, y: n.at.y - n.at.h / 2 - 4, width: n.at.w + 8, height: n.at.h + 8, rx: Math.min(n.at.r + 4, 7) })) ring.setAttribute(k, v);
      if (view !== "time" || n.m.from === null || !plot) return;
      const wide = plot.right - plot.left, x = (t) => Math.max(plot.left, Math.min(plot.right, plot.left + (t - domain[0]) / (domain[1] - domain[0]) * wide));
      const a = x(n.m.from), b = x(n.m.to);
      if (b - a < 3) return;
      for (const [k, v] of Object.entries({ x: a, y: n.at.y - 2, width: b - a, height: 4, opacity: 1, class: "inv-span q" + n.m.q })) span.setAttribute(k, v);
    }

    function draw(animate, slow) {
      plan();
      const all = [...grey, ...nodes], mine = ++run;
      const finish = () => { all.forEach((n) => put(n, n.to)); showPicked(); };
      if (!animate || calm() || all.length > 1500) return finish();
      const from = all.map((n) => n.at || { ...n.to, y: n.to.y + 30, o: 0 }), began = performance.now(), length = slow ? 900 : 650;
      const wait = all.map((_, i) => (slow ? i / all.length * 380 : 0));
      const frame = (now) => {
        if (mine !== run) return;
        let busy = false;
        all.forEach((n, i) => {
          const t = Math.max(0, Math.min(1, (now - began - wait[i]) / length)), k = 1 - Math.pow(1 - t, 3), a = from[i], b = n.to;
          if (t < 1) busy = true;
          put(n, { x: a.x + (b.x - a.x) * k, y: a.y + (b.y - a.y) * k, w: a.w + (b.w - a.w) * k, h: a.h + (b.h - a.h) * k, r: a.r + (b.r - a.r) * k, o: a.o + (b.o - a.o) * k });
        });
        showPicked();
        if (busy) requestAnimationFrame(frame);
      };
      requestAnimationFrame(frame);
      setTimeout(() => { if (mine === run) { run++; finish(); } }, length + 700); // a hidden tab gets no frames
    }
    // A line that passes once over the lanes as they fill.
    function scan() {
      if (calm() || !plot) return;
      const began = performance.now(), { left, right, stripTop } = plot;
      const frame = (now) => {
        const t = Math.min(1, (now - began) / 1000), x = left + (right - left) * t;
        for (const [k, v] of Object.entries({ x1: x, x2: x, y1: 38, y2: stripTop - 22, opacity: t < 0.85 ? 0.9 : (1 - t) / 0.15 * 0.9 })) sweep.setAttribute(k, v);
        if (t < 1 && stage.isConnected) requestAnimationFrame(frame);
      };
      requestAnimationFrame(frame);
      setTimeout(() => sweep.setAttribute("opacity", 0), 1300);
    }

    function show(name, animate = true) {
      const was = view;
      view = name === "time" && !full ? "question" : name;
      draw(animate, was === "open");
      if (view === "time" && was !== "time" && animate) scan();
    }
    function zoom(to, animate = true) {
      if (!full) return;
      const next = to === "all" ? [...full] : to === "week" ? busiest(7 * DAY) : to === "day" ? busiest(DAY) : [Math.min(to[0], to[1]), Math.max(to[0], to[1])];
      if (next[1] - next[0] < CLOSEST) { const mid = (next[0] + next[1]) / 2; next[0] = mid - CLOSEST / 2; next[1] = mid + CLOSEST / 2; }
      domain = next;
      if (view === "time") draw(animate);
    }
    // Wheel and drag redraw once a frame, without the marks gliding.
    const soon = () => { if (queued) return; queued = true; requestAnimationFrame(() => { queued = false; if (stage.isConnected && view === "time") draw(false); }); };
    // Show ``length`` of time from ``from``, kept inside the whole stretch.
    function move(from, length, animate) {
      const a = Math.max(full[0], Math.min(full[1] - length, from));
      if (a === domain[0] && a + length === domain[1]) return false;
      domain = [a, a + length];
      on.brushed?.("custom");
      if (animate) draw(true); else soon();
      return true;
    }
    // Closer (under 1) or wider (over 1), keeping the time ``at`` of the way across where it is.
    function scale(factor, at = 0.5, animate = true) {
      if (!full || view !== "time") return false;
      const length = domain[1] - domain[0], next = Math.max(CLOSEST, Math.min(full[1] - full[0], length * factor));
      return Math.abs(next - length) >= 1 && move(domain[0] + length * at - next * at, next, animate);
    }
    // Drag along the days to choose a stretch. A click moves the box there, and a double click shows everything.
    const px = (e) => e.clientX - stage.getBoundingClientRect().left;
    const py = (e) => e.clientY - stage.getBoundingClientRect().top;
    const across = (e) => (px(e) - plot.left) / (plot.right - plot.left);
    const overLanes = (e) => view === "time" && !!plot && px(e) >= plot.left && px(e) <= plot.right && py(e) >= plot.top - 34 && py(e) <= plot.bottom;
    stage.addEventListener("pointerdown", (e) => {
      const y = py(e);
      // On the lanes a drag moves along the time line. It only begins once the pointer has moved, so a click still picks a mark.
      if (overLanes(e) && e.button === 0) { pan = { x: px(e), from: domain[0], id: e.pointerId, moved: false }; return; }
      if (view !== "time" || !plot || y < plot.stripTop - 6 || y > plot.stripTop + plot.stripTall + 6 || px(e) < plot.left || px(e) > plot.right) return;
      stage.setPointerCapture(e.pointerId);
      drag = px(e);
      e.preventDefault();
    });
    stage.addEventListener("pointermove", (e) => {
      if (pan && plot) {
        const by = px(e) - pan.x, length = domain[1] - domain[0];
        if (!pan.moved && Math.abs(by) < 5) return;
        if (!pan.moved) { pan.moved = true; stage.setPointerCapture(pan.id); stage.classList.add("panning"); }
        move(pan.from - by / (plot.right - plot.left) * length, length, false);
        return;
      }
      if (drag === null || !plot) return;
      const a = Math.max(plot.left, Math.min(drag, px(e))), b = Math.min(plot.right, Math.max(drag, px(e)));
      brush.setAttribute("x", a); brush.setAttribute("width", Math.max(3, b - a));
    });
    const endPan = () => {
      if (!pan) return false;
      panned = pan.moved;
      pan = null;
      stage.classList.remove("panning");
      if (panned) setTimeout(() => { panned = false; }, 60);
      return true;
    };
    stage.addEventListener("pointercancel", () => { drag = null; endPan(); });
    // The click that ends a drag is not a click on whatever is under it.
    stage.addEventListener("click", (e) => { if (panned) { panned = false; e.stopPropagation(); e.preventDefault(); } }, true);
    stage.addEventListener("pointerup", (e) => {
      if (endPan()) return;
      if (drag === null || !plot) return;
      const a = drag, b = px(e);
      drag = null;
      on.brushed?.("custom");
      if (Math.abs(b - a) >= 5) return zoom([plot.t(a), plot.t(b)]);
      const wide = domain[1] - domain[0] >= full[1] - full[0] ? Math.min(3 * DAY, (full[1] - full[0]) / 4) : domain[1] - domain[0], mid = plot.t(a);
      zoom([mid - wide / 2, mid + wide / 2]);
    });
    hit.addEventListener("dblclick", () => { on.brushed?.("all"); zoom("all"); });
    stage.addEventListener("dblclick", (e) => { if (overLanes(e)) scale(0.25, across(e)); });
    // The wheel zooms when it starts over the lanes. A scroll of the page that passes over them carries on scrolling.
    let wheeled = 0, zooming = false;
    const page = box.ownerDocument;
    const seen = (e) => {
      if (!stage.isConnected) return page.removeEventListener("wheel", seen, true);
      const now = performance.now();
      if (now - wheeled > 300) zooming = stage.contains(e.target) && overLanes(e);
      wheeled = now;
    };
    page.addEventListener("wheel", seen, { capture: true, passive: true });
    stage.addEventListener("wheel", (e) => {
      if (!zooming || !overLanes(e)) return;
      const length = domain[1] - domain[0], sideways = e.shiftKey ? e.deltaY || e.deltaX : Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : 0;
      const lines = e.deltaMode === 1 ? 33 : e.deltaMode === 2 ? 400 : 1;
      if (sideways) { if (move(domain[0] + sideways * lines / (plot.right - plot.left) * length, length, false)) e.preventDefault(); return; }
      const factor = Math.exp(e.deltaY * lines * (e.ctrlKey ? 0.01 : 0.0022));
      // Wider than everything is left to the page, so it scrolls.
      if (scale(factor, across(e), false) || factor < 1 || e.ctrlKey) e.preventDefault();
    }, { passive: false });

    box.replaceChildren(stage);
    resized(box, () => draw(false));
    // Old system files stretch the line back for years. Start on the busiest week when most findings are in it.
    const inWeek = full && full[1] - full[0] > 30 * DAY ? busiest(7 * DAY) : null;
    return {
      hasDates: !!full,
      start: inWeek && dated.filter((n) => !n.off && n.m.t >= inWeek[0] && n.m.t <= inWeek[1]).length * 2 >= dated.filter((n) => !n.off).length ? "week" : "all",
      // The first drawing: the Dots view's clusters, then the findings pull out.
      open(name) {
        if (opened || calm()) { opened = true; return show(name, false); }
        opened = true;
        view = "open";
        draw(false);
        setTimeout(() => { if (stage.isConnected) { stage.classList.add("sorted"); show(name); } }, 700);
      },
      show, zoom,
      closer: () => scale(0.5), wider: () => scale(2),
      // Show ``length`` of time around ``mid`` (the middle of what is in view when not given), kept inside the whole stretch.
      span(length, mid) {
        if (!full || view !== "time") return;
        const next = Math.max(CLOSEST, Math.min(full[1] - full[0], length));
        move((mid === undefined || mid === null ? (domain[0] + domain[1]) / 2 : mid) - next / 2, next, true);
      },
      // Leave out every mark ``keep`` says no to. The stretch in view stays as it is.
      only(keep) { nodes.forEach((n) => { n.off = !keep(n.i); }); draw(opened); },
      series(name) { series = name; if (view === "time") draw(false); },
      // A finding outside the stretch in view: move along to it, as close as before, unless ``follow`` is off.
      pick(i, follow = true) {
        picked = i;
        const m = marks[i];
        if (follow && m && view === "time" && m.t !== null && (m.t < domain[0] || m.t > domain[1])) move(m.t - (domain[1] - domain[0]) / 2, domain[1] - domain[0], true);
        else showPicked();
      },
      checked(i, on_) { nodes[i].node.classList.toggle("checked", on_); },
    };
  }

  // Redraw when the box changes width, and stop once it has left the page.
  function resized(box, fn) {
    let width = box.clientWidth;
    box.watcher?.disconnect();
    box.watcher = new ResizeObserver(() => {
      if (box.clientWidth && Math.abs(box.clientWidth - width) > 4) { width = box.clientWidth; fn(); }
    });
    box.watcher.observe(box);
  }

  // -------------------------------------------------------------- year grid

  function yearGrid(box, rows, onPick) {
    const cells = readCells(rows).filter((c) => c.rule && c.severity >= 1), span = yearSpan(cells);
    const types = new Map();
    for (const c of cells) {
      const key = c.severity + c.rule;
      if (!types.has(key)) types.set(key, { rule: c.rule, severity: c.severity, files: 0, years: {} });
      const t = types.get(key);
      t.files += c.files;
      t.years[c.year] = (t.years[c.year] || 0) + c.files;
    }
    const list = [...types.values()].sort((a, b) => b.severity - a.severity || b.files - a.files);
    if (!span.length || !list.length) return box.replaceChildren(el("p", { className: "small" }, "This listing has no dates to show."));
    const band = (n) => Math.min(5, Math.floor(Math.log10(n)) + 1);
    let shown = 12;
    function draw() {
      const body = el("tbody");
      for (const t of list.slice(0, shown)) {
        body.append(el("tr", {}, el("th", { scope: "row" }, el("i", { className: "dot " + colour(t.severity) }), el("span", {}, t.rule)),
          ...span.map((y) => {
            const n = t.years[y];
            if (!n) return el("td", {});
            const b = el("button", { type: "button", className: "h" + band(n), tabIndex: -1, ariaLabel: `${t.rule}, ${y}: ${plural(n, "file")}`,
              onclick: () => onPick({ rule: t.rule, severity: t.severity, year: y }) });
            return el("td", {}, tip(b, plural(n, "file"), t.rule, "Last changed in " + y));
          }), el("td", { className: "n" }, num(t.files))));
      }
      const wide = Math.max(9, (box.clientWidth - 300) / span.length), every = [1, 2, 5, 10].find((n) => n * wide > 38) || 10;
      const table = el("table", { className: "heat" },
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "Type of data"), ...span.map((y) => el("th", { scope: "col" }, Number(y) % every ? "" : el("span", {}, y))), el("th", { scope: "col", className: "n" }, "Files"))), body);
      const first = table.querySelector("button");
      if (first) first.tabIndex = 0;
      // One tab stop, then arrow keys move between filled squares.
      table.onkeydown = (e) => {
        const move = { ArrowRight: [1, 0], ArrowLeft: [-1, 0], ArrowDown: [0, 1], ArrowUp: [0, -1] }[e.key];
        const cell = e.target.closest("td");
        if (!move || !cell) return;
        e.preventDefault();
        let x = cell.cellIndex, y = cell.parentNode.rowIndex, next = null;
        while (!next) {
          x += move[0]; y += move[1];
          const to = table.rows[y]?.cells[x];
          if (!to || !y || !x) return;
          next = to.querySelector("button");
        }
        e.target.tabIndex = -1;
        next.tabIndex = 0;
        next.focus();
      };
      box.replaceChildren(el("div", { className: "scroll" }, table),
        el("div", { className: "scale" }, el("span", {}, "Files:"), ...["1 to 9", "10 to 99", "100 to 999", "1,000 to 9,999", "10,000 or more"].map((t, i) => el("span", {}, el("i", { className: "h" + (i + 1) }), t))),
        list.length > 12 ? el("button", { type: "button", onclick: () => { shown = shown > 12 ? 12 : list.length; draw(); } }, shown > 12 ? "Show fewer types" : `Show all ${list.length} types`) : "");
    }
    draw();
    resized(box, draw);
  }

  // ---------------------------------------------------------- types of data

  function typeTable(box, rows, onPick) {
    const found = new Map();
    for (const [, severity, rule, files, bytes, folderOnly] of rows) {
      const key = severity + rule;
      if (!found.has(key)) found.set(key, { rule, severity, files: 0, bytes: 0, folderOnly: 0 });
      const t = found.get(key);
      t.files += files; t.bytes += bytes; t.folderOnly += folderOnly || 0;
    }
    const all = [...found.values()], body = [];
    if (!all.length) return box.replaceChildren(el("p", { className: "empty" }, "No files to show."));
    for (const s of LEVELS) {
      const list = all.filter((t) => t.severity === s).sort((a, b) => b.files - a.files);
      if (!list.length) continue;
      const most = list[0].files;
      body.push(el("tr", { className: "band" }, el("th", { colSpan: 5, scope: "rowgroup" }, el("i", { className: "dot " + colour(s) }), NAMES[s], el("small", {}, plural(sum(list.map((t) => t.files)), "file")))));
      for (const t of list) {
        const track = el("span", { className: "track" }), fill = el("i", { className: "fill " + colour(s) });
        fill.style.width = Math.max(0.6, Math.min(1, t.files / most) * 100) + "%";
        track.append(fill);
        body.push(el("tr", {}, el("td", {}, el("button", { type: "button", className: "name", onclick: () => onPick({ rule: t.rule, severity: s }) }, t.rule || "No type matched")),
          el("td", { className: "wide" }, t.rule ? track : ""), el("td", { className: "n" }, num(t.files)), el("td", { className: "n" }, t.rule ? num(t.folderOnly) : ""), el("td", { className: "n" }, size(t.bytes))));
      }
    }
    box.replaceChildren(el("table", { className: "files types" }, el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "Likely type of data"), el("th", {}), el("th", { scope: "col", className: "n" }, "Files"),
      tip(el("th", { scope: "col", className: "n" }, "Folder name only"), "Weaker matches", "Only the folder name matched, not the file name"), el("th", { scope: "col", className: "n" }, "Size"))), el("tbody", {}, ...body)));
  }

  // ------------------------------------------------------------- folder maps

  // Place circles touching each other, biggest first, around the middle.
  function pack(items, gap) {
    items.sort((a, b) => b.r - a.r);
    const done = [];
    for (const c of items) {
      const r = c.r + gap;
      let best = done.length ? null : [0, 0];
      if (done.length === 1) best = [done[0].r + gap + r, 0];
      let near = Infinity;
      for (let i = 0; done.length > 1 && i < done.length; i++) for (let j = i + 1; j < done.length; j++) {
        const a = done[i], b = done[j], ra = a.r + gap + r, rb = b.r + gap + r;
        const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy);
        if (d > ra + rb || d < Math.abs(ra - rb) || !d) continue;
        const k = (ra * ra - rb * rb + d * d) / (2 * d), h = Math.sqrt(Math.max(0, ra * ra - k * k));
        for (const side of [1, -1]) {
          const x = a.x + (dx * k - side * dy * h) / d, y = a.y + (dy * k + side * dx * h) / d, away = Math.hypot(x, y);
          if (away < near && done.every((o) => o === a || o === b || Math.hypot(o.x - x, o.y - y) >= o.r + gap + r - 1e-6)) { near = away; best = [x, y]; }
        }
      }
      [c.x, c.y] = best || [near, 0];
      done.push(c);
    }
    // Walk towards the furthest edge in smaller and smaller steps to find the middle.
    const reach = (c, x, y) => Math.hypot(c.x - x, c.y - y) + c.r;
    let cx = 0, cy = 0;
    for (let i = 2; done.length && i < 300; i++) {
      const far = done.reduce((a, b) => (reach(b, cx, cy) > reach(a, cx, cy) ? b : a)), d = Math.hypot(far.x - cx, far.y - cy) || 1;
      cx += (far.x + (far.x - cx) / d * far.r - cx) / i;
      cy += (far.y + (far.y - cy) / d * far.r - cy) / i;
    }
    const radius = Math.max(0, ...done.map((c) => reach(c, cx, cy)));
    for (const c of done) { c.x -= cx; c.y -= cy; }
    return radius;
  }

  // Lines for the note beside the pointer.
  const about = (n) => [plural(sum(n.files), "file") + ", " + size(sum(n.bytes)), ...LEVELS.slice(0, 3).map((s, i) => n.files[i] ? NAMES[s] + ": " + num(n.files[i]) : "")];

  // Folders as circles, two levels deep. ``open(seq)`` goes in, ``pick`` shows files.
  function bubbles(stage, data, by, { open, pick }) {
    const n = data.node, which = by === "files" ? 0 : 1, radius = (v) => Math.sqrt(v), gap = Math.sqrt(sum(n[by])) / 150;
    const specks = (counts, node) => LEVELS.map((s, i) => counts[i] ? { r: radius(counts[i]), severity: s, of: node } : null).filter(Boolean);
    const loose = data.types.slice(0, 30).map(([rule, severity, files, bytes]) => ({ r: radius([files, bytes][which]), severity, rule, files }));
    for (const s of LEVELS) {
      const rest = data.types.slice(30).filter((t) => t[1] === s);
      if (rest.length) loose.push({ r: radius(sum(rest.map((t) => t[2 + which]))), severity: s, rule: "", other: true, files: sum(rest.map((t) => t[2])) });
    }
    function build(node, depth) {
      let kids;
      const name = node.name;
      // Go straight through folders that hold nothing but one folder.
      while (depth && node.children.length === 1 && !node.own && !node.more) node = { ...node.children[0], name };
      if (depth === 2 || depth && !node.children.length && !node.more) kids = specks(node[by], node);
      else {
        kids = node.children.map((c) => build(c, depth + 1));
        if (node.more) {
          const more = { kids: specks(node.more[by], node), node: { ...node.more, name: plural(node.more.folders, "smaller folder"), group: true } };
          more.r = pack(more.kids, gap) + gap * 3;
          kids.push(more);
        }
        if (!depth) kids.push(...loose);
        else if (node.own) kids.push(...specks(node.own[which], node));
      }
      kids = kids.filter((k) => k.r > 0);
      return { kids, node, r: pack(kids, gap) + gap * (depth ? 3 : 2) };
    }
    const root = build(n, 0), across = Math.max(300, Math.min(stage.clientWidth || 640, Math.max(420, innerHeight - 310))), scale = across / 2 / (root.r || 1);
    const chart = svg("svg", { viewBox: `0 0 ${across} ${across}`, class: "bubbles arrive", role: "img", "aria-label": "Folders drawn as circles. The List view has the same folders as buttons." });
    chart.style.maxWidth = across + "px";
    const text = svg("g", { class: "names" });
    const zoomTo = (x, y, r) => new Promise((done) => {
      if (calm()) return done();
      const began = performance.now(), size = r * 2.1;
      const frame = (now) => {
        const t = Math.max(0, Math.min(1, (now - began) / 380)), k = t * t * (3 - 2 * t), w = across + (size - across) * k;
        chart.setAttribute("viewBox", `${(x - size / 2) * k} ${(y - size / 2) * k} ${w} ${w}`);
        if (t < 1) requestAnimationFrame(frame);
      };
      requestAnimationFrame(frame);
      setTimeout(done, 400);
    });
    (function paint(c, ox, oy, depth, into) {
      const x = ox + (c.x || 0) * scale, y = oy + (c.y || 0) * scale, r = c.r * scale;
      if (r < 0.6) return;
      if (c.kids) {
        const g = svg("g", { class: "ring depth" + depth + (c.node.group ? " group" : "") });
        g.append(svg("circle", { cx: x, cy: y, r }));
        into.append(g);
        if (depth) {
          tip(g, c.node.name, ...about(c.node), c.node.group ? "" : "Click to open");
          if (!c.node.group) g.addEventListener("click", async (e) => { e.stopPropagation(); hideTip(); await zoomTo(x, y, r); open(c.node.seq); });
        }
        for (const k of c.kids) paint(k, x, y, depth + 1, g);
        const px = depth === 1 ? 15 : 13, name = depth === 1 && r > 30 || depth === 2 && r > 44 ? fit(c.node.name, r * 1.7, px, 600) : "";
        if (name) text.append(svg("text", { x, y: depth === 1 ? y - r + Math.min(r * 0.42, 30) : y + 4, "font-size": px }, name));
      } else {
        const dot = svg("circle", { cx: x, cy: y, r, class: colour(c.severity) });
        into.append(dot);
        if (c.rule === undefined) return;
        const label = c.other ? "Other types" : c.rule || NAMES[c.severity];
        tip(dot, label, plural(c.files, "file") + " directly in this folder", c.other ? "" : "Click to see them");
        if (!c.other) {
          dot.classList.add("go");
          dot.addEventListener("click", () => pick({ direct: true, rule: c.rule, severity: c.severity }));
        }
        const name = r > 34 ? fit(label, r * 1.7, 13, 600) : "";
        if (name) text.append(svg("text", { x, y: y + 4, "font-size": 13 }, name));
      }
    })(root, across / 2, across / 2, 0, chart);
    chart.append(text);
    stage.replaceChildren(chart);
  }

  // Folders as columns, left to right. The taller the block, the more it holds.
  function blocks(stage, data, by, { open }) {
    const n = data.node, which = by === "files" ? 0 : 1, values = (c) => c[by];
    const width = Math.max(320, stage.clientWidth || 640), height = Math.max(440, innerHeight - 310), deep = width > 620 ? 4 : 3, col = width / deep;
    const chart = svg("svg", { viewBox: `0 0 ${width} ${height}`, class: "blocks arrive", role: "img", "aria-label": "Folders drawn as columns, left to right. The List view has the same folders as buttons." });
    chart.style.height = height + "px";
    function block(depth, y, h, name, counts, notes, go) {
      if (h < 1.5) return;
      const x = depth * col, tall = Math.max(1, h - 2), total = sum(counts), g = svg("g", { class: "block" + (go ? " go" : "") });
      g.append(svg("rect", { x, y, width: col - 3, height: tall, rx: Math.min(6, tall / 2), class: "face" }));
      let top = y;
      LEVELS.forEach((s, i) => {
        if (!counts[i]) return;
        const part = counts[i] / total * tall;
        g.append(svg("rect", { x, y: top, width: 10, height: part, class: colour(s) }));
        top += part;
      });
      const two = h > 46, line = y + Math.min(h / 2 + (two ? -4 : 5), 26);
      if (h > 20) g.append(svg("text", { x: x + 20, y: line, class: "strong" }, fit(name, col - 34, 14, 600)));
      if (two) g.append(svg("text", { x: x + 20, y: line + 19 }, fit(notes[0], col - 34, 13)));
      tip(g, name, ...notes, go ? "Click to open" : "");
      if (go) g.addEventListener("click", go);
      chart.append(g);
    }
    (function paint(node, depth, y, h) {
      block(depth, y, h, node.name || "All files", values(node), about(node), depth ? () => open(node.seq) : null);
      if (depth + 1 >= deep || !node.children.length && !node.more) return;
      const total = sum(values(node)) || 1;
      for (const c of node.children) { const part = sum(values(c)) / total * h; paint(c, depth + 1, y, part); y += part; }
      if (node.more) { const part = sum(values(node.more)) / total * h; block(depth + 1, y, part, plural(node.more.folders, "smaller folder"), values(node.more), about(node.more)); y += part; }
      if (node.own) block(depth + 1, y, sum(node.own[which]) / total * h, "Files in this folder", node.own[which], about({ files: node.own[0], bytes: node.own[1] }));
    })(n, 0, 0, height);
    stage.replaceChildren(chart);
  }

  // -------------------------------------------------------- command windows

  const WAYS = [
    { look: "ps", title: "Windows PowerShell", name: "PowerShell", best: "Best for Windows", prompt: "PS C:\\> ", shell: "ps",
      code: "Get-ChildItem -LiteralPath '{folder}' -Recurse -File -Force -ErrorAction SilentlyContinue | Select-Object FullName,Length,@{n='LastWriteTimeUtc';e={$_.LastWriteTimeUtc.ToString('s')}} | Export-Csv \"$env:TEMP\\listing.csv\" -NoTypeInformation -Encoding UTF8",
      note: "Makes listing.csv in your temp folder. Paste %TEMP% into the File Explorer address bar to find it." },
    { look: "cmd", title: "Command Prompt", name: "Command Prompt", prompt: "C:\\> ", shell: "cmd",
      code: "chcp 65001 >nul & dir \"{folder}\" /s /a-d /-c > \"%TEMP%\\listing.txt\"",
      note: "Use this if PowerShell is blocked. Makes listing.txt in your temp folder." },
    { look: "cmd", title: "Command Prompt", name: "Paths only", prompt: "C:\\> ", shell: "cmd",
      code: "chcp 65001 >nul & dir \"{folder}\" /s /b /a-d > \"%TEMP%\\listing.txt\"",
      note: "The smallest file, with no sizes or dates." },
    { look: "nix", title: "you@server: ~", name: "Linux or NAS", prompt: "you@server:~$ ",
      code: "printf 'Path\\tSize\\tModified\\n' > /tmp/listing.tsv; find /srv/share -type f -printf '%p\\t%s\\t%TY-%Tm-%Td %TH:%TM\\n' >> /tmp/listing.tsv",
      note: "Change /srv/share to your folder. Makes /tmp/listing.tsv." },
    { look: "ps", title: "Windows PowerShell", name: "$MFT from a forensic image", prompt: "PS C:\\> ",
      code: "MFTECmd.exe -f 'C:\\evidence\\$MFT' --csv 'C:\\evidence' --csvf mft.csv",
      note: "Covers a whole NTFS drive. Makes mft.csv in C:\\evidence." },
    { look: "ps", title: "Windows PowerShell", name: "Large or busy server", prompt: "PS C:\\> ", shell: "ps",
      code: "Unblock-File .\\Get-FileListing.ps1; .\\Get-FileListing.ps1 -Path '{folder}' -OutFile \"$env:TEMP\\listing.csv\"",
      note: "Runs at low priority and notes any folder it could not read. Get the script first:",
      link: ["Get-FileListing.ps1", "https://github.com/dandwhelan/trawlpiicheck/blob/main/tools/Get-FileListing.ps1"] },
  ];
  // Colour the command for reading. Copying uses the plain text.
  function paintCode(code) {
    const out = [];
    let last = 0;
    for (const m of code.matchAll(/'(?:[^']|'')*'|"[^"]*"|\s-{1,2}[A-Za-z]\w*|\s\/-?[a-z](?:-d)?(?=\s|$)|>>|[|;&>]|[A-Za-z][\w.-]*/g)) {
      const t = m[0].trimStart(), at = m.index + m[0].length - t.length;
      const kind = /^['"]/.test(t) ? "str" : /^[-/]/.test(t) ? "opt" : /^[|;&>]/.test(t) ? "sym" : "cmd";
      if (kind === "cmd" && !/(?:^|[|;&]\s)$/.test(code.slice(0, at))) continue; // a word in the middle of a command
      if (at > last) out.push(code.slice(last, at));
      out.push(el("span", { className: "t-" + kind }, t));
      last = at + t.length;
    }
    out.push(code.slice(last));
    return out;
  }
  function terminals(box, notes = {}) {
    const input = el("input", { value: "D:\\Share", spellcheck: false, autocomplete: "off" });
    const problem = el("p", { className: "small bad", role: "status" }), windows = [];
    const buttons = (look) => look === "nix" ? el("span", { className: "lights", ariaHidden: "true" }, el("i"), el("i"), el("i"))
      : el("span", { className: "winbuttons", ariaHidden: "true" }, el("i", {}, "\u2013"), el("i", {}, "\u25A1"), el("i", {}, "\u00D7"));
    for (const way of WAYS) {
      const pre = el("pre", { tabIndex: 0 }), copy = el("button", { type: "button", className: "term-copy", ariaLabel: "Copy the " + way.name + " command" });
      const label = (text, name) => copy.replaceChildren(icon(name), text);
      const w = { way, pre, copy, plain: "" };
      label("Copy", "copy");
      copy.onclick = async () => {
        try { await navigator.clipboard.writeText(w.plain); label("Copied", "tick"); copy.classList.add("done"); }
        catch { getSelection().selectAllChildren(pre.querySelector(".code")); label("Press Ctrl+C", "copy"); }
        setTimeout(() => { label("Copy", "copy"); copy.classList.remove("done"); }, 2000);
      };
      w.box = el("article", { className: "way" + (way.best ? " best" : "") },
        el("h3", {}, way.name, way.best ? el("span", { className: "badge" }, way.best) : ""),
        el("div", { className: "term " + way.look },
          el("div", { className: "term-bar" }, way.look === "nix" ? buttons("nix") : "", el("span", { className: "term-title" }, el("i", { className: "term-icon", ariaHidden: "true" }, way.look === "nix" ? "" : ">_"), way.title), way.look === "nix" ? "" : buttons("win")),
          pre, copy),
        el("p", { className: "small" }, notes[way.name] || way.note, " ", way.link ? el("a", { href: way.link[1], target: "_blank", rel: "noopener noreferrer" }, way.link[0]) : ""));
      windows.push(w);
    }
    function paint() {
      // Characters Windows does not allow in a path, plus % which cmd expands.
      const folder = input.value.trim(), bad = !folder || /["<>|?*%]/.test(folder);
      problem.textContent = bad ? "Enter a folder such as D:\\Share. It cannot contain \" < > | ? * or %." : "";
      for (const w of windows) {
        const off = bad && !!w.way.shell;
        w.copy.disabled = off;
        w.box.classList.toggle("off", off);
        if (off) continue;
        // A closing backslash would escape the quote in cmd; "D:\." means the same drive root.
        const safe = w.way.shell === "ps" ? folder.replace(/['\u2018\u2019\u201A\u201B]/g, "$&$&") : folder.endsWith("\\") ? folder + "." : folder;
        w.plain = w.way.code.replace("{folder}", () => safe);
        w.pre.replaceChildren(el("span", { className: "t-prompt" }, w.way.prompt), el("span", { className: "code" }, ...paintCode(w.plain)), el("span", { className: "cursor", ariaHidden: "true" }));
      }
    }
    input.oninput = paint;
    box.replaceChildren(el("label", { className: "target" }, el("span", {}, "Folder you want to list"), input), problem, el("div", { className: "ways" }, ...windows.map((w) => w.box)));
    paint();
  }

  // A number made from some text, for keeping a place without keeping the name. The worker has the same sum.
  function markOf(text) {
    let a = 0xdeadbeef, b = 0x41c6ce57;
    for (let i = 0; i < text.length; i++) { const c = text.charCodeAt(i); a = Math.imul(a ^ c, 2654435761); b = Math.imul(b ^ c, 1597334677); }
    a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909);
    b = Math.imul(b ^ (b >>> 16), 2246822507) ^ Math.imul(a ^ (a >>> 13), 3266489909);
    return 4294967296 * (2097151 & b) + (a >>> 0);
  }

  return { markOf, LEVELS, NAMES, noDate, timeOf, sayTime, sayLength, dayOf, investigate, el, svg, icon, tip, bar, choice, legend, splitBar, folderArt, fileArt, dots, yearGrid, typeTable, bubbles, blocks, terminals, resized, colour, num, size, sum, plural };
})();
