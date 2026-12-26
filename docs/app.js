"use strict";
// The website: reads a listing in a worker and hands it to the file browser in
// explorer.js. The listing itself stays in the worker.
(() => {
  // GitHub Pages cannot send a header that stops other sites framing this page.
  if (window.top !== window.self) {
    document.body.textContent = "Open this page in its own tab to use it.";
    return;
  }
  const RULES = window.JEB_RULES;
  const $ = (id) => document.getElementById(id);
  const { el, icon, num, size } = Visuals;
  // ``live`` is the listing that is open, which may be out of sight behind the start page. ``next`` is one being
  // read. ``pending`` is one from before a refresh that has not been read yet.
  let live = null, next = null, pending = null, nextId = 0;
  let sayTimer = 0, held = false;
  // What an import has to say is held, because the file browser clears this line at its first step.
  const say = (text, hold) => {
    if (!text && held) return;
    clearTimeout(sayTimer);
    held = !!(text && hold);
    $("message").textContent = text || "";
    $("message").hidden = !text;
    if (text) sayTimer = setTimeout(() => { held = false; say(""); }, hold ? 30000 : 12000);
  };

  // A blob: worker takes on this page's security policy. See worker.js.
  function workerUrl() {
    const url = URL.createObjectURL(new Blob(['"use strict";\nself.TRAWL_OPEN = (', window.TRAWL_UNPACK.toString(), ")();\n(", window.JEB_WORKER.toString(), ")();\n"], { type: "text/javascript" }));
    return url;
  }
  function startWorker(job) {
    const url = workerUrl(), w = new Worker(url);
    let started = false;
    w.onmessage = ({ data }) => {
      if (!started) { started = true; URL.revokeObjectURL(url); }  // some browsers load it late
      if (job === next || job === live) receive(job, data);
    };
    w.onerror = () => failed(job, "The reader stopped, most likely because the browser ran out of memory. Close other tabs, or split the listing.");
    return w;
  }

  const screen = (name) => { for (const id of ["start", "working", "browser"]) $(id).hidden = id !== name; };

  // Put a listing away for good: its worker and what is on the page.
  function dispose(job) {
    job.worker.terminate();
    for (const { reject } of job.waiting.values()) reject(new Error("Stopped"));
    job.waiting.clear();
    job.explorer?.close();
  }

  // ------------------------------------------------------------- history
  // Under a listing's first entry is one of this page's own, the start page. It has ``home`` so that
  // explorer.js leaves it alone. The listing's entries are { key, pos }.
  const HOME = { trawl: "start", home: true };
  const depth = () => {
    const state = history.state;
    if (state && typeof state.key === "string" && state.key.startsWith("explorer") && Number.isInteger(state.pos)) return state.pos + 1;
    return state && state.trawl === "in" ? 1 : 0;
  };
  let arrived = null, rewinding = null;
  // Go back down to the start page's entry. Nothing is drawn on the way.
  function toHome() {
    if (rewinding) return rewinding;
    const steps = depth();
    if (!steps) return Promise.resolve();
    rewinding = new Promise((done) => {
      const finish = () => { clearTimeout(late); arrived = rewinding = null; done(); };
      const late = setTimeout(finish, 1500);
      arrived = finish;
      history.go(-steps);
    });
    return rewinding;
  }
  // Where the open listing's own history stands.
  const position = () => { const s = live?.explorer?.snapshot?.(); return s ? (s.base || 0) + s.pos : 0; };

  // The start page in front of a listing that is still in memory.
  function setAside() {
    if (!live || $("browser").hidden) return;
    live.resumeAt = position();
    live.scroll = $("browser").querySelector(".main")?.scrollTop || 0;
    document.querySelector("dialog.story")?.close();
    const tip = $("tip");
    if (tip) tip.hidden = true;
    startPage();
    keep();
    scrollTo(0, 0);
  }
  function showListing() {
    screen("browser");
    const main = $("browser").querySelector(".main");
    if (main) main.scrollTop = live.scroll || 0;
    if (live.forgotten) { live.forgotten = false; keepHandles(live); }
    keep();
  }
  function goBackIn() {
    const job = live;
    if (!depth()) history.go((job.resumeAt || 0) + 1);
    // If the browser no longer has the entry, show the listing all the same.
    setTimeout(() => { if (live === job && !next && $("browser").hidden) showListing(); }, 700);
  }

  addEventListener("popstate", (e) => {
    const steps = depth();
    if (arrived) {
      if (!steps) { e.stopImmediatePropagation(); arrived(); }
      return;
    }
    if (next) {
      // Forward to the listing underneath while another is being read: show it and stop reading.
      if (live && steps) { dropNext(); showListing(); }
    } else if (live) {
      if (!steps) setAside();
      else if ($("browser").hidden) {
        // One press of Forward goes all the way to where they were.
        const more = (live.resumeAt || 0) - (steps - 1);
        if (more > 0) { e.stopImmediatePropagation(); history.go(more); }
        else showListing();
      }
    } else if (steps) {
      toHome(); // an entry left by a listing that is gone
    }
  }, true);

  // ------------------------------------------------------------- keeping the place

  const restorable = (job) => job.saved && (!job.real || job.stored);
  const askFirst = (e) => { e.preventDefault(); e.returnValue = ""; };
  // The browser asks before leaving only when a refresh or a return could not bring the listing back.
  function guardLeaving() {
    if (live && !restorable(live)) addEventListener("beforeunload", askFirst);
    else removeEventListener("beforeunload", askFirst);
  }
  function keep() {
    if (live && !live.forgotten) {
      live.saved = Remember.write({ v: 1, label: live.label, made: live.made, real: live.real, handles: !!live.stored,
        aside: $("browser").hidden, used: live.used, place: live.place });
      if (live.stored && Date.now() - live.touched > 36e5) { live.touched = Date.now(); Remember.handles.put(live.handles); }
      if (live.listed && !listing) listing = setTimeout(() => { listing = 0; if (live) enlist(live); }, 3000);
    }
    guardLeaving();
  }
  // The list of what was opened before. A listing is on it once its files have been looked at again.
  let recents = [], listing = 0, asking = null, allRows = false;
  const idOf = (job) => job.real ? job.real.print + "|" + (job.made ? "made" : "") : "";
  const enlist = (job) => job.listed ? Remember.recent.put({ id: idOf(job), when: Date.now(), label: job.label, made: job.made, real: job.real,
    used: job.used, place: Remember.trim(job.place), handles: job.stored || job.pointed ? job.handles : null }) : Promise.resolve(false);
  // Keep the pointers to the files, but only if reading them again gives the same files. Some browsers leave
  // files out of a folder, shortcuts among them.
  async function keepHandles(job) {
    let same = false;
    if (job.real && job.handles) {
      try { same = Remember.print(await Remember.filesFrom(job.handles)) === job.real.print; } catch { /* cannot be read again */ }
    }
    if (live !== job || job.forgotten) return;
    const stored = same && await Remember.handles.put(job.handles);
    if (!stored) await Remember.handles.drop();
    if (live !== job) return;
    if (job.forgotten) { Remember.handles.drop(); return; }
    job.stored = job.pointed = !!stored;
    job.listed = !!job.real;
    job.touched = Date.now();
    enlist(job);
    keep();
  }
  addEventListener("pagehide", () => {
    if (!live || live.forgotten) return;
    if (live.place && live.explorer?.snapshot) live.place = live.explorer.snapshot();
    keep();
    enlist(live);
  });

  // ------------------------------------------------------------- the card on the start page

  const carryNow = el("div", { className: "carry-now" }), carryList = el("div", { className: "carry-list" });
  $("carry").append(carryNow, carryList);
  const showCarry = () => { $("carry").hidden = !carryNow.childNodes.length && !carryList.childNodes.length; };
  function card(label, words, buttons) {
    carryNow.replaceChildren(el("h2", {}, "Carry on with ", el("span", {}, label)), el("p", { role: "status" }, words),
      el("div", { className: "carry-buttons" }, ...buttons.map(([text, act], i) => el("button", { type: "button", className: i === buttons.length - 1 ? "second-button" : "main-button", onclick: act }, text))));
    showCarry();
    drawList();
  }
  const noCard = () => { carryNow.replaceChildren(); showCarry(); drawList(); };

  const ago = (when) => {
    const minutes = Math.round((Date.now() - when) / 6e4), hours = Math.round(minutes / 60), days = Math.round(hours / 24);
    return minutes < 2 ? "just now" : minutes < 60 ? `${minutes} minutes ago` : hours < 2 ? "an hour ago" : hours < 24 ? `${hours} hours ago` : days < 2 ? "yesterday" : `${days} days ago`;
  };
  // What was opened before, under the card: a press opens it where it was left.
  function drawList() {
    const own = live ? idOf(live) : pending ? idOf(pending) : "", rows = recents.filter((r) => r.id !== own), few = 3;
    if (!rows.length) { carryList.replaceChildren(); showCarry(); return; }
    const on = carryNow.childNodes.length;
    const row = (was) => {
      const said = el("p", { className: "small", role: "status" }), more = el("div", { className: "carry-buttons" }), item = el("li", {});
      const tell = (words, buttons) => {
        said.textContent = words;
        more.replaceChildren(...buttons.map(([text, act]) => el("button", { type: "button", className: "second-button", onclick: act }, text)));
        if (!said.isConnected) item.append(said, more);
      };
      const files = was.real.count;
      item.append(el("button", { type: "button", className: "carry-open", onclick: () => resume(true, was, tell) },
        el("b", {}, was.label), el("small", {}, `${files > 1 ? num(files) + " files, " : ""}${size(+was.real.print.split(".")[1])}, opened ${ago(was.when)}`)),
      el("button", { type: "button", className: "round", title: "Forget this", ariaLabel: "Forget " + was.label, onclick: () => forgetOne(was) }, icon("close")));
      return item;
    };
    carryList.replaceChildren(
      el("div", { className: "carry-top" }, el(on ? "h3" : "h2", {}, "Opened before"), el("button", { type: "button", className: "link", onclick: forgetAll }, "Forget all")),
      el("ul", {}, ...rows.slice(0, allRows ? rows.length : few).map(row)),
      ...(rows.length > few && !allRows ? [el("button", { type: "button", className: "link", onclick: () => { allRows = true; drawList(); } }, `Show ${rows.length - few} more`)] : []));
    showCarry();
  }
  async function readList() {
    // A made-up break-in from before Trawl DFIR Kit was a tool of its own is only there now.
    recents = (await Remember.recent.list()).filter((r) => !r.made?.story);
    drawList();
  }
  async function forgetOne(was) {
    recents = recents.filter((r) => r !== was);
    drawList();
    await Remember.recent.drop(was.id);
  }
  function forgetAll() {
    if (live) live.listed = false;
    recents = [];
    drawList();
    Remember.recent.clear();
  }

  function startPage() {
    screen("start");
    if (live) card(live.label, "It is still open in this tab, where you left it.", [["Carry on", goBackIn], ["Forget this", forgetIt]]);
    else if (pending) offer();
    else noCard();
    readList();
  }

  function forgetIt() {
    const was = live || pending;
    Remember.forget();
    if (was && was.real) {
      was.listed = false;
      recents = recents.filter((r) => r.id !== idOf(was));
      Remember.recent.drop(idOf(was));
    }
    pending = null;
    if (live) dispose(live);
    live = null;
    noCard();
    guardLeaving();
    toHome();
  }

  // Everything this page keeps, in one go. ``settings`` is the countries, colours and tour too.
  async function clearOut(settings) {
    if (next) dropNext();
    if (live) live.listed = false;
    recents = [];
    forgetIt();
    const gone = await Remember.wipe(settings);
    if (settings) {
      countries = RULES.defaultRegions;
      for (const box of $("countries").querySelectorAll("input")) box.checked = countries.includes(box.value);
      showCountries();
      Look.pick("");
    }
    held = false;
    startPage();
    scrollTo(0, 0);
    say(gone ? "Cleared. Trawl keeps nothing of what you opened in this browser." : "The browser did not let go of the list. Close the other tabs that have Trawl open, then try again.", true);
  }
  function askToClear() {
    const too = el("input", { type: "checkbox" }), box = el("dialog", { className: "story space" });
    const listed = recents.length, open = live && live.label;
    box.append(el("h2", {}, "Clear what Trawl keeps"),
      el("p", {}, "A zip is unpacked inside the browser, not into a folder. The space it takes is given back when you open something else or close the tab."),
      el("ol", {},
        open ? el("li", {}, el("span", {}, el("b", {}, open), el("small", {}, "Open now. It will be closed, with the folders you ticked. Save review keeps those."))) : "",
        el("li", {}, el("span", {}, el("b", {}, "Opened before"), el("small", {}, listed ? `${num(listed)} on the list, with where you were in each` : "Nothing on the list"))),
        el("li", {}, el("label", { className: "check" }, too, el("span", {}, el("b", {}, "My settings too"), el("small", {}, "Countries, colours and whether the tour was offered"))))),
      el("p", {}, "The files you opened and anything you downloaded are ordinary files, and often the largest. Trawl cannot delete those, so do that yourself."),
      el("div", { className: "review-buttons" },
        el("button", { type: "button", className: "main-button", onclick: () => { box.close(); clearOut(too.checked); } }, "Clear it all"),
        el("button", { type: "button", onclick: () => box.close() }, "Cancel")));
    box.addEventListener("close", () => box.remove());
    document.body.append(box);
    box.showModal();
  }


  // How it works, in three steps: shown the first time somebody comes here, and from the link at the top after that.
  // It says where to go, and can start the tour on made-up files. Closing it in any way counts as an answer.
  const STEPS = [
    ["Make a list of the files", "One command does it, on Windows, Linux or a NAS. It copies names, sizes and dates, and opens nothing. The start page has each command, under How to get a listing."],
    ["Drop it on this page", "It is read inside this tab. Nothing is uploaded."],
    ["Start with the red folders", "Red is where the names look most sensitive. Open one to see which files and why, untick what does not matter, then download the list."]];
  function welcome() {
    const box = el("dialog", { className: "story welcome" });
    box.append(el("h2", {}, "How Trawl works"), el("p", {}, "It shows where personal data is likely to be on a server or drive, from the names of the files alone."),
      el("ol", {}, ...STEPS.map(([title, words], i) => el("li", {}, el("b", { ariaHidden: "true" }, String(i + 1)), el("strong", {}, title), el("span", {}, words)))),
      el("div", { className: "review-buttons" },
        el("button", { type: "button", className: "main-button", onclick: () => { box.close(); load({ made: {}, tour: true }); } }, "Show me on made-up files"),
        el("button", { type: "button", onclick: () => box.close() }, "Skip")),
      el("p", { className: "small" }, "How it works, at the top of the start page, brings this back."));
    box.addEventListener("close", () => { Explorer.toured.mark(); box.remove(); });
    document.body.append(box);
    box.showModal();
  }

  const DENIED = "The browser did not allow it. Press Carry on to try again.";
  // The card for a listing from before a refresh, in whichever state it is.
  function offer(words) {
    const was = pending, forget = ["Forget this", forgetIt];
    if (!was.real || was.handles) card(was.label, words || (was.real ? "The browser may ask if this page can read it again." : "It is made up, so there is nothing to choose."), [["Carry on", () => resume(true)], forget]);
    else card(was.label, words || chooseAgain(was), [[was.real.count > 1 ? "Choose the files" : "Choose the file", () => pick()], forget]);
  }
  const chooseAgain = (was) => was.real.count > 1
    ? "This browser cannot reopen these for you. Choose or drop the same files or folder again to carry on where you were."
    : "This browser cannot reopen it for you. Choose the same file again to carry on where you were.";

  const madeFiles = (made) => {
    if (!made) return [];
    const file = window.JEB_SAMPLE.file();
    return [{ file, path: file.name }];
  };

  // Read a listing from before a refresh again. ``clicked`` is true from the card's button, when the browser
  // may be asked for permission. One from the list brings ``tell``, which says what went wrong in its own row.
  async function resume(clicked, was = pending, tell = null) {
    if (!was) return;
    asking = was;
    let real = [], handles = null;
    const stale = () => asking !== was || next || (!tell && (pending !== was || live));
    const trouble = (words, buttons) => tell ? tell(words, buttons) : card(was.label, words, [...buttons, ["Forget this", forgetIt]]);
    if (was.real) {
      handles = tell ? was.handles : was.handles ? await Remember.handles.get() : null;
      if (stale()) return;
      if (!handles) {
        if (tell) tell(chooseAgain(was), [[was.real.count > 1 ? "Choose the files" : "Choose the file", () => pick()]]);
        else { was.handles = false; offer(); }
        return;
      }
      const may = await Remember.allowed(handles, clicked);
      if (stale()) return;
      if (!may) {
        if (tell) tell("The browser did not allow it.", [["Try again", () => resume(true, was, tell)]]);
        else offer(clicked ? DENIED : "");
        return;
      }
      try { real = await Remember.filesFrom(handles); } catch (e) {
        if (!stale()) trouble(e && e.name === "NotFoundError"
          ? "It could not be found. It may have been moved, renamed or deleted since you were last here."
          : "It could not be read. It may be in use, or the drive it is on may be gone.",
          [["Try again", () => resume(true, was, tell)]]);
        return;
      }
      if (stale()) return;
      if (Remember.print(real) !== was.real.print) {
        trouble("It has changed since you were last here, so your earlier place cannot be used.",
          [["Open it as it is now", () => { Remember.recent.drop(idOf(was)); load({ real, handles, made: was.made }); }]]);
        return;
      }
    }
    load({ real, handles, made: was.made, was });
  }

  // Files someone has just chosen or dropped. After a refresh they may be the ones from before.
  async function chosenFiles(real, handles) {
    if (!real.length) return;
    if (real.length === 1 && await isReview(real[0]).catch(() => false)) {
      if (live && !$("browser").hidden) return putReview(real[0].file);
      return say("This is a saved review. Open its listing first, then choose Load review.");
    }
    const was = !live && pending && pending.real ? pending : null;
    const print = Remember.print(real), known = recents.find((r) => !r.made && r.real.print === print);
    // One from the list goes back to its place too, unless it was asked for with other countries or records this time.
    const alike = known && (asking === known || JSON.stringify(known.used) === JSON.stringify({ countries, deleted: $("deleted").checked }));
    if (was && print === was.real.print) load({ real, handles, made: was.made, was });
    else if (alike && known.place && !(live && idOf(live) === known.id)) load({ real, handles, was: known, note: "You have opened this before, so this is where you left it." });
    else load({ real, handles, note: was ? "This is not the same file as before, so your earlier place was not used." : "" });
  }

  // ------------------------------------------------------------- reading

  // ``real`` is the files that were chosen, as { file, path }, and ``handles`` points to all of them or is null.
  // ``made`` is the made-up listing they are on top of, if any. ``was`` is what to carry on from.
  function load({ real = [], handles = null, made = null, was = null, note = "", tour = false }) {
    const files = [...madeFiles(made), ...real];
    if (!files.length) return;
    say("");
    document.querySelector("dialog.welcome")?.close();
    const fromListing = !!(live && !$("browser").hidden) || !!next?.fromListing;
    if (live && !$("browser").hidden) live.resumeAt = position();
    dropNext();
    if (live) enlist(live);
    if (was) {
      countries = was.used.countries.filter((code) => known.has(code));
      for (const box of $("countries").querySelectorAll("input")) box.checked = countries.includes(box.value);
      showCountries();
      $("deleted").checked = !!was.used.deleted;
    }
    const name = files[0].file.name + (files.length > 1 ? ` and ${num(files.length - 1)} more` : "");
    const top = real[0]?.path.split("/")[0], folder = real[0]?.path.includes("/") && real.every((f) => f.path.startsWith(top + "/"));
    const job = {
      files, made, name, handles, note, fromListing,
      label: made ? "the made-up data" : folder ? top : name,
      real: real.length ? { count: real.length, print: Remember.print(real) } : null,
      start: tour ? "tour" : "",
      used: { countries: [...countries], deleted: $("deleted").checked },
      // Pointers that have just been read back are already kept. One from the list has an ``id``: it is new to this tab.
      stored: !!(was && handles && !was.id), touched: Date.now(),
      place: was && was.place ? was.id ? { ...was.place, key: "explorer" + Date.now() + Math.random() } : was.place : null,
      waiting: new Map(), custom: false, explorer: null,
    };
    next = job;
    if (fromListing) toHome();
    job.worker = startWorker(job);
    screen("working");
    scrollTo(0, 0);
    $("announce").textContent = "";
    $("progress").value = 0;
    $("progress-text").textContent = "Opening";
    $("progress-needs").textContent = "";
    $("working-name").textContent = name;
    // Rules and detectors that belong to a country only run when it is ticked.
    const on = new Set(countries), use = (x) => !x.region || on.has(x.region);
    const rules = { ...RULES, patterns: RULES.patterns.filter(use), detectors: RULES.detectors.filter(use), folderDetectors: RULES.folderDetectors.filter(use) };
    job.worker.postMessage({ type: "load", files, rules, includeDeleted: job.used.deleted });
  }

  function dropNext() {
    if (next) dispose(next);
    next = null;
  }
  function cancel() {
    const job = next;
    if (!job) return;
    dropNext();
    startPage();
    if (live && job.fromListing) goBackIn();
  }
  function failed(job, message) {
    if (job === next) dropNext();
    else if (job === live) { dispose(live); live = null; pending = Remember.read(); toHome(); }
    else return;
    startPage();
    guardLeaving();
    held = false;
    say(message);
  }

  // The chosen countries are remembered in this browser only.
  const known = new Set(RULES.regions.map(([code]) => code));
  let countries = RULES.defaultRegions;
  try {
    const saved = JSON.parse(localStorage.getItem("jeb-countries"));
    if (Array.isArray(saved)) countries = saved.filter((code) => known.has(code));
  } catch { /* storage is off, or holds something else */ }
  function showCountries() {
    const names = RULES.regions.filter(([code]) => countries.includes(code)).map(([, name]) => name);
    $("countries-now").textContent = names.length ? names.join(", ") : "none, general terms only";
  }
  for (const continent of new Set(RULES.regions.map((r) => r[2]))) {
    const group = el("fieldset", {}, el("legend", {}, continent));
    for (const [code, name, where] of RULES.regions) {
      if (where !== continent) continue;
      const box = el("input", { type: "checkbox", value: code, checked: countries.includes(code) });
      box.onchange = () => {
        countries = RULES.regions.map(([c]) => c).filter((c) => c === code ? box.checked : countries.includes(c));
        try { localStorage.setItem("jeb-countries", JSON.stringify(countries)); } catch { /* not remembered */ }
        showCountries();
      };
      group.append(el("label", { className: "check" }, box, name));
    }
    $("countries").append(group);
  }
  showCountries();


  // What reading takes, when it is a lot. No browser says how much memory is free, and only some say about how much there is.
  function roomFor(bytes) {
    const gb = bytes / 1e9, has = navigator.deviceMemory || 0;
    return gb < 1 ? "" : `This needs about ${gb.toFixed(gb < 10 ? 1 : 0)} GB of memory.`
      + (has && gb > has / 3 ? " That may be a lot for this computer. If it slows down or stops, close other programs and try again." : "");
  }
  function receive(job, data) {
    if (data.type === "progress") {
      if (job !== next) return;
      $("progress").value = data.fraction;
      if (data.needs) $("progress-needs").textContent = roomFor(data.needs);
      $("progress-text").textContent = data.sorting ? "Sorting " + num(data.files) + " files into folders"
        : (data.what ? data.what + ". " : "") + Math.floor(data.fraction * 100) + "% done" + (data.files ? ", " + num(data.files) + " files" : "");
    } else if (data.type === "error") {
      failed(job, data.message);
    } else if (data.type === "done") {
      if (job === next) browse(job, data.summary);
    } else {
      const reply = job.waiting.get(data.id);
      job.waiting.delete(data.id);
      if (!reply) return;
      if (data.error) reply.reject(new Error(data.error));
      else reply.resolve(data.result);
    }
  }

  function ask(type, args) {
    return new Promise((resolve, reject) => {
      if (!live) return reject(new Error("Stopped"));
      const id = ++nextId;
      live.waiting.set(id, { resolve, reject });
      live.worker.postMessage({ type, id, ...args });
    });
  }

  const tick = async (seq, on) => { const job = live, { custom } = await ask("tick", { seq, on }); job.custom = custom; };
  const source = {
    folders: (o) => ask("folders", o),
    map: (o) => ask("map", o),
    cells: (o) => ask("cells", o),
    hot: (o) => ask("hot", o),
    files: ({ offset, limit, ...filters }) => ask("files", { filters, offset, limit }),
    ticked: () => !!live?.custom,
    tick: (f, on) => tick(f.seq, on),
    tickAll: (on) => tick(0, on),
    index: () => ({ rows: [...RULES.patterns, ...RULES.detectors, ...RULES.folderDetectors], countries: RULES.regions, on: live?.used.countries || countries }),
    // The confidence bar: with a number it is moved there. Either way, where it is and what it leaves out.
    bar: (level) => ask("bar", { level }),
    choices: async (o) => { const job = live, got = await ask("choices", o); job.custom = got.custom; return got; },
  };

  async function browse(job, s) {
    const { name } = job;
    // Only now is the listing before this one let go.
    const old = live;
    live = null;
    if (old) dispose(old);
    // The browser's entries from before a refresh still work if they belong to the place being put back.
    const sameEntries = !!job.place?.key && history.state?.key === job.place.key;
    if (!sameEntries) await toHome();
    if (next !== job) return;
    next = null;
    live = job;
    pending = null;
    noCard();
    if (!sameEntries) {
      if (!depth()) history.replaceState(HOME, "");
      history.pushState({ trawl: "in" }, "");
    }
    $("announce").textContent = "Results ready. " + num(s.files) + " files, " + num(s.high) + " high sensitivity.";
    screen("browser");
    job.explorer = Explorer.open($("browser"), source, {
      say, start: job.start, resume: job.place,
      changed: (snapshot) => { if (live !== job) return; job.place = snapshot; keep(); },
      // What was done by hand, saved to a file and put back from one.
      review: { save: () => saveReview(name), load: () => $("review").click() },
      clear: askToClear,
      left: [el("span", { className: "brand" }, el("button", { type: "button", className: "to-home", title: "Home", onclick: goHome }, Visuals.logo(), "Trawl"), el("small", { title: name }, name)),
        el("button", { type: "button", className: "home", title: "Home: the start page, to open something else. What is open now waits for you there.", onclick: goHome }, icon("home"), "Home")],
      right: [
        Explorer.menu("Download", "download", [
          ["Files here and below", () => download("files"), "CSV of this folder or search, without folders left out"],
          ["Folder summary", () => download("folders"), "CSV of every ticked folder. These hold file names, so store them safely."],
          ["Save review", () => saveReview(name), "The folders you ticked, in one small file, to carry on from later or hand to a colleague"],
          ["Load review", () => $("review").click(), "Put back a review that was saved, once its listing is open"],
          ["Offline copy", () => offline(name), "One HTML file with this view inside, to open without internet. It holds every file name."]]),
      ],
    });
    keep();
    keepHandles(job);
    say([job.note, ...(s.warnings.length ? [`Read as ${s.format}.`, ...s.warnings] : [])].filter(Boolean).join(" "), true);
  }

  // The start page, with the listing held until another is opened. A refresh no longer brings it back, but it stays
  // on the list of what was opened before.
  function goHome() {
    if (live.explorer?.snapshot && live.place) live.place = live.explorer.snapshot();
    enlist(live);
    held = false;
    say("");
    live.forgotten = true;
    live.stored = live.saved = false;
    Remember.forget();
    guardLeaving();
    if (depth()) history.go(-depth());
    else setAside();
  }


  function saveAs(blob, name) {
    const a = el("a", { href: URL.createObjectURL(blob), download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  }


  async function saveReview(name) {
    held = false;
    say("");
    try {
      saveAs(await ask("review", { name }), "trawl-review-" + new Date().toISOString().slice(0, 10) + ".json");
      say("Review saved. It holds the folders you ticked, as numbers, and the name of this listing.", true);
    } catch (e) { if (e.message !== "Stopped") say(e.message); }
  }
  // A saved review from another listing is not put on this one without asking.
  const sureOf = (got) => new Promise((done) => {
    const finish = (yes) => { box.close(); box.remove(); done(yes); };
    const box = el("dialog", { className: "story" }, el("h2", {}, "This review is from another listing"),
      el("p", {}, "It was saved from ", el("b", {}, got.name || "a listing with no name"), ` (${num(got.files)} files${got.saved ? ", " + got.saved.slice(0, 10) : ""}). `,
        "The folders ticked in it may not be here."),
      el("div", { className: "review-buttons" }, el("button", { type: "button", onclick: () => finish(true) }, "Load it anyway"),
        el("button", { type: "button", className: "main-button", autofocus: true, onclick: () => finish(false) }, "Cancel")));
    box.addEventListener("cancel", () => finish(false));
    document.body.append(box);
    box.showModal();
  });
  async function putReview(file) {
    if (!file || !live) return;
    const job = live;
    held = false;
    say("");
    try {
      if (file.size > 2e7) throw new Error("That file is too big to be a saved review.");
      const text = await file.text();
      let got = await ask("restore", { text });
      if (got.other) {
        if (!(await sureOf(got)) || live !== job) return;
        got = await ask("restore", { text, sure: true });
      }
      job.custom = got.custom;
      await job.explorer.restored();
      say("Review loaded" + (got.ticked ? `: ${num(got.ticked)} folder ${got.ticked === 1 ? "choice" : "choices"}` : "") + "."
        + (got.marks ? " It also has marks made in Investigate, which are for Trawl DFIR Kit." : ""), true);
    } catch (e) { if (e.message !== "Stopped") say(e.message); }
  }
  // Somebody may drop a saved review where a listing goes.
  const isReview = async ({ file }) => /\.json$/i.test(file.name) && file.size < 2e7 && (await file.slice(0, 200).text()).includes('"what": "Trawl review"');

  async function download(kind) {
    say("");
    try { saveAs(await ask("csv", { kind, filters: live.explorer.filters() }), "triage-" + kind + ".csv"); }
    catch (e) { if (e.message !== "Stopped") say(e.message); }
  }

  // The page an offline copy is made from is only fetched when one is asked for.
  let offlinePage = null;
  const offlineParts = () => offlinePage || (offlinePage = new Promise((resolve, reject) => {
    const script = el("script", { src: "offline.js" });
    script.onload = () => resolve(window.JEB_OFFLINE);
    script.onerror = () => { offlinePage = null; script.remove(); reject(new Error("The offline page could not be loaded. Check the connection and try again.")); };
    document.head.append(script);
  }));

  // One HTML file: the file browser with the ticked folders' results inside it.
  async function offline(name) {
    say("Making the offline copy.");
    try {
      const [head, tail] = await offlineParts();
      const used = live?.used.countries || countries;
      const names = RULES.regions.filter(([code]) => used.includes(code)).map(([, n]) => n);
      const { data, files } = await ask("pack", { name, countries: names });
      saveAs(new Blob([head, data, tail], { type: "text/html" }), "trawl-offline.html");
      say("Offline copy saved with " + num(files) + " files. It holds every file name, so store it safely.");
    } catch (e) { if (e.message !== "Stopped") say(e.message); }
  }

  const chosen = (input) => [...input.files].map((file) => ({ file, path: file.webkitRelativePath || file.name }));
  $("file").onchange = () => { const files = chosen($("file")); $("file").value = ""; chosenFiles(files, null); };
  $("clear").onclick = askToClear;
  $("how").onclick = welcome;
  $("review").onchange = () => { const file = $("review").files[0]; $("review").value = ""; putReview(file); };

  // Where the browser can, files are chosen in a way that lets them be read again after a refresh. The plain
  // file inputs are used everywhere else.
  let useInput = !(window.showOpenFilePicker && window.isSecureContext);
  async function pick() {
    const input = $("file");
    if (useInput) return input.click();
    let handles, files;
    try {
      handles = await showOpenFilePicker({ multiple: true });
    } catch (e) {
      // Cancelled, or the browser refused the folder: Chrome does that for AppData and Windows, and does not say which.
      if (e.name === "AbortError") {
        say("Nothing was chosen. If the browser said it cannot open files from that folder, ");
        $("message").append(el("button", { type: "button", className: "link", onclick: () => { say(""); input.click(); } }, "choose them another way"), ". A file chosen like that has to be chosen again after a refresh.");
        return;
      }
      useInput = true;
      return input.click();
    }
    try {
      files = await Promise.all(handles.map(async (handle) => ({ file: await handle.getFile(), path: handle.name })));
    } catch {
      return say("The browser could not read that file. Try dropping it on the page instead.");
    }
    chosenFiles(files, handles);
  }
  document.querySelector(".dropzone").addEventListener("click", (e) => {
    if (useInput) return;
    e.preventDefault();
    pick();
  });
  // What was dropped: files, and every file in any folder, each with its path.
  async function dropped(items) {
    const out = [], entries = [...items].map((item) => (item.webkitGetAsEntry ? item.webkitGetAsEntry() : null) || item.getAsFile()).filter(Boolean);
    const walk = async (entry) => {
      if (out.length >= 200000) return;
      if (entry instanceof File) out.push({ file: entry, path: entry.name });
      else if (entry.isFile) out.push({ file: await new Promise((done, fail) => entry.file(done, fail)), path: entry.fullPath.replace(/^\//, "") });
      else if (entry.isDirectory) {
        const reader = entry.createReader();
        for (;;) {
          const some = await new Promise((done, fail) => reader.readEntries(done, fail));
          if (!some.length) break;
          for (const one of some) await walk(one);
        }
      }
    };
    for (const entry of entries) await walk(entry);
    return Remember.byPath(out);
  }
  // Stop the browser opening a file dropped anywhere on the page.
  addEventListener("dragover", (e) => { e.preventDefault(); document.body.classList.add("over"); });
  addEventListener("dragleave", (e) => { if (!e.relatedTarget) document.body.classList.remove("over"); });
  addEventListener("drop", (e) => {
    e.preventDefault();
    document.body.classList.remove("over");
    if (!e.dataTransfer || !e.dataTransfer.items.length) return;
    // Both have to be asked for now, before the drop is over.
    const items = [...e.dataTransfer.items].filter((item) => item.kind === "file");
    const pointers = Promise.all(items.map((item) => item.getAsFileSystemHandle ? item.getAsFileSystemHandle().catch(() => null) : null));
    Promise.all([dropped(items), pointers.catch(() => [])]).then(
      ([files, handles]) => chosenFiles(files, handles.length && handles.every(Boolean) ? handles : null),
      () => say("The browser could not read what was dropped. Choose the files instead."));
  });
  $("cancel").onclick = cancel;
  $("demo").onclick = () => load({ made: {} });

  $("brand").prepend(Visuals.logo());
  $("drop-art").append(Visuals.folderArt([1, 1, 1, 0, 0]));
  $("working-art").append(Visuals.folderArt([1, 1, 1, 0, 0]));
  Visuals.terminals($("ways"));
  const show = Visuals.dots($("show"), window.JEB_SAMPLE.cells, null);
  $("show-choice").append(Visuals.choice("Group the dots by", [["severity", "Sensitivity"], ["rule", "Type"], ["year", "Year"]], "severity", show.group));

  // Carry on from before a refresh.
  if (!depth()) history.replaceState(HOME, "");
  Remember.handles.sweep();
  pending = Remember.read();
  if (pending && (pending.made?.story || !(pending.used && Array.isArray(pending.used.countries)))) pending = null;
  if (pending) {
    offer();
    // Read it straight away, unless they were on the start page or the browser has to ask first.
    if (!pending.aside && (!pending.real || pending.handles)) resume(false);
  } else {
    toHome();
    if (!Explorer.toured.was()) welcome();
  }
  readList();

  if (!window.DecompressionStream) say("This browser is old. Zip and gzip files will not open. Use a current Chrome, Edge or Firefox.");
})();
