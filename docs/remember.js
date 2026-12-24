"use strict";
// What lets someone carry on after a refresh, or with something they opened before,
// for app.js. Three things are kept, and only in this browser:
//  - this tab's sessionStorage: what was open (name, size, last change) and the
//    place in it. It goes when the tab closes.
//  - IndexedDB: the browser's own pointers to the chosen files (file handles),
//    under this tab's id, for a day at most. Never the files or anything in them.
//  - IndexedDB: the list of what was opened last, for any tab: the same pointers,
//    the name and the place, without what was typed into a search. Ten, for a week.
// Storage can be off or full. Every call here then answers "nothing" or "no".
window.Remember = (() => {
  const TAB = "trawl-tab", PLACE = "trawl-place", DB = "trawl", STORE = "handles", LIST = "recent", DAY = 864e5, WEEK = 7 * DAY, MOST = 10, MOST_FILES = 200000;
  const SETTINGS = ["jeb-countries", "trawl-tour-offered", "trawl-look", "trawl-shade"];

  let id = "";
  function tab() {
    if (id) return id;
    try {
      id = sessionStorage.getItem(TAB) || "";
      if (!id) {
        const made = Date.now().toString(36) + "-" + Math.random().toString(36).slice(2);
        sessionStorage.setItem(TAB, made);
        id = made;
      }
    } catch { /* storage is off */ }
    return id;
  }

  function read() {
    try {
      const kept = JSON.parse(sessionStorage.getItem(PLACE));
      return kept && kept.v === 1 ? kept : null;
    } catch { return null; }
  }
  function write(record) {
    try {
      sessionStorage.setItem(PLACE, JSON.stringify(record));
      return true;
    } catch {
      // An older place left behind would put someone back in the wrong spot.
      try { sessionStorage.removeItem(PLACE); } catch { /* storage is off */ }
      return false;
    }
  }

  // One transaction. Answers ``otherwise`` if IndexedDB is off, full or stuck.
  function store(mode, work, otherwise, from = STORE) {
    return new Promise((resolve) => {
      const give = (value) => { clearTimeout(stuck); resolve(value); };
      const stuck = setTimeout(() => give(otherwise), 3000);
      try {
        const opening = indexedDB.open(DB, 2);
        opening.onupgradeneeded = () => {
          const has = opening.result.objectStoreNames;
          if (!has.contains(STORE)) opening.result.createObjectStore(STORE, { keyPath: "tab" });
          if (!has.contains(LIST)) opening.result.createObjectStore(LIST, { keyPath: "id" });
        };
        opening.onerror = opening.onblocked = () => give(otherwise);
        opening.onsuccess = () => {
          const db = opening.result;
          try {
            const going = db.transaction(from, mode), request = work(going.objectStore(from));
            going.oncomplete = () => { db.close(); give(request ? request.result : true); };
            going.onerror = going.onabort = () => { db.close(); give(otherwise); };
          } catch { db.close(); give(otherwise); }
        };
      } catch { give(otherwise); }
    });
  }
  const handles = {
    put: (list) => tab() ? store("readwrite", (s) => { s.put({ tab: tab(), when: Date.now(), handles: list }); }, false) : Promise.resolve(false),
    get: async () => {
      if (!tab()) return null;
      const entry = await store("readonly", (s) => s.get(tab()), null);
      return entry && Array.isArray(entry.handles) && Date.now() - entry.when < DAY ? entry.handles : null;
    },
    drop: () => tab() ? store("readwrite", (s) => { s.delete(tab()); }, false) : Promise.resolve(false),
    // Pointers left by any tab more than a day ago.
    sweep: () => store("readwrite", (s) => {
      s.openCursor().onsuccess = (e) => {
        const cursor = e.target.result;
        if (!cursor) return;
        if (!(Date.now() - cursor.value.when < DAY)) cursor.delete();
        cursor.continue();
      };
    }, false),
  };

  // The list on the start page, newest first. An entry is { id, when, label, made, real, used, place, handles }.
  const fresh = (entry) => Date.now() - entry.when < WEEK;
  const recent = {
    put: (entry) => store("readwrite", (s) => {
      s.put(entry);
      s.getAll().onsuccess = (e) => {
        const old = e.target.result.sort((a, b) => b.when - a.when).filter((one, i) => i >= MOST || !fresh(one));
        for (const one of old) s.delete(one.id);
      };
    }, false, LIST),
    list: async () => ((await store("readonly", (s) => s.getAll(), null, LIST)) || []).filter(fresh).sort((a, b) => b.when - a.when),
    drop: (id) => store("readwrite", (s) => { s.delete(id); }, false, LIST),
    clear: () => store("readwrite", (s) => { s.clear(); }, false, LIST),
  };
  // A place as the list keeps it: the last step only, and nothing that was typed, which may be somebody's name.
  function trim(place) {
    if (!place || !Array.isArray(place.stack)) return null;
    const { key, inv, relevant, aside, ...rest } = place, here = place.stack[place.pos] || place.stack[0] || {};
    const step = !here.place || here.place === "find" ? { place: "folder", folder: here.folder || 0 } : { ...here };
    delete step.q;
    if (step.tk) { step.tk = { ...step.tk }; delete step.tk.q; }
    // What was marked in Investigate stays marked, without the note somebody typed.
    const put = {};
    for (const [as, marks] of [["relevant", relevant], ["aside", aside]]) if (marks) put[as] = Object.fromEntries(Object.entries(marks).map(([finding, [when]]) => [finding, [when, ""]]));
    return { ...rest, ...put, base: 0, pos: 0, stack: [step], ...(inv ? { inv: { ...inv, q: "" } } : {}) };
  }

  function forget() {
    try { sessionStorage.removeItem(PLACE); } catch { /* storage is off */ }
    return handles.drop();
  }

  // Everything kept in this browser, by any tab. ``settings`` takes the countries, the colours and whether the tour
  // was offered as well. Answers whether it is gone.
  function wipe(settings) {
    try { for (const key of [TAB, PLACE]) sessionStorage.removeItem(key); } catch { /* storage is off */ }
    id = "";
    try { if (settings) for (const key of SETTINGS) localStorage.removeItem(key); } catch { /* storage is off */ }
    return new Promise((resolve) => {
      const stuck = setTimeout(() => resolve(false), 3000), give = (gone) => { clearTimeout(stuck); resolve(gone); };
      try {
        const going = indexedDB.deleteDatabase(DB); // waits for a tab that is using it
        going.onsuccess = () => give(true);
        going.onerror = () => give(false);
      } catch { give(true); }
    });
  }

  const byPath = (files) => files.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);

  // The files behind a set of handles, as { file, path }, the same shape as a drop gives.
  async function filesFrom(list) {
    const out = [];
    const walk = async (handle, path) => {
      if (out.length >= MOST_FILES) return;
      if (handle.kind === "file") out.push({ file: await handle.getFile(), path });
      else for await (const [name, child] of handle.entries()) await walk(child, path + "/" + name);
    };
    for (const handle of list) await walk(handle, handle.name);
    return byPath(out);
  }

  // A short stand-in for every file's path, size and last change, so a set of
  // files can be known again without keeping a list of their names.
  function print(files) {
    let a = 0x811c9dc5, b = 0x01000193, total = 0;
    for (const { file, path } of byPath([...files])) {
      const line = `${path}\u0000${file.size}\u0000${file.lastModified}\n`;
      total += file.size;
      for (let i = 0; i < line.length; i++) {
        a = Math.imul(a ^ line.charCodeAt(i), 0x01000193);
        b = Math.imul(b ^ line.charCodeAt(i), 0x85ebca6b);
      }
    }
    return [files.length, total, a >>> 0, b >>> 0].join(".");
  }

  // True when every handle may be read. ``ask`` lets the browser ask the person,
  // which it only does straight after a click.
  async function allowed(list, ask) {
    for (const handle of list) {
      try {
        if (!handle.queryPermission || await handle.queryPermission({ mode: "read" }) === "granted") continue;
        if (!ask || await handle.requestPermission({ mode: "read" }) !== "granted") return false;
      } catch { return false; }
    }
    return true;
  }

  return { read, write, forget, wipe, handles, recent, trim, filesFrom, print, byPath, allowed };
})();
