// Runs docs/remember.js with stand-in storage and file handles, and prints what
// it did as JSON for test_remember.py.
"use strict";
const fs = require("fs"), path = require("path"), vm = require("vm");
const source = fs.readFileSync(path.join(__dirname, "..", "docs", "remember.js"), "utf8");

// ``storage`` is "on", "off" (any use throws) or "full" (writing throws).
function open(storage) {
  const kept = new Map();
  const box = {
    getItem: (k) => kept.has(k) ? kept.get(k) : null,
    setItem: (k, v) => { if (storage === "full") throw new Error("full"); kept.set(k, String(v)); },
    removeItem: (k) => kept.delete(k),
  };
  const context = { window: {}, setTimeout, clearTimeout };
  if (storage === "off") Object.defineProperty(context, "sessionStorage", { get() { throw new Error("off"); } });
  else context.sessionStorage = box;
  vm.runInNewContext(source, context);
  return { Remember: context.window.Remember, kept };
}

const file = (size, lastModified) => ({ size, lastModified });
const fileHandle = (name, size, when) => ({ kind: "file", name, getFile: async () => file(size, when) });
const folder = (name, ...inside) => ({ kind: "directory", name, async *entries() { for (const one of inside) yield [one.name, one]; } });

(async () => {
  const out = {};
  for (const storage of ["on", "off", "full"]) {
    const { Remember, kept } = open(storage);
    // No indexedDB here at all, which is what storage being off looks like to it.
    out[storage] = { wrote: Remember.write({ v: 1, label: "made" }), read: Remember.read(), put: await Remember.handles.put([1]),
      get: await Remember.handles.get(), dropped: await Remember.handles.drop(), forgot: await Remember.forget(), left: [...kept.keys()].filter((k) => k !== "trawl-tab") };
  }
  const { Remember } = open("on");
  const a = [{ path: "b/two", file: file(2, 20) }, { path: "a", file: file(1, 10) }];
  const same = [...a].reverse();
  const print = Remember.print(a);
  out.print = {
    order: print === Remember.print(same),
    size: print !== Remember.print([a[0], { path: "a", file: file(3, 10) }]),
    when: print !== Remember.print([a[0], { path: "a", file: file(1, 11) }]),
    name: print !== Remember.print([a[0], { path: "c", file: file(1, 10) }]),
    names: print.includes("two"),
    untouched: a[0].path,
  };
  out.walked = (await Remember.filesFrom([folder("Case", fileHandle("z.csv", 1, 1), folder("sub", fileHandle("y", 2, 2))), fileHandle("a.csv", 3, 3)])).map((f) => f.path);
  let asked = 0;
  const locked = (answer) => ({ queryPermission: async () => "prompt", requestPermission: async () => { asked++; return answer; } });
  out.allowed = {
    open: await Remember.allowed([fileHandle("a", 1, 1), { queryPermission: async () => "granted" }], false),
    quiet: await Remember.allowed([locked("granted")], false),
    askedQuietly: asked,
    yes: await Remember.allowed([locked("granted")], true),
    no: await Remember.allowed([locked("denied")], true),
  };
  const step = { place: "folder", folder: 1 };
  out.trimmed = {
    find: Remember.trim({ v: 1, key: "k", base: 3, pos: 1, ticks: [4], relevant: { 777: ["2026-03-12T11:00:00Z", "Jane ran it"] }, aside: { 12345: ["2026-03-12T10:00:00Z", "Jane installed it"] }, stack: [step, { place: "find", folder: 7, q: "Jane Example" }], inv: { view: "time", q: "Jane" } }),
    tool: Remember.trim({ v: 1, base: 0, pos: 1, stack: [{ place: "find", q: "Jane" }, { place: "toolkit", folder: 0, q: "Jane", tk: { tool: "prefetch", mark: 12, q: "Jane" } }] }),
    none: Remember.trim(null),
  };
  // Clearing everything: this tab's place, the database, and the settings only when asked.
  out.wiped = {};
  for (const settings of [false, true]) {
    const session = new Map([["trawl-tab", "t"], ["trawl-place", "{}"], ["other", "1"]]), local = new Map([["jeb-countries", "[]"], ["trawl-look", "plum"], ["trawl-shade", "plum"], ["trawl-tour-offered", "1"], ["other", "1"]]), gone = [];
    const box = (kept) => ({ getItem: (k) => kept.get(k) ?? null, setItem: (k, v) => kept.set(k, v), removeItem: (k) => kept.delete(k) });
    const context = { window: {}, setTimeout, clearTimeout, sessionStorage: box(session), localStorage: box(local),
      indexedDB: { deleteDatabase: (name) => { gone.push(name); const going = {}; setTimeout(() => going.onsuccess(), 0); return going; } } };
    vm.runInNewContext(source, context);
    out.wiped[settings] = { gone: await context.window.Remember.wipe(settings), databases: gone, session: [...session.keys()], local: [...local.keys()] };
  }
  out.wipedOff = await open("off").Remember.wipe(true);
  console.log(JSON.stringify(out));
})();
