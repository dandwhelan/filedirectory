// Reads four small kinds of Windows evidence, told apart by their bytes and the file's name:
//   a shortcut (.lnk), a jump list (automatic or custom), a scheduled task, and PowerShell's command history.
// docs/evidence/README.md says what a reader is given and what it returns.
// The formats: [MS-SHLLINK] for a shortcut, [MS-CFB] for the compound file an automatic jump list is, the task
// schema (http://schemas.microsoft.com/windows/2004/02/mit/task), and DestList as libyal's dtformats describes it.
//
// What comes back:
//   a shortcut       In a Recent folder its own times, from the file list, are when its target was first and last
//                    opened: events of kind `opened`. Kept anywhere else they are when the shortcut was made and
//                    changed: kind `shortcut`. With no times, a list: "Recent files, from shortcuts" or "Shortcuts".
//   a jump list      An event `opened` for every entry of its DestList (versions 1, 3, 4 and Windows 11's 6), read
//                    with the shortcut kept beside it. Entries with no time: the list "Recent files, from jump lists".
//                    The list a program made for itself (custom) is the list "Jump list items a program set".
//   a scheduled task An event `task` when it says when it was made, and always the program it starts, by `task`.
//   the history      The list "PowerShell commands typed", newest first, with a note on a command worth a look,
//                    and past 200 commands "Older PowerShell commands worth a look".
(function (root) {
  "use strict";
  function reader() {
    // ---- bytes
    const u16 = (b, o) => b[o] | (b[o + 1] << 8);
    const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
    const u64 = (b, o) => u32(b, o + 4) * 4294967296 + u32(b, o); // exact below 2^53
    const fileTime = (b, o) => Math.floor(u64(b, o) / 1e7) - 11644473600;
    const sane = (s) => s > 315532800 && s < 4102444800; // 1980 to 2100
    const utf16 = new TextDecoder("utf-16le", { ignoreBOM: true }), utf8 = new TextDecoder("utf-8");
    let ansi = null;
    try { ansi = new TextDecoder("windows-1252"); } catch (e) { ansi = null; } // a small Node may not have it

    // Text that ends at its first zero, or at `to`. Both give "" when `from` is past the end.
    const wide = (b, from, to) => {
      to = Math.min(to, b.length);
      let end = from;
      while (end + 1 < to && (b[end] || b[end + 1])) end += 2;
      return end > from ? utf16.decode(b.subarray(from, end)) : "";
    };
    const narrow = (b, from, to) => {
      to = Math.min(to, b.length);
      let end = from;
      while (end < to && b[end]) end++;
      if (end <= from) return "";
      if (ansi) return ansi.decode(b.subarray(from, end));
      let s = "";
      for (let i = from; i < end; i++) s += String.fromCharCode(b[i]);
      return s;
    };
    const tidy = (s) => s.replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
    const cut = (s, most) => (s.length > most ? s.slice(0, most) + "…" : s);
    const stamp = (t) => new Date(t * 1000).toISOString().slice(0, 19).replace("T", " ");
    const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");
    const source = (where) => where.name + (where.folder ? ", in " + where.folder : "");

    // ---- shortcuts
    const isLink = (b, o) => o + 76 <= b.length && u32(b, o) === 0x4c && u32(b, o + 4) === 0x00021401 && u32(b, o + 8) === 0 && u32(b, o + 12) === 0xc0 && u32(b, o + 16) === 0x46000000;
    const DRIVES = { 2: "a removable drive", 4: "a network drive", 5: "a CD or DVD", 6: "a RAM disk" };

    // The list of places a shortcut walks through to reach its target (drive, folders, file), as a path. It is
    // only used when the shortcut has no plainer record, so the kinds of place that are not files are left out.
    function idPath(b, from, to) {
      let path = "";
      const add = (name) => { if (name) path = path ? path.replace(/\\$/, "") + "\\" + name : name; };
      for (let o = from, i = 0; i < 64 && o + 2 <= to; i++) {
        const n = u16(b, o);
        if (n < 3 || o + n > to) break;
        const sort = b[o + 2] & 0x70, end = o + n;
        if (sort === 0x20) {
          const drive = narrow(b, o + 3, end);
          if (/^[A-Za-z]:\\?$/.test(drive)) path = drive.slice(0, 2) + "\\";
        } else if (sort === 0x30 && n > 16) {
          // The long name is in a block marked BEEF0004 after the short one; where in it depends on the block's version.
          let long = "";
          for (let p = o + 18; p + 4 <= end; p += 2) {
            if (u32(b, p) !== 0xbeef0004) continue;
            const version = u16(b, p - 2), at = p - 4 + (version >= 9 ? 46 : version === 8 ? 42 : version >= 7 ? 38 : 20);
            long = wide(b, at, end);
            break;
          }
          add(long || (b[o + 2] & 4 ? wide(b, o + 14, end) : narrow(b, o + 14, end)));
        } else if (sort === 0x40) {
          const place = narrow(b, o + 5, end);
          if (place.startsWith("\\\\")) path = place; else add(place);
        }
        o = end;
      }
      return path;
    }

    // Where the target was: the drive it was on (kind, label, serial number) and, for a file reached over the
    // network, the share.
    function linkInfo(b, at, end, L) {
      const head = u32(b, at + 4), flags = u32(b, at + 8);
      const text = (plain, wideAt) => (wideAt ? wide(b, at + wideAt, end) : plain ? narrow(b, at + plain, end) : "");
      const more = head >= 0x24 && at + 36 <= end;
      if (flags & 1) {
        const v = at + u32(b, at + 12);
        if (v > at && v + 16 <= end) {
          const stop = Math.min(end, v + Math.max(u32(b, v), 16)), label = u32(b, v + 12);
          L.drive = u32(b, v + 4); L.serial = u32(b, v + 8); L.volume = true;
          L.label = label === 0x14 && v + 20 <= stop ? wide(b, v + u32(b, v + 16), stop) : label ? narrow(b, v + label, stop) : "";
        }
        L.local = text(u32(b, at + 16), more ? u32(b, at + 28) : 0);
      }
      if (flags & 2) {
        const c = at + u32(b, at + 20);
        if (c > at && c + 20 <= end) {
          const stop = Math.min(end, c + Math.max(u32(b, c), 20)), net = u32(b, c + 8), device = u32(b, c + 12), both = net > 0x14 && c + 28 <= stop;
          L.share = both && u32(b, c + 20) ? wide(b, c + u32(b, c + 20), stop) : net ? narrow(b, c + net, stop) : "";
          if (u32(b, c + 4) & 1) L.device = both && u32(b, c + 24) ? wide(b, c + u32(b, c + 24), stop) : device ? narrow(b, c + device, stop) : "";
        }
      }
      L.rest = text(u32(b, at + 24), more ? u32(b, at + 32) : 0);
    }

    // One shortcut that starts at `at`: null when it is not one. A shortcut that is cut short gives what was
    // read before the cut.
    function link(b, at, end) {
      end = Math.min(end, b.length);
      if (end - at < 76 || !isLink(b, at)) return null;
      const flags = u32(b, at + 20), time = (o) => { const t = fileTime(b, o); return sane(t) ? t : 0; };
      const L = { made: time(at + 28), opened: time(at + 36), changed: time(at + 44), size: u32(b, at + 52), folder: !!(u32(b, at + 24) & 0x10),
        local: "", rest: "", share: "", device: "", drive: 0, label: "", serial: 0, volume: false,
        name: "", relative: "", start: "", args: "", machine: "", env: "", ids: "", target: "", whole: false };
      const done = () => {
        const join = (a, rest) => (rest ? a.replace(/\\$/, "") + "\\" + rest : a);
        // The plainest record first: the path on this machine, then the share. After those the list of places when
        // it is a whole path, the path as typed (which can still have %windir% in it), and last a relative one.
        L.target = tidy(L.local ? join(L.local, L.rest) : L.share ? join(L.share, L.rest) : (/^(?:[A-Za-z]:\\|\\\\)/.test(L.ids) && L.ids) || L.env || L.ids || L.relative);
        L.args = L.args.replace(/\u0000+$/, "");
        return L;
      };
      let o = at + 76;
      if (flags & 1) {
        const n = u16(b, o);
        if (o + 2 + n > end) return done();
        L.ids = idPath(b, o + 2, o + 2 + n);
        o += 2 + n;
      }
      if (flags & 2) {
        const n = u32(b, o);
        if (n < 28 || o + n > end) return done();
        linkInfo(b, o, o + n, L);
        o += n;
      }
      for (const [bit, key] of [[4, "name"], [8, "relative"], [16, "start"], [32, "args"], [64, "icon"]]) {
        if (!(flags & bit)) continue;
        const n = u16(b, o), size = flags & 0x80 ? n * 2 : n;
        if (o + 2 > end || o + 2 + size > end) return done();
        if (key !== "icon") L[key] = flags & 0x80 ? utf16.decode(b.subarray(o + 2, o + 2 + size)) : narrow(b, o + 2, o + 2 + size);
        o += 2 + size;
      }
      // The blocks after the strings. The tracker block names the machine the target was on; the environment
      // block has the target as it was typed, with %windir% and the like still in it.
      for (let i = 0; i < 64 && o + 8 <= end; i++) {
        const n = u32(b, o), mark = u32(b, o + 4);
        if (n < 8 || o + n > end) break;
        if (mark === 0xa0000003 && n >= 32) { const m = narrow(b, o + 16, o + 32); if (/^[\x21-\x7e]{1,15}$/.test(m)) L.machine = m; }
        else if (mark === 0xa0000001 && n >= 788) L.env = wide(b, o + 268, o + 788) || narrow(b, o + 8, o + 268);
        else if (mark === 0xa000000c && !L.ids) L.ids = idPath(b, o + 8, o + n); // the same list of places, kept here when the target could not be reached
        o += n;
      }
      L.whole = true;
      return done();
    }

    const serial = (n) => (n >>> 16).toString(16).toUpperCase().padStart(4, "0") + "-" + (n & 0xffff).toString(16).toUpperCase().padStart(4, "0");

    // One line about a shortcut's target, the unusual first: a removable drive or a share, then the drive's
    // label and serial number, the machine, the arguments, and what the file was like when the shortcut was
    // written. A row of a list has room for 120 characters, so `short` leaves the last two out.
    function about(L, lead, machine, short) {
      const parts = lead ? [lead] : [];
      const drive = [L.label && "label " + tidy(L.label), L.volume && L.serial && "serial " + serial(L.serial)].filter(Boolean).join(", ");
      if (L.share) parts.push("on a network share, " + tidy(L.share) + (L.device ? ", mapped as " + tidy(L.device) : ""));
      else if (DRIVES[L.drive]) parts.push("on " + DRIVES[L.drive] + (drive ? " (" + drive + ")" : ""));
      else if (drive) parts.push("drive " + drive);
      if (machine || L.machine) parts.push("on the machine " + (machine || L.machine));
      if (L.args && !short) parts.push((/\s{20,}/.test(L.args) ? "arguments padded with blank space, which hides them in the shortcut's own window: " : "arguments: ") + cut(tidy(L.args.replace(/\s{2,}/g, " ")), 160));
      const file = [L.made && "made " + stamp(L.made), L.changed && "changed " + stamp(L.changed), !L.folder && (L.size || L.changed) && count(L.size) + " bytes"].filter(Boolean).join(", ");
      if (file && !short) parts.push("target " + file);
      const line = parts.join("; ");
      return cut(line.charAt(0).toUpperCase() + line.slice(1), short ? 119 : 400);
    }
    const commandOf = (L) => (L.args ? cut(L.target + " " + tidy(L.args), 2000) : "");

    function readShortcut(b, where) {
      const L = link(b, 0, b.length);
      if (!L) return null;
      const out = { what: "Shortcut", records: 1, notes: [] }, from = source(where);
      if (!L.whole) out.notes.push("The shortcut is cut short, so some of it could not be read.");
      if (!L.target) { out.notes.push("The shortcut does not name its target as a path."); return out; }
      // Windows makes a shortcut in a Recent folder when a file is opened and writes it again each time, so
      // its own times are the first and the last opening. A shortcut anywhere else was put there by someone.
      const recent = !where.folder || /(?:^|\\)Recent(?:\\|$)/i.test(where.folder);
      const kind = recent ? "opened" : "shortcut", detail = about(L, "", ""), command = commandOf(L);
      const made = sane(where.created) ? where.created : 0, changed = sane(where.modified) ? where.modified : 0;
      const event = (t, what) => { const e = { t, kind, what, who: where.user, path: L.target, detail, from }; if (command) e.command = command; return e; };
      if (!made && !changed) {
        out.lists = [{ title: recent ? "Recent files, from shortcuts" : "Shortcuts", who: where.user, from, t: 0, rows: [{ text: command || L.target, note: about(L, "", "", true) }] }];
        return out;
      }
      out.events = [];
      if (changed) out.events.push(event(changed, recent ? "Opened" : made && made !== changed ? "Shortcut changed" : made ? "Shortcut made" : "Shortcut changed"));
      if (made && made !== changed) out.events.push(event(made, recent ? "First opened" : "Shortcut made"));
      return out;
    }

    // ---- compound files
    // An automatic jump list is an OLE compound file: a small file system in one file, with a table saying
    // which sector follows which, a directory, and a second, finer table for streams under 4,096 bytes.
    function compound(b) {
      const damaged = () => new Error("This starts like a jump list, but the part that says what is in it cannot be read.");
      if (b.length > 64 * 1024 ** 2) throw new Error("This is larger than any real jump list, so it was not read.");
      const shift = u16(b, 30), size = 1 << shift;
      if ((shift !== 9 && shift !== 12) || u16(b, 32) !== 6 || b.length < size + 128) throw damaged();
      const view = new DataView(b.buffer, b.byteOffset, b.byteLength), get = (o) => (o + 4 <= b.length ? view.getUint32(o, true) : 0xffffffff);
      const sectors = Math.ceil(b.length / size) - 1, per = size >> 2, at = (n) => (n + 1) * size;
      const cutoff = u32(b, 56) || 4096, old = u16(b, 26) === 3;

      // The sectors that hold the table: 109 are named in the header, the rest in a chain of their own.
      const tables = [];
      for (let i = 0; i < 109; i++) { const s = get(76 + i * 4); if (s < sectors) tables.push(s); }
      for (let s = get(68), i = 0; s < sectors && i < sectors && tables.length < sectors; i++) {
        for (let k = 0; k < per - 1; k++) { const x = get(at(s) + k * 4); if (x < sectors) tables.push(x); }
        s = get(at(s) + size - 4);
      }
      if (tables.length > sectors) tables.length = sectors;
      const fat = new Uint32Array(tables.length * per);
      tables.forEach((s, i) => { for (let k = 0; k < per; k++) fat[i * per + k] = get(at(s) + k * 4); });
      // A chain can never be longer than the file has sectors, which also stops one that loops.
      const chain = (start) => { const out = []; for (let s = start; s < sectors && out.length < sectors; s = s < fat.length ? fat[s] : 0xfffffffe) out.push(s); return out; };

      const streams = [];
      let top = null;
      for (const s of chain(get(48))) {
        for (let o = at(s), stop = Math.min(o + size, b.length); o + 128 <= stop && streams.length < 100000; o += 128) {
          const type = b[o + 66], len = u16(b, o + 64);
          if ((type !== 2 && type !== 5) || len < 2 || len > 64 || len & 1) continue;
          const entry = { name: utf16.decode(b.subarray(o, o + len - 2)), start: get(o + 116), size: old ? get(o + 120) : u64(b, o + 120) };
          if (type === 5) top = top || entry; else streams.push(entry);
        }
      }
      if (!top && !streams.length) throw damaged();

      let budget = b.length * 2 + 1024 ** 2, small = null, fine = null;
      const big = (start, want) => {
        const out = new Uint8Array(want);
        let done = 0;
        for (let s = start, i = 0; done < want && s < sectors && i < sectors; i++) {
          const n = Math.min(size, want - done, b.length - at(s));
          if (n <= 0) break;
          out.set(b.subarray(at(s), at(s) + n), done);
          done += n;
          s = s < fat.length ? fat[s] : 0xfffffffe;
        }
        return done === want ? out : out.subarray(0, done);
      };
      // The bytes of one stream, as many as are there, or null once more has been asked for than the file could hold.
      const read = (entry) => {
        const want = Math.min(entry.size, b.length);
        if (want > budget) return null;
        budget -= want;
        if (entry.size >= cutoff) return big(entry.start, want);
        if (!small) {
          small = top ? big(top.start, Math.min(top.size, b.length)) : new Uint8Array(0);
          const list = chain(get(60));
          fine = new Uint32Array(list.length * per);
          list.forEach((s, i) => { for (let k = 0; k < per; k++) fine[i * per + k] = get(at(s) + k * 4); });
        }
        const out = new Uint8Array(want), most = Math.ceil(small.length / 64);
        let done = 0;
        for (let s = entry.start, i = 0; done < want && s < most && i <= most; i++) {
          const n = Math.min(64, want - done, small.length - s * 64);
          out.set(small.subarray(s * 64, s * 64 + n), done);
          done += n;
          s = s < fine.length ? fine[s] : 0xfffffffe;
        }
        return done === want ? out : out.subarray(0, done);
      };
      return { streams, read };
    }

    // ---- jump lists
    // A jump list's file name starts with the AppID of the program it belongs to: a checksum of the program's
    // path, or of the name the program gives itself, so it is the same on every machine. Leading zeros are not written.
    const APPS = {
      f01b4d95cf55d32a: "File Explorer", "1b4dd67f29cb1962": "File Explorer", "5f7b5f1e01b83767": "File Explorer's Quick Access", "7e4dca80246863e3": "Control Panel",
      "9b9cdc69c1c24e2b": "Notepad", "918e0ecb43d17e23": "Notepad", a61657a5e5dfbdc: "Notepad", "469e4a7982cea4d4": "WordPad", "12dc1ea8e34b5a6": "Paint",
      "3353b940c074fd0c": "Snipping Tool", a52b0784bd667468: "Photos", "74d7f43c1561fc1e": "Windows Media Player",
      "1bc392b8e104a00e": "Remote Desktop", "590aee7bdd69b59b": "Windows PowerShell", d93f411851d7c929: "Windows PowerShell",
      fb3b0dbfee58fac8: "Word", a18df73203b0340e: "Word 2016", a4a5324453625195: "Word 2013", a7bd71699cd38d1c: "Word 2010", "44a3621b32122d64": "Word 2010", adecfb853d77462a: "Word 2007",
      b8ab77100df80ab2: "Excel", f0275e8685d95486: "Excel 2013", "9839aec31243a928": "Excel 2010", "6e855c85de07bc6a": "Excel 2010", cdf30b95c55fd785: "Excel 2007",
      d00655d2aa12ff6d: "PowerPoint", "9c7cc110ff56d1bd": "PowerPoint 2010", f5ac5390b9115fdb: "PowerPoint 2007",
      "6d2bac8f1edf6668": "Outlook", be71009ff8bb02a2: "Outlook 2010", "1bc9bbbe61f14501": "OneNote", "319f01bf9fe00f2d": "Access",
      "5d696d521de238c3": "Google Chrome", ccba5a5986c77e43: "Microsoft Edge", "9d1f905ce5044aee": "Microsoft Edge", "28c8b86deab549a1": "Internet Explorer",
      "6824f4a902c78fbd": "Firefox", "969252ce11249fdd": "Firefox", "5c450709f7ae4396": "Firefox", "16ec093b8f51508f": "Opera",
      "5bb830f67194431a": "7-Zip", "4975d6798a8bdf66": "7-Zip", "46f433176bc0b3d2": "WinRAR", "290532160612e071": "WinRAR", c9950c443027c765: "WinZip",
      de48a32edcbe79e4: "Adobe Acrobat Reader", f065ac336abcaa3e: "Adobe Acrobat", "23646679aaccfae0": "Adobe Reader", ee462c3b81abb6f6: "Adobe Reader", ff103e2cc310d0d: "Adobe Reader",
      "9fda41b86ddcf1db": "VLC media player", faef7def55a1d4b: "VLC media player", baacb5294867b833: "Notepad++", e70d383b15687e37: "Notepad++", "1ced32d74a95c7bc": "Visual Studio Code",
      "9390ee5b658e96e": "PuTTY", "6bb54d82fa42128d": "WinSCP", e107946bb682ce47: "FileZilla", "3df22b7648cec4c1": "TeamViewer",
    };
    function programOf(name) {
      const dot = name.indexOf("."), id = (dot < 0 ? name : name.slice(0, dot)).toLowerCase().replace(/^0+(?=.)/, "");
      const known = /^[0-9a-f]{1,16}$/.test(id) ? APPS[id] || "" : "";
      return { name: known || "an unknown program", lead: "in the jump list of " + (known || "an unknown program" + (/^[0-9a-f]{1,16}$/.test(id) ? " (AppID " + id + ")" : "")) };
    }

    // DestList: one entry for each file in the list, with its path, when it was last used and on which machine.
    // Version 1 is Windows 7 and 8. Versions 3 and 4 (Windows 10) and 6 (Windows 11) are longer and count the
    // uses; after the path they have a number, and in version 6 that many more bytes follow it.
    function destList(d) {
      const version = u32(d, 0), declared = u32(d, 4), entries = [];
      const head = version === 1 ? 114 : 130;
      for (let o = 32; o + head <= d.length && entries.length < 50000;) {
        const n = u16(d, o + head - 2), end = o + head + n * 2, t = fileTime(d, o + 100);
        if (end > d.length || (u64(d, o + 100) && !sane(t))) break; // a time that cannot be right: the entries are not where they should be
        const machine = narrow(d, o + 72, o + 88);
        entries.push({ number: u32(d, o + 88), machine: /^[\x21-\x7e]{1,15}$/.test(machine) ? machine : "", t: sane(t) ? t : 0,
          pinned: u32(d, o + 108) !== 0xffffffff, count: version === 1 ? 0 : u32(d, o + 116), path: tidy(utf16.decode(d.subarray(o + head, end))) });
        if (version === 1) { o = end; continue; }
        if (end + 4 > d.length) break;
        o = end + 4 + u32(d, end);
      }
      return { version, declared, entries };
    }

    function readJumpList(b, where) {
      const file = compound(b), program = programOf(where.name), from = where.name;
      const out = { what: "Jump list of " + program.name, records: 0, notes: [] }, events = [], rows = [];
      // Each numbered stream is a whole shortcut, named with its entry's number in hexadecimal.
      const links = new Map();
      let list = null;
      for (const s of file.streams) {
        if (s.name.toLowerCase() === "destlist") { const d = file.read(s); if (d && d.length >= 32) list = destList(d); continue; }
        if (!/^[0-9a-f]{1,8}$/i.test(s.name) || links.size >= 50000) continue;
        const data = file.read(s), L = data && link(data, 0, data.length);
        if (L) links.set(parseInt(s.name, 16), L);
      }
      if (!links.size && !(list && list.entries.length)) out.notes.push("This jump list is empty.");
      else if (!list) out.notes.push("The list of entries (the DestList stream) could not be read, so there are no times: what is listed comes from the shortcuts inside.");
      else {
        if (![1, 3, 4, 6].includes(list.version)) out.notes.push(`This jump list says it is version ${list.version}, which this reader has not seen: it was read as version 6.`);
        if (list.entries.length < list.declared) out.notes.push(`${count(list.entries.length)} of its ${count(list.declared)} entries could be read.`);
        for (const e of list.entries) {
          const L = links.get(e.number), path = e.path || (L ? L.target : "");
          links.delete(e.number);
          if (!path) continue;
          const lead = program.lead + (e.count ? (e.count === 1 ? ", used once" : `, used ${count(e.count)} times`) : "") + (e.pinned ? ", pinned" : "");
          const line = (short) => (L ? about(L, lead, e.machine, short) : cut(lead.charAt(0).toUpperCase() + lead.slice(1) + (e.machine ? "; on the machine " + e.machine : ""), short ? 119 : 400));
          if (e.t) events.push({ t: e.t, kind: "opened", what: "Opened", who: where.user, path, detail: line(false), from: `${from}, DestList entry ${e.number.toString(16)}` });
          else rows.push({ text: path, note: line(true) });
        }
        out.records = list.entries.length;
      }
      // A shortcut with no entry: the list of entries was not read, or the entry is gone and its shortcut was left.
      for (const [number, L] of links) {
        if (!L.target || rows.length >= 200) continue;
        rows.push({ text: L.target, note: about(L, program.lead + (list ? ", with no entry of its own" : ""), "", true) });
        if (!list) out.records++;
      }
      if (events.length) {
        out.events = events;
        out.from = events.reduce((least, e) => Math.min(least, e.t), Infinity);
        out.to = events.reduce((most, e) => Math.max(most, e.t), 0);
      }
      if (rows.length) out.lists = [{ title: "Recent files, from jump lists", who: where.user, from, t: sane(where.modified) ? where.modified : 0, rows: rows.slice(0, 200) }];
      return out;
    }

    // A custom jump list is what a program put in its own list (a browser's "most visited", its tasks): whole
    // shortcuts one after another, found here by the 20 bytes every shortcut starts with. None has a time.
    function readCustomList(b, where) {
      const program = programOf(where.name), rows = [], starts = [];
      for (let o = 0; o + 76 <= b.length && starts.length < 5000; o++) if (b[o] === 0x4c && isLink(b, o)) { starts.push(o); o += 75; }
      const found = starts.length;
      starts.forEach((o, i) => {
        const L = link(b, o, i + 1 < found ? starts[i + 1] : b.length);
        if (!L || !L.target || rows.length >= 200) return;
        const title = tidy(L.name);
        rows.push({ text: commandOf(L) || L.target, note: cut(/^@/.test(title) ? "" : title, 119) }); // a name starting with @ is a pointer into a program's own words
      });
      const named = /\.customdestinations-ms$/i.test(where.name), ends = b.length >= 4 && u32(b, b.length - 4) === 0xbabffbab;
      if (!found && !(named && (ends || u32(b, 0) === 2))) return null;
      const out = { what: "Jump list " + program.name + " made for itself", records: found, notes: [] };
      if (!found) out.notes.push("There are no shortcuts in it.");
      else if (found > rows.length) out.notes.push(`${count(found - rows.length)} of its ${count(found)} shortcuts are not listed: they name no target, or the list is full.`);
      if (rows.length) out.lists = [{ title: "Jump list items a program set", who: where.user, from: where.name + " (" + program.name + ")", t: sane(where.modified) ? where.modified : 0, rows }];
      return out;
    }

    // ---- scheduled tasks
    // A small reader of XML, enough for a task: elements, attributes and text, with the prefixes of names left
    // off. A worker has no DOMParser. It stops, keeping what it has, at 20,000 elements or 64 deep.
    function xml(text) {
      const named = { lt: "<", gt: ">", amp: "&", quot: "\"", apos: "'" };
      const plain = (s) => s.replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{2,4});/gi, (all, code) => {
        if (code[0] !== "#") return named[code.toLowerCase()] || all;
        const n = code[1] === "x" || code[1] === "X" ? parseInt(code.slice(2), 16) : parseInt(code.slice(1), 10);
        return n > 0 && n < 0x110000 && (n < 0xd800 || n > 0xdfff) ? String.fromCodePoint(n) : "";
      });
      const local = (name) => name.slice(name.indexOf(":") + 1);
      const top = { name: "", attrs: {}, kids: [], text: "" }, open = [top];
      const NOTE = "<" + "!--"; // in two parts: a page that carries this file's text must not hold it whole
      let made = 0;
      for (let i = 0; i < text.length;) {
        const lt = text.indexOf("<", i), node = open[open.length - 1];
        if (lt < 0) break;
        if (lt > i) node.text += plain(text.slice(i, lt));
        const skip = (start, close) => { const e = text.indexOf(close, lt + start.length); return e < 0 ? text.length : e + close.length; };
        if (text.startsWith(NOTE, lt)) { i = skip(NOTE, "-->"); continue; }
        if (text.startsWith("<![CDATA[", lt)) { const e = skip("<![CDATA[", "]]>"); node.text += text.slice(lt + 9, Math.max(lt + 9, e - 3)); i = e; continue; }
        if (text[lt + 1] === "?") { i = skip("<?", "?>"); continue; }
        if (text[lt + 1] === "!") { i = skip("<!", ">"); continue; }
        // The end of the tag is the first > outside quotes.
        let gt = lt + 1, quote = "";
        for (; gt < text.length && gt < lt + 65536; gt++) {
          const c = text[gt];
          if (quote) { if (c === quote) quote = ""; } else if (c === "\"" || c === "'") quote = c; else if (c === ">") break;
        }
        if (text[gt] !== ">") break;
        const body = text.slice(lt + 1, gt);
        i = gt + 1;
        if (body[0] === "/") {
          const name = local(body.slice(1).trim());
          for (let k = open.length - 1; k > 0; k--) if (open[k].name === name) { open.length = k; break; }
          continue;
        }
        const name = /^[^\s/]+/.exec(body);
        if (!name || ++made > 20000) break;
        const el = { name: local(name[0]), attrs: {}, kids: [], text: "" };
        for (const m of body.slice(name[0].length).matchAll(/([^\s=/]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) el.attrs[local(m[1])] = plain(m[2] !== undefined ? m[2] : m[3]);
        node.kids.push(el);
        if (!body.endsWith("/")) { if (open.length >= 64) break; open.push(el); }
      }
      return top;
    }

    const kid = (node, name) => (node ? node.kids.find((k) => k.name === name) : undefined);
    const said = (node, name) => { const k = kid(node, name); return k ? tidy(k.text) : ""; };

    // A date as a task has it: 2026-03-12T23:40:00, sometimes with parts of a second and sometimes with a zone.
    function taskDate(text) {
      const m = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d)(?::(\d\d))?(?:\.\d+)?(Z|[+-]\d\d:\d\d)?$/.exec(text);
      if (!m) return { t: 0, zone: false };
      let t = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)) / 1000;
      if (m[7] && m[7] !== "Z") t -= (m[7][0] === "-" ? -1 : 1) * (+m[7].slice(1, 3) * 3600 + +m[7].slice(4, 6) * 60);
      return { t: sane(t) ? t : 0, zone: !!m[7] };
    }

    // PT15M, P1D, PT1H30M: how a task writes a length of time.
    function lasting(text) {
      const m = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/.exec(text);
      if (!m) return "";
      const some = (n, word) => (n ? [+n === 1 ? "1 " + word : +n + " " + word + "s"] : []);
      return [...some(m[1], "day"), ...some(m[2], "hour"), ...some(m[3], "minute"), ...some(m[4], "second")].join(" ");
    }

    const ACCOUNTS = { "S-1-5-18": "SYSTEM", SYSTEM: "SYSTEM", LOCALSYSTEM: "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "LOCAL SERVICE": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE", "NETWORK SERVICE": "NETWORK SERVICE" };
    const GROUPS = { "S-1-5-32-544": "anyone in the Administrators group", "S-1-5-32-545": "anyone in the Users group", "S-1-5-4": "whoever is signed in", "S-1-5-11": "any signed-in account", "S-1-1-0": "everyone" };
    const SESSIONS = { ConsoleConnect: "someone signs in at the screen", ConsoleDisconnect: "someone leaves the screen", RemoteConnect: "someone connects by Remote Desktop",
      RemoteDisconnect: "a Remote Desktop session ends", SessionLock: "the screen is locked", SessionUnlock: "the screen is unlocked" };

    // A few plain words for each trigger: what sets the task off.
    function whenOf(triggers) {
      const out = [];
      for (const t of triggers ? triggers.kids : []) {
        const start = said(t, "StartBoundary"), at = /T(\d\d:\d\d)/.exec(start), time = at ? " at " + at[1] : "";
        const day = /^(\d{4}-\d\d-\d\d)T/.exec(start), every = lasting(said(kid(t, "Repetition"), "Interval"));
        let words = "";
        if (t.name === "BootTrigger") words = "When the computer starts";
        else if (t.name === "LogonTrigger") words = said(t, "UserId") ? "When " + said(t, "UserId") + " signs in" : "When anyone signs in";
        else if (t.name === "IdleTrigger") words = "When the computer is idle";
        else if (t.name === "RegistrationTrigger") words = "As soon as the task is made or changed";
        else if (t.name === "EventTrigger") words = "When a chosen event is logged";
        else if (t.name === "SessionStateChangeTrigger") words = "When " + (SESSIONS[said(t, "StateChange")] || "a session changes");
        else if (t.name === "TimeTrigger") words = "Once" + (day ? " on " + day[1] : "") + time;
        else if (t.name === "CalendarTrigger") {
          const days = kid(t, "ScheduleByDay"), weeks = kid(t, "ScheduleByWeek"), n = +said(days, "DaysInterval") || 1, w = +said(weeks, "WeeksInterval") || 1;
          const names = weeks && kid(weeks, "DaysOfWeek") ? kid(weeks, "DaysOfWeek").kids.map((k) => k.name).join(", ") : "";
          words = (days ? (n === 1 ? "Every day" : `Every ${n} days`) : weeks ? (w === 1 ? "Every week" : `Every ${w} weeks`) + (names ? " on " + names : "") : "On set days of the month") + time;
        } else words = "When Windows signals a change (" + t.name.replace(/Trigger$/, "") + ")";
        if (every) words += ", then every " + every;
        if (said(t, "Enabled").toLowerCase() === "false") words += " (turned off)";
        out.push(words);
      }
      if (!out.length) return "Only when something starts it";
      return out.slice(0, 4).join("; ") + (out.length > 4 ? `; and ${out.length - 4} more` : "");
    }

    function decoded(b) {
      if (b[0] === 0xff && b[1] === 0xfe) return utf16.decode(b.subarray(2, b.length - ((b.length - 2) & 1)));
      if ((b[0] === 0xfe && b[1] === 0xff) || (b[0] === 0 && b[1] === 0x3c)) { // big-endian: swap each pair
        const from = b[0] === 0xfe ? 2 : 0, swapped = new Uint8Array((b.length - from) & ~1);
        for (let i = 0; i < swapped.length; i += 2) { swapped[i] = b[from + i + 1]; swapped[i + 1] = b[from + i]; }
        return utf16.decode(swapped);
      }
      if (b[0] === 0x3c && b[1] === 0) return utf16.decode(b.subarray(0, b.length & ~1));
      return utf8.decode(b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf ? b.subarray(3) : b);
    }

    function readTask(b, where) {
      if (b.length < 20 || b.length > 4 * 1024 ** 2) return null;
      // Only a file that starts with < (after its byte order mark) and names a Task near the top is decoded whole.
      const start = decoded(b.subarray(0, Math.min(b.length, 4096)));
      if (!/^\s*</.test(start) || !/<(?:[\w.-]+:)?Task[\s>]/.test(start)) return null;
      const task = kid(xml(decoded(b)), "Task");
      const inTasks = /(?:^|\\)Windows\\(?:System32|SysWOW64)\\Tasks(?:\\|$)/i.exec(where.folder);
      if (!task || !(/\/mit\/task/i.test(task.attrs.xmlns || "") || inTasks || kid(task, "Actions"))) return null;

      const info = kid(task, "RegistrationInfo"), settings = kid(task, "Settings"), actions = kid(task, "Actions");
      const below = inTasks ? where.folder.slice(inTasks.index + inTasks[0].length) : "";
      const name = inTasks ? "\\" + (below ? below + "\\" : "") + where.name : said(info, "URI") || where.name;
      const date = taskDate(said(info, "Date")), writer = said(info, "Author"), author = /^\$\(@/.test(writer) ? "" : writer;
      const who = /\\|^\S+$/.test(author) ? author : ""; // "FS01\\j.example" is an account, "Microsoft Corporation" is not
      const first = kid(task, "Principals") ? kid(task, "Principals").kids.find((k) => k.name === "Principal") : undefined;
      const user = said(first, "UserId"), group = said(first, "GroupId");
      const account = user ? ACCOUNTS[user.toUpperCase().replace(/^NT AUTHORITY\\/, "")] || user : "";
      const runsAs = (account || (group ? GROUPS[group.toUpperCase()] || "anyone in the group " + group : "the account that made it")) + (said(first, "RunLevel") === "HighestAvailable" ? ", with the highest rights it has" : "");
      const when = whenOf(kid(task, "Triggers")), hidden = said(settings, "Hidden").toLowerCase() === "true", off = said(settings, "Enabled").toLowerCase() === "false";
      const from = (where.folder ? where.folder + "\\" : "") + where.name;
      const out = { what: "Scheduled task", records: 1, notes: [] };
      const line = cut([`Task ${name}`, "runs as " + runsAs, when.split("; ").map((w) => w.charAt(0).toLowerCase() + w.slice(1)).join("; "), hidden && "hidden", off && "turned off"].filter(Boolean).join("; "), 400);

      const runs = (actions ? actions.kids : []).filter((k) => k.name === "Exec" && said(k, "Command")).slice(0, 50);
      const events = [], programs = [];
      for (const run of runs) {
        const program = said(run, "Command"), given = said(run, "Arguments"), command = cut(given ? program + " " + given : program, 2000);
        if (date.t) events.push({ t: date.t, kind: "task", what: "Scheduled task made", who, path: program, command, detail: line, from: from + ", RegistrationInfo, Date" });
        const facts = [{ label: "Task", value: name }, { label: "Runs as", value: runsAs }, { label: "When", value: when }];
        if (given) facts.push({ label: "Arguments", value: cut(given, 1000) });
        if (said(run, "WorkingDirectory")) facts.push({ label: "Starts in", value: said(run, "WorkingDirectory") });
        if (author) facts.push({ label: "Author", value: author });
        if (hidden) facts.push({ label: "Hidden", value: "Yes" });
        if (off) facts.push({ label: "Turned off", value: "Yes" });
        programs.push({ path: program, by: "task", who: account, first: date.t, last: 0, count: 0, facts, from: from + ", Actions, Exec" });
      }
      if (!runs.length) {
        const handler = kid(actions, "ComHandler");
        out.notes.push(handler ? `The task ${name} starts a part of Windows by its class id (${said(handler, "ClassId") || "not given"}), not a program, so no program is listed for it.` : `The task ${name} has no program to run.`);
        if (date.t && handler) events.push({ t: date.t, kind: "task", what: "Scheduled task made", who, path: "", detail: line + "; starts a part of Windows, not a program", from: from + ", RegistrationInfo, Date" });
      }
      if (date.t && !date.zone) out.notes.push("A task's date is written in the machine's own time zone and does not say which: it is shown as written, so it can be hours away from the true time.");
      if (!date.t) out.notes.push(`The task ${name} does not say when it was made: the file's own times in the file list are the next place to look.`);
      if (events.length) out.events = events;
      if (programs.length) out.programs = programs;
      return out;
    }

    // ---- PowerShell history
    // Why a typed command is worth a look. Each line is tried against all of them, 2,000 characters at most.
    const TOOLS = [
      [/\brclone(?:\.exe)?\b/i, "rclone, which copies files to cloud storage"], [/\bmega(?:cmd|sync|tools|client)(?:\.exe)?\b|\bmega-(?:put|login|sync)\b/i, "a MEGA tool, which copies files to cloud storage"],
      [/\bazcopy(?:\.exe)?\b/i, "AzCopy, which copies files to cloud storage"], [/\b(?:winscp|pscp|psftp)(?:\.com|\.exe)?\b/i, "a tool that copies files to another computer"],
      [/\bngrok(?:\.exe)?\b/i, "ngrok, which tunnels out of a network"], [/\bplink(?:\.exe)?\b/i, "plink, which tunnels over SSH"],
      [/\b(?:chisel|cloudflared|ligolo(?:-ng)?|frpc)(?:\.exe)?\b/i, "a tunnelling tool"],
    ];
    const FETCHES = /\b(?:downloadstring|downloaddata|downloadfile|invoke-webrequest|invoke-restmethod|iwr|irm|curl|wget|start-bitstransfer|net\.webclient)\b|\bbitsadmin(?:\.exe)?\s[^|]*\/transfer|\bcertutil(?:\.exe)?\s[^|]*-urlcache/i;
    function worth(line) {
      const s = line.length > 2000 ? line.slice(0, 2000) : line, why = [];
      const fetches = FETCHES.test(s);
      if (fetches && /\b(?:iex|invoke-expression)\b/i.test(s)) why.push("Downloads code and runs it");
      else if (fetches && /\b(?:https?|ftp):\/\//i.test(s)) why.push("Downloads from the internet");
      // PowerShell takes any start of -EncodedCommand (-e, -en, -enc ...) and -ec.
      let encoded = false;
      if (/\b(?:powershell|pwsh)(?:\.exe)?\b/i.test(s)) for (const m of s.matchAll(/\s[-/](e[a-z]{0,13})\s+["']?[A-Za-z0-9+/]{20,}={0,2}(?=["'\s]|$)/gi)) if ("encodedcommand".startsWith(m[1].toLowerCase()) || m[1].toLowerCase() === "ec") encoded = true;
      if (encoded) why.push("An encoded command, hidden until it is decoded");
      else if (/\bfrombase64string\b/i.test(s)) why.push("Decodes hidden text, often a hidden command");
      if (/\bset-mppreference\b.*-disable\w+\s+(?:\$true|1)\b|\b(?:sc(?:\.exe)?\s+(?:stop|delete|config)|stop-service|net1?(?:\.exe)?\s+stop)\s+(?:-name\s+)?["']?windefend\b|\bdisableantispyware\b|\buninstall-windowsfeature\b.*windows-defender/i.test(s)) why.push("Turns off virus scanning");
      else if (/\b(?:add|set)-mppreference\b.*-exclusion(?:path|process|extension)\b/i.test(s)) why.push("Keeps something out of virus scanning");
      if (/\b(?:clear-eventlog|remove-eventlog)\b|\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\.clearlog\(/i.test(s)) why.push("Clears an event log");
      if (/\bvssadmin(?:\.exe)?\s+(?:delete\s+shadows|resize\s+shadowstorage)\b|\bwmic(?:\.exe)?\s+shadowcopy\s+delete\b|\bwin32_shadowcopy\b.*\b(?:delete|remove)|\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)\b/i.test(s)) why.push("Deletes shadow copies, Windows' own backups");
      if (/\bclear-history\b|\bhistorysavestyle\s+savenothing\b|\b(?:remove-item|rm|del|erase)\b.*(?:historysavepath|consolehost_history)/i.test(s)) why.push("Clears or turns off this history");
      for (const [tool, words] of TOOLS) if (tool.test(s)) { why.push("Names " + words); break; }
      if (/\bnet1?(?:\.exe)?\s+(?:localgroup|group)\s+["']?(?:administrators|domain admins|enterprise admins)["']?\s.*\/add\b|\badd-(?:localgroupmember|adgroupmember)\b.*\b(?:administrators|domain admins|enterprise admins)\b/i.test(s)) why.push("Puts an account in an administrators group");
      else if (/\bnet1?(?:\.exe)?\s+user\s.*\/add\b|\bnew-(?:localuser|aduser)\b/i.test(s)) why.push("Adds an account");
      // As many reasons as fit in the 120 characters a row's note has, the first always.
      let note = why.shift() || "";
      for (const more of why) if (note.length + more.length + 2 <= 120) note += "; " + more;
      return note;
    }

    function readHistory(b, where) {
      // The newest commands are at the end, so a file too long to be real is read from its last 16 MB.
      const most = 16 * 1024 ** 2, tail = b.length > most ? b.subarray(b.length - most) : b;
      if (tail.length >= 2 && !(tail[0] === 0xff && tail[1] === 0xfe)) for (let i = 0, n = Math.min(tail.length, 4096); i < n; i++) if (!tail[i]) return null; // not text
      const lines = decoded(tail).split(/\r?\n/).filter((line) => line.trim());
      if (b.length > most) lines.shift();
      const from = source(where), t = sane(where.modified) ? where.modified : 0, row = (line) => ({ text: cut(line, 499), note: worth(line) });
      const out = { what: "PowerShell command history", records: lines.length, notes: ["This file keeps no times: it has the order the commands were typed in, not when."] };
      if (!lines.length) { out.notes = ["The history is empty."]; return out; }
      const rows = [];
      for (let i = lines.length - 1; i >= 0 && rows.length < 200; i--) rows.push(row(lines[i]));
      out.lists = [{ title: "PowerShell commands typed", who: where.user, from, t, rows }];
      if (lines.length > 200) {
        // Never lose a command worth a look to the limit of 200: the older ones get a list of their own.
        const older = [];
        let left = 0;
        for (let i = lines.length - 201; i >= 0; i--) { const r = row(lines[i]); if (!r.note) continue; if (older.length < 200) older.push(r); else left++; }
        out.notes.push(`Only the newest 200 of its ${count(lines.length)} commands are listed.` + (left ? ` ${count(left)} more of the older ones are worth a look but are not listed.` : ""));
        if (older.length) out.lists.push({ title: "Older PowerShell commands worth a look", who: where.user, from, t, rows: older });
      }
      return out;
    }

    // ---- which kind it is
    function read(bytes, given) {
      const g = given || {}, time = (x) => (typeof x === "number" && x > 0 ? x : 0);
      const where = { name: String(g.name || ""), folder: String(g.folder || ""), user: String(g.user || ""), created: time(g.created), modified: time(g.modified) };
      const b = bytes, name = where.name.toLowerCase();
      if (!b || b.length < 4) return null;
      const done = (out) => { if (out && out.notes && !out.notes.length) delete out.notes; return out; };
      if (isLink(b, 0)) return done(readShortcut(b, where));
      if (b.length >= 512 && u32(b, 0) === 0xe011cfd0 && u32(b, 4) === 0xe11ab1a1) return name.endsWith(".automaticdestinations-ms") || hasDestList(b) ? done(readJumpList(b, where)) : null;
      if (name.endsWith(".customdestinations-ms") || (b.length >= 100 && u32(b, b.length - 4) === 0xbabffbab)) return done(readCustomList(b, where));
      if (name === "consolehost_history.txt" || (name.endsWith("_history.txt") && /(?:^|\\)PSReadLine$/i.test(where.folder))) return done(readHistory(b, where));
      return done(readTask(b, where));
    }
    // A compound file with another name is a jump list only when it has the stream every jump list has.
    function hasDestList(b) {
      try { return compound(b).streams.some((s) => s.name.toLowerCase() === "destlist"); } catch (e) { return false; }
    }
    return { read };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).links = reader;
})(typeof window !== "undefined" ? window : globalThis);
