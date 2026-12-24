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
//   a scheduled task An event `task` when it says when it was made, the program it starts, by `task`, and always
//                    `task`: { name, program, command, handler, off, hidden, runsAs, when, author }. `program` and
//                    `command` are its first program's, "" when it has none; `handler` is true when what it starts
//                    is a part of Windows, by its class id, and not a program.
//   the history      The list "PowerShell commands typed", newest first, with a note on a command worth a look,
//                    and past 200 commands "Older PowerShell commands worth a look".
//
// look(bytes, where) opens one of these for a person: every field of a shortcut, a row for each entry of a jump
// list or line of the history, what a task does and, one step in, the task's own XML.
//
// A password, key, token or cookie in a command is never given back: "(hidden)" takes its place.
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
    const source = (where) => hide(where.name + (where.folder ? ", in " + where.folder : "")); // a shortcut to a web page is named after its address

    // ---- what must not be shown (evtx.js and links.js have the same lines, and a test compares them)
    // A command or a script can have a password, key, token or cookie in it. Each pattern finds one kind of
    // place for one and leaves the words around it, so that the line still reads as it did. A variable, another
    // option or a call is left alone: it is not the secret itself. When in doubt the value is hidden. No pattern
    // may look far for its end, because a script can be a megabyte with no space in it.
    const HID = "(hidden)";
    const NAMED = "(?:pass(?:words?|wd|phrase|code)|pwd|secret|token|cookies?|(?:api|access|account|auth|client|encryption|licen[cs]e|master|private|product|secret|shared|signing|storage)[-_ ]?key)";
    const WORTH_HIDING = /pass|obscure|pwd|secret|token|key|cookie|credential|authorization|bearer|securestring|(?:^|\s)["']?[-/]{1,2}(?:p|rp|hp|u|ntlm|rc4|lm|aes|hash)|\bnet1?(?:\.exe)?["']?(?:\s{1,50}|<\/Command>\s{0,50}<Arguments>)use|[?&](?:sig|signature|code|auth)=|:\/\/[^\s\/@]{1,300}@|eyJ|gh[pousr]_|glpat-|AKIA|ASIA|AIza|xox|sk-|(?:[A-Z0-9]{5}-){4}[A-Z0-9]{5}/i;
    // A value is in quotes (written &quot; inside XML) or goes on to the next space, or to the end of its XML element.
    const INXML = "&quot;(?:[^&<\\r\\n]|&(?!quot;)){0,300}(?:&quot;)?", QUOTED = "\\\\?\"[^\"\\r\\n]*\"?|'[^'\\r\\n]*'?|" + INXML, VALUE = "(" + QUOTED + "|(?:[^\\s\"'<]|<(?!/))+)", PART = "(" + QUOTED + "|(?:[^\\s\"';<]|<(?!/))+)";
    const isCode = (v) => v.length < 300 && (/^\(hidden/.test(v) || /^(?:\*|\$?(?:true|false|null)|0x[0-9a-f]{1,16}|%\w+%|<[^<>]*>|--?[a-z][\w-]*(?:[:=].*)?|\/[a-z?]{1,12}(?::.*)?|\([a-z$[(].*|\[[a-z].*|@[({].*|\$[({].*|\$(?:\w+:)?\w*(?:pass|pwd|cred|secret|token|key|cookie|auth|_|input|args)\w*(?:[.[].*)?)$/i.test(v));
    // On the right of an equals sign there may also be a command (Read-Host), a call (f.x()) or the start of a list.
    const isCall = (v) => v.length < 300 && /^(?:[{[(].*|none|(?:add|convertfrom|convertto|get|import|invoke|join|new|out|read|select|set)-[a-z]+\)?|[a-z_][\w.]*\(.*|\$\w+(?:[.:[].*)?)$/i.test(v);
    const put = (v, call) => {
      const q = /^(?:\\?["']|&quot;)/.exec(v), inside = q ? v.slice(q[0].length) : v;
      if (q ? !inside || /^["']|^[\s),;]|^(?:\$\w+|\$\([^)]*\)|\(hidden\)|%\w+%)(?:\\?["']|&quot;)?$/.test(inside) : isCode(v) || (call && isCall(v))) return v; // an empty value, one that ends something else, or a variable in quotes
      return q ? q[0] + HID + (/(?:["']|&quot;)$/.test(inside) ? q[0] : "") : HID;
    };
    const after = (all, before, v) => before + put(v), set = (all, before, v) => before + put(v, true), gone = (all, before) => before + HID;
    const GAP = "(?:\\s{0,20}[:=]\\s{0,20}|[ \\t]{1,40})", WORD = "(?:\"[^\"\\r\\n]*\"|" + INXML + "|[^\\s\"/][^\\s\"]*)", TYPED = "(\"[^\"\\r\\n]*\"?|" + INXML + "|[^\\s\"/*(|&<>](?:[^\\s<]|<(?!/))*)";
    const TO = "[\"']?(?:\\s{1,20}|</Command>\\s{0,50}<Arguments>)", NET = "\\bnet1?(?:\\.exe)?" + TO; // from a program to its arguments, also as a task writes them
    const many = (text) => new RegExp(text, "gi");
    // Programs that take a password as -p. The rest of the line is read with that in mind.
    const TAKES_P = many("\\b(?:p[as]exec(?:64|svc)?|ps(?:kill|list|service|loggedon|info|shutdown)(?:64)?|wmic|schtasks|sqlcmd|osql|bcp|sshpass|plink|pscp|psftp|winscp|cmdkey|runas|crackmapexec|netexec|nxc|evil-winrm|xfreerdp|mysql\\w{0,12}|curl|(?:win|un)?rar|7z[arg]?)(?:\\.exe|\\.com)?" + TO + "[^\\r\\n]{0,4000}");
    const APART = many("([\\s>][\"']?[-/](?:rp|pw|p)" + GAP + ")" + VALUE);
    const withP = (line) => (/^(?:mysql|(?:win|un)?rar|7z)/i.test(line) ? line.replace(/(\s"-h?p)([^"\r\n]+)/g, gone).replace(/([\s>]'?-h?p)("[^"\r\n]*"?|(?:[^\s"'<]|<(?!\/))+)/g, gone)
      : /^curl/i.test(line) ? line.replace(/(\s(?:-u|-U|--(?:proxy-)?user)\s{0,20}["']?[^\s:"']{1,200}:)([^\s"']+)/g, after) : line.replace(APART, after));
    const HIDE = [
      [/-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[^-]*(?:-----END [A-Z ]{0,40}PRIVATE KEY-----)?/g, HID],
      // tokens that are known by their shape, and Windows product keys
      [/\b(?:eyJ[\w-]{8,}\.[\w-]{4,}(?:\.[\w-]*)?|gh[pousr]_\w{20,}|github_pat_\w{20,}|glpat-[\w-]{16,}|A[KS]IA[0-9A-Z]{16}|AIza[\w-]{30,}|xox[a-z]-[\w-]{10,}|sk-[\w-]{20,}|(?:[A-Z0-9]{5}-){4}[A-Z0-9]{5})/g, HID],
      [/(:\/\/[^\s:@\/"']{1,200}:)([^\s@"']{1,200})(?=@)/g, after],                                          // https://name:password@host
      [many("([?&][\\w.-]{0,40}?(?:" + NAMED + "|sig|signature|code|auth|key)=)([^\\s&\"'<>]+)"), after],
      [/(\bauthorization["']?\]?\s{0,20}[:=,]\s{0,20}["']?(?:(?:bearer|basic|token|digest|ntlm|negotiate)\s{1,20})?)([^\s"',;]+)/gi, (all, before, v) => before + (/^(?:bearer|basic|token|digest|ntlm|negotiate)$/i.test(v) ? v : put(v, true))],
      [/(\bbearer\s{1,20})([\w.~+/=-]{16,})/gi, gone],
      [/(\bcookie["']?\s{0,20}:\s{0,20}["']?)([^"'\s$(:][^"'\r\n]*)/gi, gone],
      [/((?:"[^"\r\n]{1,300}"|'[^'\r\n]{1,300}'))(?=\s{0,20}\|\s{0,20}ConvertTo-SecureString)/gi, (v) => put(v)],
      [many("(ConvertTo-SecureString\\s{1,20}(?:-String\\s{1,20})?)" + VALUE), after],
      [many("((?:Network|PS)Credential[\"']?\\]?(?:::new)?\\s{0,20}(?:-ArgumentList\\s{0,20})?\\(?\\s{0,20}(?:\"[^\"\\r\\n]*\"|'[^'\\r\\n]*'|[^\\s\"',()]{1,200})\\s{0,20},\\s{0,20})" + PART), set],
      [many("(<[\\w:.-]{0,60}?" + NAMED + "(?:\\s[^<>]{0,300})?>\\s{0,50}(?:<value>)?)([^<]+)"), gone],
      [many("(" + NET + "user\\s{1,20}" + WORD + "\\s{1,20})" + TYPED), after],                               // net user name password /add
      [many("(" + NET + "use\\s{1,20}(?:[^\\s\\\\]{1,20}\\s{1,20})?\"?\\\\\\\\[^\\s\"]+\"?\\s{1,20})" + TYPED), after], // net use X: \\server\share password
      [many("(" + NET + "use\\s[^\\r\\n]{0,400}?/user:(?:\"[^\"\\r\\n]*\"|\\S+)\\s{1,20})" + TYPED), after],
      [TAKES_P, withP],
      // rclone takes its settings as pairs of words: rclone config create name sftp host x pass y
      [many("\\brclone(?:\\.exe)?[\"']?\\s{1,20}(?:config\\s{1,20}(?:create|update|password)|obscure)\\s[^\\r\\n]{0,4000}"),
        (line) => line.replace(many("(\\s(?:obscure|\\w{0,30}pass(?:word)?2?|token|bearer_token|key_pem|\\w{0,30}secret\\w{0,20}|api_key|key|\\w{0,30}credentials)\\s{1,20})" + VALUE), after)],
      [/((?:^|\s)["']?[-/](?:ntlm|rc4|lm|aes128|aes256|hashes|hash|pth)(?:[:=]|\s{1,20}))((?:[0-9a-f]{32})?:[0-9a-f]{32}|[0-9a-f]{32,64})(?![\w])/gi, (all, before, v) => (/hash["']?.$/i.test(before) && !v.includes(":") ? all : before + HID)], // a password's hash, used in place of it
      [many("((?:^|[\\s\"'(,;=|&`>])[-/]{1,2}(?!no[-_]?pass)(?!bypass)[\\w-]{0,40}?(?:" + NAMED + "|pass|pw)" + GAP + ")" + VALUE), after],   // -Password x, /password:x, --api-key=x
      [many("((?:PublicKey)?(?:" + NAMED + "|\\bpass)\\\\?[\"']?\\]?\\s{0,20}(?:=(?!=)|:(?![:/\\\\]))\\s{0,20})" + PART), (all, before, v) => (/^publickey/i.test(before) ? all : set(all, before, v))],                          // password=x, "token": "x", $secret = 'x'
      [many("((?:^|[\\s>])[\"']?[-/]p:)" + VALUE), (all, before, v) => (/^\w+=/.test(v) ? all : before + put(v))],                 // /p:x, but /p:Name=Value is a build setting
    ];
    function hide(text) {
      let s = String(text === undefined || text === null ? "" : text);
      if (WORTH_HIDING.test(s)) for (const [find, put] of HIDE) s = s.replace(find, put);
      return s;
    }
    // A value whose own name says it is a secret. A number that points at one (a token's handle) is not one.
    const SECRET_NAME = new RegExp("^(?!.*public).{0,200}(?:" + NAMED + "|credentials?)$", "i");
    const shown = (name, value) => (typeof name === "string" && SECRET_NAME.test(name) && value && !/^(?:-|%%\d+|\d{1,3}|0x[0-9a-f]+|true|false|\{[^}]*\}|\(hidden\))$/i.test(value) ? HID : value);

    // powershell -EncodedCommand <Base64 of UTF-16 text>, in any of the ways it may be shortened: -e, -enc, -ec.
    // Gives back the command and what it says. When what it says has a secret in it, that is hidden and the
    // Base64 is cut before it.
    const ENCODED = /((?:^|[\s"'>;])[-/\u2013\u2014\u2015](e[a-z]{0,13})["']?(?:\s{1,2000}|:)["']?)([A-Za-z0-9+/]{8,})(={0,2})/gi;
    function unpack(code) {
      let text = "";
      try {
        const raw = atob(code.length % 4 === 1 ? code.slice(0, -1) : code);
        for (let i = 0; i + 1 < raw.length; i += 8192) {
          const units = [];
          for (let k = i; k + 1 < raw.length && k < i + 8192; k += 2) units.push(raw.charCodeAt(k) | raw.charCodeAt(k + 1) << 8);
          text += String.fromCharCode.apply(null, units);
        }
      } catch (e) { return ""; }
      // Anything can be read as Base64. Text is mostly letters of one alphabet and has no control characters.
      let odd = 0;
      for (let i = 0; i < text.length; i++) { const c = text.charCodeAt(i); if (c < 9 || (c > 13 && c < 32) || c > 0xfffc) return ""; if (c > 0x24f) odd++; }
      return text.length < 3 || odd * 3 > text.length ? "" : text;
    }
    function plainly(command) {
      const said = [];
      const s = String(command === undefined || command === null ? "" : command).replace(ENCODED, (all, before, name, code) => {
        const text = "encodedcommand".startsWith(name.toLowerCase()) || name.toLowerCase() === "ec" ? unpack(code) : "";
        if (!text) return all;
        const safe = hide(text);
        said.push(safe);
        if (safe === text) return all;
        let same = 0;
        while (same < safe.length && safe[same] === text[same]) same++;
        return before + code.slice(0, Math.floor(same * 2 / 3) * 4) + HID;
      });
      return { text: hide(s), decoded: said.join("\n") };
    }
    // ---- to here
    // A program and what it is told, with nothing in either that must not be shown. They are read together,
    // because which option is a password depends on the program.
    function safe(program, args) {
      const given = tidy(args), first = tidy(program), all = plainly(given ? first + " " + given : first);
      return { command: all.text, args: given ? (all.text.startsWith(first + " ") ? all.text.slice(first.length + 1) : plainly(given).text) : "", decoded: all.decoded };
    }

    // ---- shortcuts
    const isLink = (b, o) => o + 76 <= b.length && u32(b, o) === 0x4c && u32(b, o + 4) === 0x00021401 && u32(b, o + 8) === 0 && u32(b, o + 12) === 0xc0 && u32(b, o + 16) === 0x46000000;
    const DRIVES = { 2: "a removable drive", 4: "a network drive", 5: "a CD or DVD", 6: "a RAM disk" };

    // The list of places a shortcut walks through to reach its target (drive, folders, file), as a path. It is
    // only used when the shortcut has no plainer record, so the kinds of place that are not files are left out.
    const ADDRESS = /^[a-z][a-z0-9+.-]{1,40}:/i; // not a drive letter
    function idPath(b, from, to, L) {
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
            // From version 7 on it also has the number of the file's record in the $MFT: 6 bytes, then how often it was used.
            L.entry = version >= 7 && p + 24 <= end ? u32(b, p + 16) + u16(b, p + 20) * 4294967296 : 0;
            L.sequence = L.entry ? u16(b, p + 22) : 0;
            break;
          }
          add(long || (b[o + 2] & 4 ? wide(b, o + 14, end) : narrow(b, o + 14, end)));
        } else if (sort === 0x40) {
          const place = narrow(b, o + 5, end);
          if (place.startsWith("\\\\")) path = place; else add(place);
        } else if (b[o + 2] === 0x61 && n > 10) { // a web address, or another program's own (ms-settings:), with some data before it when it has any
          const data = u16(b, o + 4), text = (from) => (b[o + 3] & 0x80 ? wide(b, from, end) : narrow(b, from, end));
          for (const from of [o + 8 + data, o + 6 + data]) if (ADDRESS.test(text(from))) { path = text(from); break; }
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
        marks: u32(b, at + 24), iconIndex: u32(b, at + 56) | 0, show: u32(b, at + 60), hotkey: u16(b, at + 64), admin: !!(flags & 0x2000),
        name: "", relative: "", start: "", args: "", icon: "", machine: "", droids: null, entry: 0, sequence: 0, env: "", ids: "", target: "", whole: false };
      const done = () => {
        const join = (a, rest) => (rest ? a.replace(/\\$/, "") + "\\" + rest : a);
        // The plainest record first: the path on this machine, then the share. After those the list of places when
        // it is a whole path, the path as typed (which can still have %windir% in it), and last a relative one.
        L.target = tidy(L.local ? join(L.local, L.rest) : L.share ? join(L.share, L.rest) : ((/^(?:[A-Za-z]:\\|\\\\)/.test(L.ids) || ADDRESS.test(L.ids)) && L.ids) || L.env || L.ids || L.relative);
        L.args = L.args.replace(/\u0000+$/, "");
        return L;
      };
      let o = at + 76;
      if (flags & 1) {
        const n = u16(b, o);
        if (o + 2 + n > end) return done();
        L.ids = idPath(b, o + 2, o + 2 + n, L);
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
        L[key] = flags & 0x80 ? utf16.decode(b.subarray(o + 2, o + 2 + size)) : narrow(b, o + 2, o + 2 + size);
        o += 2 + size;
      }
      // The blocks after the strings. The tracker block names the machine the target was on; the environment
      // block has the target as it was typed, with %windir% and the like still in it.
      for (let i = 0; i < 64 && o + 8 <= end; i++) {
        const n = u32(b, o), mark = u32(b, o + 4);
        if (n < 8 || o + n > end) break;
        if (mark === 0xa0000003 && n >= 32) { const m = narrow(b, o + 16, o + 32); if (/^[\x21-\x7e]{1,15}$/.test(m)) L.machine = m; if (n >= 96) L.droids = [32, 48, 64, 80].map((k) => tracked(b, o + k)); }
        else if (mark === 0xa0000001 && n >= 788) L.env = wide(b, o + 268, o + 788) || narrow(b, o + 8, o + 268);
        else if (mark === 0xa000000c && !L.ids) L.ids = idPath(b, o + 8, o + n, L); // the same list of places, kept here when the target could not be reached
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
      if (L.args && !short) parts.push((/\s{20,}/.test(L.args) ? "arguments padded with blank space, which hides them in the shortcut's own window: " : "arguments: ") + cut(safe(L.target, L.args.replace(/\s{2,}/g, " ")).args, 160));
      const file = [L.made && "made " + stamp(L.made), L.changed && "changed " + stamp(L.changed), !L.folder && (L.size || L.changed) && count(L.size) + " bytes"].filter(Boolean).join(", ");
      if (file && !short) parts.push("target " + file);
      const line = parts.join("; ");
      return cut(line.charAt(0).toUpperCase() + line.slice(1), short ? 119 : 400);
    }
    // What a shortcut runs, when it says more than its target: { command, decoded }.
    const runOf = (L) => { const run = safe(L.target, L.args); return { command: L.args ? cut(run.command, 2000) : "", decoded: L.args ? cut(run.decoded, 1999) : "" }; };

    function readShortcut(b, where) {
      const L = link(b, 0, b.length);
      if (!L) return null;
      const out = { what: "Shortcut", records: 1, notes: [] }, from = source(where);
      if (!L.whole) out.notes.push("The shortcut is cut short, so some of it could not be read.");
      if (!L.target) { out.notes.push("The shortcut does not name what it opens as a path or an address."); return out; }
      // Windows makes a shortcut in a Recent folder when a file is opened and writes it again each time, so
      // its own times are the first and the last opening. A shortcut anywhere else was put there by someone.
      const recent = !where.folder || /(?:^|\\)Recent(?:\\|$)/i.test(where.folder);
      const kind = recent ? "opened" : "shortcut", detail = about(L, "", ""), { command, decoded } = runOf(L), target = hide(L.target);
      const made = sane(where.created) ? where.created : 0, changed = sane(where.modified) ? where.modified : 0;
      // An address has no path: Windows also keeps a shortcut to each web page that was opened from a document or an app.
      const address = ADDRESS.test(target), page = /^https?:/i.test(target) ? "Web page" : "Address";
      const event = (t, words) => {
        const what = !address || !recent ? words : words === "Opened" ? page + " opened" : page + " first opened";
        const e = { t, kind, what, who: where.user, path: address ? "" : target, detail: address ? cut([target, detail].filter(Boolean).join("; "), 399) : detail, from }; 
        if (command) e.command = command;
        if (decoded) e.decoded = decoded;
        return e;
      };
      if (!made && !changed) {
        out.lists = [{ title: recent ? "Recent files, from shortcuts" : "Shortcuts", who: where.user, from, t: 0, rows: [{ text: command || target, note: about(L, "", "", true) }] }];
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
      ff99ba2fb2e34b73: "Calculator", "6bb98fb8cdc26d69": "Calculator", "9a165f62edbfa161": "Microsoft Store", "1c7a9be1b15a03ba": "Snipping Tool", "16f2f0042ddbe0e8": "Windows Terminal",
      ea64ce14e5470c33: "PowerShell", "9d5f66f86ab736a4": "PowerShell", e5e8d6a9806e3122: "Paint", "6f39a16f693777f6": "Paint 3D", ae6df75df512bd06: "Media Player",
      "4cb9c5750d51c07f": "Films & TV", dd7c3b1adb1c168b: "Game Bar", "497f749b9f1a5d16": "Xbox", f18460fded109990: "Settings", f7699cf2eed599ac: "Windows Security",
      "573770283dc3d854": "Windows Security", c01827d56ff89056: "Sticky Notes", af562050be9059be: "Clock", "4cbeb0480f758c36": "Camera", "32f853cab6886b4f": "Sound Recorder",
      "24728462b60c215d": "Maps", c1a23584164c3dce: "Microsoft To Do", "8e4e81d9adc545b8": "Phone Link", dfc4675a96730ede: "Feedback Hub", "69d97cdc8d4d5043": "Mail",
      a97085ebdc30067f: "Calendar", "93fdc7888e5fc5b4": "Outlook", "8747c7d73d929c6a": "OneNote", a7ba40025dac9a67: "Microsoft 365", d67eec451f4b0a17: "Microsoft Teams",
      a55ed4fbb973aefb: "Microsoft Teams", "25ae2a516f67fe5e": "Copilot", "43929ae4535c8dea": "Skype", "60522820a2d53a23": "OneDrive", "171bf8237635a2ce": "Visual Studio Code",
      a622d0c5f59316dd: "Discord", "447e6aa2bbdfbc8a": "Slack", c830762833f50d19: "WhatsApp", "41f23bb65d5a09df": "Telegram", "532001fc78e4e796": "Spotify", "5b74df9d69366704": "Claude",
      "352fd027c0e8f0e5": "Zoom", "9d78513a8998829c": "Run", "407962ce3d4220f": "Brave", "3373c9ebc3a5e445": "Chromium", b4ff8bc9b3de2a24: "Google Chrome", b45b72ca25b8cc96: "Google Chrome",
      "69639df789022856": "Google Chrome", "9501e18d7c2ab92e": "Google Chrome", "225bb61db2f318c1": "Google Chrome", "48499db33039e897": "Google Chrome", ff13ca23fee04978: "Google Chrome",
      "188f5ec9d11ded56": "Microsoft Edge", e4ed22b324357c2e: "Microsoft Edge", "53b77523eaecddc1": "Microsoft Edge", "39a55e8d68262d97": "Microsoft Edge",
      "8eff091da6ff8c78": "Microsoft Edge", "9c08ad74ad8708df": "Publisher", add5cfb547126174: "Visio", d307185e028d05b8: "Project", "78f0afb5bd4bb278": "Skype for Business",
      "48044e483d765274": "Excel 2016", beb8bc0ef1324736: "Excel 2016", bb334f6f3d6bab9f: "PowerPoint 2016", b84186c467d8bbb0: "Outlook 2016", "8fdb062f1e486cac": "PowerPoint 2013",
      bd6943b2370ade2b: "Outlook 2013", "5f6e7bc0fb699772": "PowerPoint 2010", "5d6f13ed567aa2da": "Outlook 2010", "47bb2136fda3f1ed": "Word 2013", "69bacc0499d41c4": "Excel 2013",
      "4293e440ad719476": "Word 2016", b4208a73591fc994: "Outlook 2007", d38a3ea7ec79fbed: "LibreOffice Writer", "83dd64e7fa560bd5": "LibreOffice Calc",
      ecd1a5e2c3af9c46: "LibreOffice Impress", "7dca40fd2a5a971f": "LibreOffice", "6728dd69a3088f97": "Command Prompt", bc0c37e84e063727: "Command Prompt",
      "7579c6d1089a8e": "Remote Desktop", "766c6474ef2adc83": "Registry Editor", bf5191a0bdb54f21: "Task Manager", "6642ee36ab1c2fda": "Microsoft Management Console",
      cf02284227526d80: "PowerShell ISE", f8a80f11ae9ed95c: "PowerShell ISE", "44be3b15926df2a4": "HTML Application host (mshta)", "9f5c7755804b850a": "Windows Script Host",
      fa3801b9c2f0793a: "rundll32", e36bfc8972e5ab1d: "XPS Viewer", "3925129437c1c391": "Character Map", "14a48fbe3d43239a": "System Information", "2a182467a7e7d083": "Internet Explorer",
      "6758a3a018631c8d": "Firefox", "4444c839790412e": "WinSCP", "2a359834369a436c": "TeamViewer", a22bb0c44c1611cb: "AnyDesk", efb151a4f9c0d758: "RustDesk",
      "157cc8f245a41cfc": "FileZilla", "786a2dba7474e9c8": "FileZilla", f46317c14162d1d6: "Pageant", f6e111df965c42: "PuTTYgen", "8fb96bf3df8e3b29": "PuTTY", "1e9c8a0aaad0d103": "PuTTY",
      fe57f5df17b45fe: "Wireshark", d9fc2bd0eb9f97a4: "Advanced IP Scanner", d1e84cb0f3eb9044: "Everything", c62ffff28dbf17e9: "Everything", "2fc20fb544cbf2a9": "KeePass",
      d97efdf3888fe7eb: "KeePass", f387adc2b77c5529: "KeePassXC", "23ef200ca6364eff": "VirtualBox", e4cc848987d177fa: "VMware Workstation", "59e2b861b6f62b20": "VMware Player",
      b37f432ffcc36ce3: "Node.js", "588cea7e4abed698": "Adobe Acrobat", "91a7eda1dda690f4": "Adobe Acrobat", "7010c278903c2b0f": "Adobe Acrobat", "89b0d939f117f75c": "Adobe Acrobat",
      "8a461f82e9eb4102": "Foxit Reader", a0c14af241d40144: "Foxit Reader", ecf56f5453131993: "SumatraPDF", "70d9ada92108d731": "IrfanView", c634153e7f5fce9c: "IrfanView",
      "3866ff352d7719e1": "Paint.NET", "9c0b5be84aaf30a": "Sublime Text", "959668a81d4f220e": "Sublime Text", "83b03b46dcd30a0e": "iTunes", ec3e36af0cdcb3e1: "Steam",
      f674c3a77cfe39d0: "Winamp", "4f1b0725a5cedd54": "Windows Media Player", "5c05855efcd9a868": "Windows Media Player", "53ed6beaec6cb380": "Dropbox",
    };
    function programOf(name) {
      const dot = name.indexOf("."), id = (dot < 0 ? name : name.slice(0, dot)).toLowerCase().replace(/^0+(?=.)/, "");
      const known = /^[0-9a-f]{1,16}$/.test(id) ? APPS[id] || "" : "";
      return { known, id: /^[0-9a-f]{1,16}$/.test(id) ? id : "", name: known || "an unknown program", lead: "in the jump list of " + (known || "an unknown program" + (/^[0-9a-f]{1,16}$/.test(id) ? " (AppID " + id + ")" : "")) };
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
        entries.push({ droids: [8, 24, 40, 56].map((k) => tracked(d, o + k)), number: u32(d, o + 88), machine: /^[\x21-\x7e]{1,15}$/.test(machine) ? machine : "", t: sane(t) ? t : 0,
          pinned: u32(d, o + 108) !== 0xffffffff, count: version === 1 ? 0 : u32(d, o + 116), path: tidy(utf16.decode(d.subarray(o + head, end))) });
        if (version === 1) { o = end; continue; }
        if (end + 4 > d.length) break;
        o = end + 4 + u32(d, end);
      }
      return { version, declared, entries };
    }

    // The list of entries, or null, the shortcuts by their entry's number, and what to say of what could not be read.
    function jumpList(b) {
      const file = compound(b), notes = [];
      // Each numbered stream is a whole shortcut, named with its entry's number in hexadecimal.
      const links = new Map();
      let list = null;
      for (const s of file.streams) {
        if (s.name.toLowerCase() === "destlist") { const d = file.read(s); if (d && d.length >= 32) list = destList(d); continue; }
        if (!/^[0-9a-f]{1,8}$/i.test(s.name) || links.size >= 50000) continue;
        const data = file.read(s), L = data && link(data, 0, data.length);
        if (L) links.set(parseInt(s.name, 16), L);
      }
      if (!links.size && !(list && list.entries.length)) notes.push("This jump list is empty.");
      else if (!list) notes.push("The list of entries (the DestList stream) could not be read, so there are no times: what is listed comes from the shortcuts inside.");
      else {
        if (![1, 3, 4, 6].includes(list.version)) notes.push(`This jump list says it is version ${list.version}, which this reader has not seen: it was read as version 6.`);
        if (list.entries.length < list.declared) notes.push(`${count(list.entries.length)} of its ${count(list.declared)} entries could be read.`);
      }
      return { list, links, notes };
    }
    function readJumpList(b, where) {
      const { list, links, notes } = jumpList(b), program = programOf(where.name), from = where.name;
      const out = { what: "Jump list of " + program.name, records: 0, notes }, events = [], rows = [];
      if (list) {
        for (const e of list.entries) {
          const L = links.get(e.number), path = hide(e.path || (L ? L.target : ""));
          links.delete(e.number);
          if (!path) continue;
          const lead = program.lead + (e.count ? (e.count === 1 ? ", used once" : `, used ${count(e.count)} times`) : "") + (e.pinned ? ", pinned" : "");
          const line = (short) => (L ? about(L, lead, e.machine, short) : cut(lead.charAt(0).toUpperCase() + lead.slice(1) + (e.machine ? "; on the machine " + e.machine : ""), short ? 119 : 400));
          const page = /^https?:/i.test(path); // an address has no path
          if (e.t) events.push({ t: e.t, kind: "opened", what: page ? "Web page opened" : "Opened", who: where.user, path: page ? "" : path, detail: page ? cut(path + "; " + line(false), 399) : line(false), from: `${from}, DestList entry ${e.number.toString(16)}` });
          else rows.push({ text: path, note: line(true) });
        }
        out.records = list.entries.length;
      }
      // A shortcut with no entry: the list of entries was not read, or the entry is gone and its shortcut was left.
      for (const [number, L] of links) {
        if (!L.target || rows.length >= 200) continue;
        rows.push({ text: hide(L.target), note: about(L, program.lead + (list ? ", with no entry of its own" : ""), "", true) });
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
    function customList(b, where) {
      const program = programOf(where.name), starts = [];
      for (let o = 0; o + 76 <= b.length && starts.length < 5000; o++) if (b[o] === 0x4c && isLink(b, o)) { starts.push(o); o += 75; }
      const found = starts.length, links = starts.map((o, i) => link(b, o, i + 1 < found ? starts[i + 1] : b.length)).filter((L) => L && L.target);
      const named = /\.customdestinations-ms$/i.test(where.name), ends = b.length >= 4 && u32(b, b.length - 4) === 0xbabffbab;
      if (!found && !(named && (ends || u32(b, 0) === 2))) return null;
      // A program that is not in the table is named by what its items start, when they all start the same.
      const files = [...new Set(links.map((L) => L.target.split("\\").pop().toLowerCase()))], one = !program.known && files.length === 1 && /^[^"]{1,60}\.exe$/.test(files[0]) ? files[0] : "";
      return { found, links, whose: one ? "a program whose items start " + one : program.name, what: one ? "Jump list of a program whose items start " + one : "Jump list " + program.name + " made for itself", notes: found ? [] : ["There are no shortcuts in it."] };
    }
    function readCustomList(b, where) {
      const C = customList(b, where);
      if (!C) return null;
      const out = { what: C.what, records: C.found, notes: C.notes }, rows = C.links.slice(0, 200).map((L) => {
        const title = tidy(L.name);
        return { text: runOf(L).command || hide(L.target), note: cut(/^@/.test(title) ? "" : hide(title), 119) }; // a name starting with @ is a pointer into a program's own words
      });
      if (C.found > rows.length) out.notes.push(`${count(C.found - rows.length)} of its ${count(C.found)} shortcuts are not listed: they name no target, or the list is full.`);
      if (rows.length) out.lists = [{ title: "Jump list items a program set", who: where.user, from: where.name + " (" + C.whose + ")", t: sane(where.modified) ? where.modified : 0, rows }];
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

    // A few plain words for one trigger: what sets the task off.
    function triggerOf(t) {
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
      return words;
    }
    function whenOf(triggers) {
      const out = triggers ? triggers.kids.map(triggerOf) : [];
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

    // What a task's file says, or null when it is not one.
    function task(b, where) {
      if (b.length < 20 || b.length > 4 * 1024 ** 2) return null;
      // Only a file that starts with < (after its byte order mark) and names a Task near the top is decoded whole.
      const start = decoded(b.subarray(0, Math.min(b.length, 4096)));
      if (!/^\s*</.test(start) || !/<(?:[\w.-]+:)?Task[\s>]/.test(start)) return null;
      const text = decoded(b), top = kid(xml(text), "Task");
      const inTasks = /(?:^|\\)Windows\\(?:System32|SysWOW64)\\Tasks(?:\\|$)/i.exec(where.folder);
      if (!top || !(/\/mit\/task/i.test(top.attrs.xmlns || "") || inTasks || kid(top, "Actions"))) return null;

      const info = kid(top, "RegistrationInfo"), settings = kid(top, "Settings"), actions = kid(top, "Actions");
      const below = inTasks ? where.folder.slice(inTasks.index + inTasks[0].length) : "";
      const writer = said(info, "Author"), author = /^\$\(@/.test(writer) ? "" : writer;
      const principal = kid(top, "Principals") ? kid(top, "Principals").kids.find((k) => k.name === "Principal") : undefined;
      const user = said(principal, "UserId"), group = said(principal, "GroupId"), highest = said(principal, "RunLevel") === "HighestAvailable";
      const account = user ? ACCOUNTS[user.toUpperCase().replace(/^NT AUTHORITY\\/, "")] || user : "";
      const runs = (actions ? actions.kids : []).filter((k) => k.name === "Exec" && said(k, "Command")).slice(0, 50);
      return { top, text, principal, actions, runs, highest, account, writer, author,
        name: inTasks ? "\\" + (below ? below + "\\" : "") + where.name : said(info, "URI") || where.name,
        handler: runs.length ? undefined : kid(actions, "ComHandler"), // a part of Windows started by its class id, and no program
        date: taskDate(said(info, "Date")), when: whenOf(kid(top, "Triggers")),
        runsAs: (account || (group ? GROUPS[group.toUpperCase()] || "anyone in the group " + group : "the account that made it")) + (highest ? ", with the highest rights it has" : ""),
        hidden: said(settings, "Hidden").toLowerCase() === "true", off: said(settings, "Enabled").toLowerCase() === "false" };
    }

    function readTask(b, where) {
      const K = task(b, where);
      if (!K) return null;
      const { name, author, date, runsAs, when, hidden, off } = K, who = /\\|^\S+$/.test(author) ? author : ""; // "FS01\\j.example" is an account, "Microsoft Corporation" is not
      const from = (where.folder ? where.folder + "\\" : "") + where.name, windows = /^\\Microsoft\\Windows\\/i.test(name);
      const out = { what: "Scheduled task", records: 1, notes: [] };
      const line = cut([`Task ${name}`, "runs as " + runsAs, when.split("; ").map((w) => w.charAt(0).toLowerCase() + w.slice(1)).join("; "), hidden && "hidden", off && "turned off"].filter(Boolean).join("; "), 400);

      const events = [], programs = [];
      out.task = { name, program: "", command: "", handler: !!K.handler, off, hidden, runsAs, when, author };
      for (const run of K.runs) {
        const program = hide(said(run, "Command")), told = safe(said(run, "Command"), said(run, "Arguments")), command = cut(told.command, 2000);
        if (!programs.length) { out.task.program = program; out.task.command = command; }
        const made = { t: date.t, kind: "task", what: "Scheduled task made", who, path: program, command, detail: line, from: from + ", RegistrationInfo, Date" };
        if (told.decoded) made.decoded = cut(told.decoded, 1999);
        if (date.t) events.push(made);
        const facts = [{ label: "Task", value: name }, { label: "Runs as", value: runsAs }, { label: "When", value: when }];
        if (told.args) facts.push({ label: "Arguments", value: cut(told.args, 1000) });
        if (said(run, "WorkingDirectory")) facts.push({ label: "Starts in", value: said(run, "WorkingDirectory") });
        if (author) facts.push({ label: "Author", value: author });
        if (hidden) facts.push({ label: "Hidden", value: "Yes" });
        if (off) facts.push({ label: "Turned off", value: "Yes" });
        programs.push({ path: program, by: "task", who: K.account, first: date.t, last: 0, count: 0, facts, from: from + ", Actions, Exec" });
      }
      if (date.t && K.handler) events.push({ t: date.t, kind: "task", what: "Scheduled task made", who, path: "", detail: line + "; starts a part of Windows, not a program", from: from + ", RegistrationInfo, Date" });
      // A PC has two hundred tasks of Windows' own, so what is true of nearly all of them is only said by look().
      if (!programs.length && !K.handler && !windows) out.notes.push("This task has no program to run.");
      if (date.t && !date.zone) out.notes.push("A task's date is written in the machine's own time zone and does not say which: it is shown as written, so it can be hours away from the true time.");
      if (!date.t && !windows) out.notes.push("This task does not say when it was made: the file's own times in the file list are the next place to look.");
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

    const NO_TIMES = "This file keeps no times: it has the order the commands were typed in, not when.";
    // Its lines, blank ones too, and whether it was cut; null when it is not text.
    function history(b) {
      // The newest commands are at the end, so a file too long to be real is read from its last 16 MB.
      const most = 16 * 1024 ** 2, tail = b.length > most ? b.subarray(b.length - most) : b;
      if (tail.length >= 2 && !(tail[0] === 0xff && tail[1] === 0xfe)) for (let i = 0, n = Math.min(tail.length, 4096); i < n; i++) if (!tail[i]) return null;
      const lines = decoded(tail).split(/\r?\n/);
      if (b.length > most) lines.shift();
      return { lines, cut: b.length > most };
    }
    function readHistory(b, where) {
      const H = history(b);
      if (!H) return null;
      const lines = H.lines.filter((line) => line.trim());
      const from = source(where), t = sane(where.modified) ? where.modified : 0, row = (line) => ({ text: cut(plainly(line).text, 499), note: worth(line) });
      const out = { what: "PowerShell command history", records: lines.length, notes: [NO_TIMES] };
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

    // ---- opening one file
    // Rows held whole, and what a person may do with them: search, filter, sort and page. `rows` are
    // { cells, more, find }, find being the text to search in when the cells and `more` are not all of it.
    // `sort` is the column they are in order of to begin with ("" for the order they were read in).
    function table({ title, unit, columns, rows, sort, desc, facets, notes, branches }) {
      const find = (r) => (r.low === undefined ? (r.low = [...r.cells.filter((c, i) => columns[i].type !== "time"), ...(r.more || []).map((m) => m.value)].join("\n").toLowerCase()) : r.low);
      const short = (c) => (typeof c === "string" ? cut(c, 299) : c);
      return (ask) => {
        const a = ask || {}, q = String(a.q || "").trim().toLowerCase(), offset = Math.max(0, Math.floor(+a.offset) || 0), limit = a.limit >= 0 ? Math.min(1000, Math.floor(+a.limit)) : 200;
        const chosen = (facets || []).map((f) => { const list = a.filters && a.filters[f.id]; return Array.isArray(list) && list.length ? new Set(list.map(String)) : null; });
        const hits = q ? rows.filter((r) => find(r).includes(q)) : rows, passes = (r, but) => chosen.every((set, i) => i === but || !set || set.has(facets[i].of(r)));
        let list = chosen.some(Boolean) ? hits.filter((r) => passes(r, -1)) : hits.slice();
        const asked = columns.find((c) => c.id === a.sort && c.sort !== false), by = asked ? asked.id : sort || "", down = asked ? a.desc !== false : desc !== false;
        if (by) {
          const k = columns.findIndex((c) => c.id === by), key = (r) => (typeof r.cells[k] === "string" ? r.cells[k].toLowerCase() : r.cells[k] || 0);
          list = list.map((r, i) => ({ r, i, k: key(r) })).sort((x, y) => (x.k === y.k ? x.i - y.i : (x.k < y.k ? -1 : 1) * (down ? -1 : 1))).map((x) => x.r);
        }
        // A choice's number counts what the other choices leave, so it says what ticking it would show.
        const filters = (facets || []).map((f, i) => {
          const n = new Map([...(f.values || []), ...(chosen[i] || [])].map((v) => [v, 0]));
          for (const r of hits) if (passes(r, i)) { const v = f.of(r); n.set(v, (n.get(v) || 0) + 1); }
          const options = [...n].map(([value, count]) => ({ value, label: (f.names && f.names[value]) || value || "Not given", n: count }));
          return { id: f.id, label: f.label, options: f.values ? options : options.sort((x, y) => y.n - x.n || (x.value < y.value ? -1 : 1)).slice(0, 60) };
        }).filter((f) => rows.length && f.options.length > 1);
        return { title, at: "", unit, sort: by, desc: down, columns, rows: list.slice(offset, offset + limit).map((r) => ({ cells: r.cells.map(short), more: r.more || [] })), total: list.length, filters, notes: notes || [], ...(branches ? { branches } : {}) };
      };
    }
    // One thing and what is known about it, as a list of fields. A field is [label, value, what it means, type].
    const FIELDS = [{ id: "field", label: "Field", type: "text", sort: false }, { id: "value", label: "Value", type: "text", sort: false }];
    const fields = (title, list, notes, branches) => table({ title, unit: "fields", columns: FIELDS, notes, branches, rows: list.filter((f) => f && f[1]).map(([label, value, means, type]) => {
      const more = String(value).length > 299 ? [{ label: "In full", value: cut(String(value), 200000), ...(type ? { type } : {}) }] : [];
      return { cells: [label, String(value)], more: means ? [...more, { label: "What it is", value: means }] : more };
    }) });
    const when = (t) => (t ? stamp(t) + " UTC" : "");

    // A shortcut also holds the numbers Windows gives a file so that it can be found again after it is moved. They
    // are GUIDs of the first kind, which have the time they were made and the address of the network card in them.
    const MAKERS = { "00:50:56": "VMware", "00:0C:29": "VMware", "00:05:69": "VMware", "00:15:5D": "Hyper-V", "08:00:27": "VirtualBox", "52:54:00": "QEMU or KVM" };
    const hex = (n, w) => n.toString(16).padStart(w, "0");
    function tracked(b, o) {
      let any = 0;
      for (let i = 0; i < 16; i++) any |= b[o + i];
      if (!any) return null;
      const id = [hex(u32(b, o), 8), hex(u16(b, o + 4), 4), hex(u16(b, o + 6), 4), hex(b[o + 8], 2) + hex(b[o + 9], 2), [...b.subarray(o + 10, o + 16)].map((x) => hex(x, 2)).join("")].join("-");
      const out = { id: "{" + id + "}", t: 0, mac: "", card: "" };
      if (u16(b, o + 6) >> 12 === 1 && b[o + 8] >> 6 === 2) {
        const t = Math.floor(((u16(b, o + 6) & 0xfff) * 281474976710656 + u16(b, o + 4) * 4294967296 + u32(b, o)) / 1e7) - 12219292800;
        out.t = sane(t) ? t : 0;
        if (!(b[o + 10] & 1)) { // an address with this bit set was made up, because there was no card to ask
          out.mac = [...b.subarray(o + 10, o + 16)].map((x) => hex(x, 2).toUpperCase()).join(":");
          out.card = MAKERS[out.mac.slice(0, 8)] || "";
        }
      }
      return out;
    }
    // The fields those numbers give: volume and file now, then volume and file as they were when first given one.
    function trackedFields(D) {
      if (!D) return [];
      const [volume, file, volumeFirst, fileFirst] = D, one = file && file.mac ? file : fileFirst && fileFirst.mac ? fileFirst : null, moved = volume && volumeFirst && volume.id !== volumeFirst.id;
      return [
        one && ["Network card address (MAC)", one.mac + (one.card ? " (" + one.card + ", a virtual machine)" : ""), "The address of a network card in the machine that gave the target its number. It can tie the file to one machine, whatever that machine was called."],
        file && file.t && ["Target given its number", when(file.t), "Windows numbers a file the first time a shortcut to it is made or it is opened from File Explorer. The time inside the number is close to when that machine last started, not when the file was opened."],
        moved && ["Moved from another drive", "Yes", "The drive the target was on when it was given its number is not the one it was on when this shortcut was written, so the file was moved between drives."],
        file && ["Target's number", file.id, "The number Windows follows the file by. The same number in two places is the same file."],
        volume && ["Drive's number", volume.id, "The number of the drive the target was on."],
        moved && ["First drive's number", volumeFirst.id], fileFirst && file && fileFirst.id !== file.id && ["Target's first number", fileFirst.id],
      ];
    }

    const SHOWN = { 1: "in a normal window", 3: "filling the screen", 7: "as a button on the taskbar" };
    const MARKS = [[1, "read-only"], [2, "hidden"], [4, "system"], [0x10, "a folder"], [0x20, "to be backed up"], [0x100, "temporary"], [0x400, "a link to another place"], [0x800, "compressed"], [0x1000, "kept online only"], [0x4000, "encrypted"]];
    const KEYS = [[1, "Shift"], [2, "Ctrl"], [4, "Alt"]];
    const SORTS = { 2: "A removable drive", 3: "A fixed drive", 4: "A network drive", 5: "A CD or DVD", 6: "A RAM disk" };
    // Every field of one shortcut, in the order a person asks: what, where, when, which machine.
    function linkFields(L, target) {
      const run = safe(target || L.target, L.args), key = L.hotkey & 0xff, letter = key >= 0x30 && key <= 0x5a ? String.fromCharCode(key) : key >= 0x70 && key <= 0x87 ? "F" + (key - 0x6f) : "";
      return [
        ["Target", hide(L.target), "What the shortcut opens.", "path"],
        L.args && ["Arguments", run.args, /\s{20,}/.test(L.args) ? "What the target is told to do. These are padded with blank space, which hides them in the shortcut's own window." : "What the target is told to do.", "code"],
        run.decoded && ["Decoded", run.decoded, "What the encoded command in the arguments says.", "code"],
        ["Working folder", tidy(L.start), "The folder the target starts in.", "path"],
        ["Icon", L.icon && tidy(L.icon) + (L.iconIndex ? ", number " + L.iconIndex : ""), "Where the picture comes from. A program with a document's picture is trying to look like one.", "path"],
        ["Description", hide(tidy(L.name))],
        ["Target made", when(L.made), "The target's own times, copied when the shortcut was written. They show what the file was like then, even if it has gone."],
        ["Target last changed", when(L.changed), "Copied when the shortcut was written."], ["Target last opened", when(L.opened), "Copied when the shortcut was written. Windows does not always keep this one up to date."],
        !L.folder && (L.size || L.changed) && ["Target size", count(L.size) + " bytes"],
        L.volume && ["Drive type", SORTS[L.drive] || "Not known", "The kind of drive the target was on."], ["Drive label", tidy(L.label), "The name someone gave the drive."],
        L.volume && L.serial && ["Drive serial number", serial(L.serial), "Made when the drive was formatted. It ties the file to one drive: look for the same number in the registry's list of USB drives."],
        ["Network share", tidy(L.share), "The shared folder the target was in.", "path"], ["Mapped as", tidy(L.device), "The drive letter the share had."],
        ["Machine", L.machine, "The computer the target was on when the shortcut was written, by its network name."],
        ...trackedFields(L.droids),
        L.entry && ["Target's record in the file table", count(L.entry) + (L.sequence ? ", use " + L.sequence : ""), "The number of the target's record in the drive's $MFT. If a different file has it now, the target was deleted."],
        L.local && L.local !== L.target && ["Path on this machine", tidy(L.local), "", "path"], L.env && L.env !== L.target && ["Path as typed", tidy(L.env), "", "path"], L.relative && ["Path from the shortcut", tidy(L.relative), "", "path"],
        ["Target marked as", L.marks && MARKS.filter(([bit]) => L.marks & bit).map(([, words]) => words).join(", ")],
        SHOWN[L.show] && L.show !== 1 && ["Opens", SHOWN[L.show], "A window opened as a button on the taskbar is easy to miss."],
        L.admin && ["Runs as administrator", "Yes"], letter && ["Keys that open it", [...KEYS.filter(([bit]) => (L.hotkey >> 8) & bit).map(([, k]) => k), letter].join(" + ")],
      ].filter((f) => f && f[1]);
    }
    const asMore = (list) => list.map(([label, value, , type]) => ({ label, value: cut(String(value), 200000), ...(type ? { type } : {}) }));

    function lookShortcut(b, where) {
      const L = link(b, 0, b.length);
      if (!L) return null;
      const notes = [];
      if (!L.whole) notes.push("The shortcut is cut short, so some of it could not be read.");
      if (!L.target) notes.push("The shortcut does not name what it opens as a path or an address.");
      const recent = /(?:^|\\)Recent(?:\\|$)/i.test(where.folder);
      return fields("Shortcut" + (L.target ? " to " + cut(ADDRESS.test(L.target) ? hide(L.target) : L.target.replace(/\\$/, "").split("\\").pop(), 80) : ""), [...linkFields(L),
        [recent ? "First opened" : "Shortcut made", when(sane(where.created) ? where.created : 0), recent ? "The shortcut's own time, from the file list. Windows made it the first time the target was opened." : "The shortcut's own time, from the file list."],
        [recent ? "Last opened" : "Shortcut last changed", when(sane(where.modified) ? where.modified : 0), recent ? "The shortcut's own time, from the file list. Windows writes it again each time the target is opened." : "The shortcut's own time, from the file list."]], notes);
    }

    function lookJumpList(b, where) {
      const program = programOf(where.name), rows = [];
      let J;
      try { J = jumpList(b); } catch (e) { return () => ({ title: "Jump list of " + program.name, columns: [], rows: [], total: 0, filters: [], notes: [e.message] }); }
      const row = (e, L) => {
        const path = hide(e.path || (L ? L.target : "")), own = L ? linkFields(L, L.target).filter(([label, value]) => !((label === "Target" || label === "Path on this machine") && value === path) && label !== "Machine" && label !== "Drive serial number") : trackedFields(e.droids).filter((f) => f && f[1]);
        rows.push({ cells: [e.t, path, e.count || "", e.pinned ? "Yes" : "", L && L.volume && L.serial ? serial(L.serial) : "", e.machine || (L ? L.machine : "")],
          more: [...asMore(own), { label: "Entry", value: e.number.toString(16) }, ...(e.lost ? [{ label: "In the list", value: "No: only the shortcut was left" }] : L ? [] : [{ label: "Shortcut", value: "There is none kept beside this entry" }])], drive: (L && SORTS[L.drive]) || (L && L.share ? "A network share" : "Not known") });
      };
      for (const e of J.list ? J.list.entries : []) { row(e, J.links.get(e.number)); J.links.delete(e.number); }
      for (const [number, L] of J.links) row({ number, t: 0, count: 0, pinned: false, machine: "", path: "", lost: !!J.list }, L);
      return table({ title: "Jump list of " + program.name, unit: "entries", rows, sort: "t", notes: [...J.notes, ...(program.id && !program.known ? [`Trawl does not know the program with the AppID ${program.id}. The files it opened are the best clue to what it is.`] : [])],
        columns: [{ id: "t", label: "When", type: "time" }, { id: "path", label: "Path", type: "path" }, { id: "count", label: "Times opened", type: "number" }, { id: "pinned", label: "Pinned", type: "text" }, { id: "serial", label: "Drive serial", type: "text" }, { id: "machine", label: "Machine", type: "text" }],
        facets: [{ id: "drive", label: "Kind of drive", of: (r) => r.drive }, { id: "machine", label: "Machine", of: (r) => r.cells[5] }, { id: "pinned", label: "Pinned", of: (r) => r.cells[3], values: ["Yes", ""], names: { "": "Not pinned" } }] });
    }

    function lookCustomList(b, where) {
      const C = customList(b, where);
      if (!C) return null;
      const rows = C.links.map((L, i) => { const run = safe(L.target, L.args), title = tidy(L.name); return { cells: [i + 1, /^@/.test(title) ? "" : hide(title), hide(L.target), cut(run.args, 299)], more: asMore(linkFields(L).filter(([label]) => label !== "Target" && (label !== "Arguments" || run.args.length > 299))) }; });
      return table({ title: C.what, unit: "items", rows, notes: C.notes, columns: [{ id: "n", label: "Order", type: "number" }, { id: "name", label: "Name", type: "text" }, { id: "path", label: "Opens", type: "path" }, { id: "args", label: "Arguments", type: "code" }] });
    }

    const TURNS = { true: "Yes", false: "No" };
    const LOGONS = { interactivetoken: "Only while that account is signed in", password: "Whether that account is signed in or not, with a stored password (Windows keeps the password elsewhere, not in this file)", s4u: "Whether that account is signed in or not, with no password stored", interactivetokenorpassword: "Signed in or not, with a stored password if need be", group: "Whoever of the group is signed in", serviceaccount: "As a service account" };
    // A task: a list of what it does, and one step in, the file itself.
    function lookTask(b, where) {
      const K = task(b, where);
      if (!K) return null;
      const clean = (s) => hide(tidy(s)), info = kid(K.top, "RegistrationInfo"), settings = kid(K.top, "Settings"), list = [["Task", K.name, "Its folder and name in Task Scheduler."]];
      (K.actions ? K.actions.kids : []).slice(0, 50).forEach((x, i) => {
        const n = K.actions.kids.length > 1 ? " " + (i + 1) : "";
        if (x.name === "Exec") { const run = safe(said(x, "Command"), said(x, "Arguments")); list.push(["Runs" + n, hide(said(x, "Command")), "The program the task starts.", "path"], ["Arguments" + n, run.args, "What the program is told to do.", "code"], ["Decoded" + n, run.decoded, "What the encoded command in the arguments says.", "code"], ["Starts in" + n, said(x, "WorkingDirectory"), "", "path"]); }
        else if (x.name === "ComHandler") list.push(["Starts a part of Windows" + n, said(x, "ClassId") || "not given", "A class id, not a program. HKLM\\SOFTWARE\\Classes\\CLSID in the registry has the file behind it. Most of Windows' own tasks work this way."], ["Told" + n, clean(said(x, "Data"))]);
        else if (x.name === "SendEmail") list.push(["Sends an email" + n, [said(x, "To") && "to " + said(x, "To"), said(x, "Subject") && "about " + said(x, "Subject")].filter(Boolean).join(", ") || "Yes"]);
        else if (x.name === "ShowMessage") list.push(["Shows a message" + n, clean([said(x, "Title"), said(x, "Body")].filter(Boolean).join(": ")) || "Yes"]);
      });
      if (!K.actions || !K.actions.kids.length) list.push(["Runs", "Nothing", "The task has no action."]);
      const triggers = kid(K.top, "Triggers"), each = triggers ? triggers.kids.slice(0, 50) : [];
      each.forEach((t, i) => list.push(["Trigger" + (each.length > 1 ? " " + (i + 1) : ""), triggerOf(t) + ["StartBoundary", "EndBoundary"].filter((k) => said(t, k)).map((k) => (k === "StartBoundary" ? "; from " : "; until ") + said(t, k).replace("T", " ")).join(""), t.name === "EventTrigger" ? clean(said(t, "Subscription")) : "What sets the task off. Times are the machine's own unless they end in Z."]));
      if (!each.length) list.push(["Trigger", "Only when something starts it"]);
      list.push(["Runs as", K.runsAs, "The account whose rights the task has."], ["Run level", K.highest ? "The highest rights the account has (administrator, for one that is)" : "Ordinary rights"], ["Signed in", LOGONS[said(K.principal, "LogonType").toLowerCase()] || said(K.principal, "LogonType")],
        ["Author", K.writer, "Whatever the program that made the task wrote here. It is not checked."], ["Made", said(info, "Date").replace("T", " "), "The machine's own time unless it ends in Z."], ["Description", clean(said(info, "Description"))], ["Source", clean(said(info, "Source"))],
        ["Turned on", K.off ? "No" : "Yes"], ["Hidden", TURNS[K.hidden], "A hidden task is not in Task Scheduler's list unless hidden tasks are shown."], ["Runs on battery", TURNS[said(settings, "DisallowStartIfOnBatteries").toLowerCase() === "false"]], ["Stopped after", lasting(said(settings, "ExecutionTimeLimit"))],
        ["File last changed", when(sane(where.modified) ? where.modified : 0), "The file's own time, from the file list."]);
      const notes = [];
      if (K.handler) notes.push(`This task starts a part of Windows by its class id (${said(K.handler, "ClassId") || "not given"}), not a program.`);
      if (!K.date.t) notes.push("This task does not say when it was made: the file's own times in the file list are the next place to look.");
      const title = "Scheduled task " + K.name, top = fields(title, list, notes, [{ at: "xml", name: "The task's own file", note: "The XML Windows keeps, with any password hidden" }]);
      let text = null;
      return (ask) => {
        if (!ask || ask.at !== "xml") return top(ask);
        if (text === null) text = readable(K.text);
        return { title, at: "xml", crumbs: [{ at: "", name: where.name || K.name }, { at: "xml", name: "The task's own file" }], text, notes: [] };
      };
    }
    // XML as it is, or a line for each element when it was written with none.
    function readable(s) {
      let t = s.replace(/\r\n?/g, "\n").trim();
      if ((t.match(/\n/g) || []).length < 5) {
        let deep = 0;
        t = t.replace(/>\s*</g, ">\n<").split("\n").slice(0, 50000).map((l) => { if (/^<\//.test(l)) deep = Math.max(0, deep - 1); const out = "  ".repeat(Math.min(deep, 32)) + l; if (/^<[^!?\/]/.test(l) && !/\/>$|<\/[^<]*$/.test(l)) deep++; return out; }).join("\n");
      }
      return cut(plainly(t).text, 1000000);
    }

    function lookHistory(b) {
      const H = history(b);
      if (!H) return null;
      const rows = [];
      H.lines.forEach((line, i) => {
        if (!line.trim()) return;
        const said = plainly(line), why = worth(line), more = [];
        if (said.text.length > 299) more.push({ label: "In full", value: cut(said.text, 200000), type: "code" });
        if (said.decoded) more.push({ label: "Decoded", value: cut(said.decoded, 200000), type: "code" });
        rows.push({ cells: [i + 1, said.text, why], more, marked: why ? "yes" : "no" });
      });
      return table({ title: "PowerShell command history", unit: "commands", rows, sort: "n", notes: rows.length ? [NO_TIMES, ...(H.cut ? ["The file is too long to be real, so only its last 16 MB were read. Lines are numbered from there."] : [])] : ["The history is empty."],
        columns: [{ id: "n", label: "Line", type: "number" }, { id: "command", label: "Command", type: "code" }, { id: "why", label: "Why it is marked", type: "text" }],
        facets: [{ id: "marked", label: "Marked", of: (r) => r.marked, values: ["yes", "no"], names: { yes: "Marked", no: "Not marked" } }] });
    }

    // ---- which kind it is
    // Which of the four a file is, by its bytes and its name, and what reads it: `ways` has a function for each.
    function sorted(b, given, ways) {
      const g = given || {}, time = (x) => (typeof x === "number" && x > 0 ? x : 0);
      const where = { name: String(g.name || ""), folder: String(g.folder || ""), user: String(g.user || ""), created: time(g.created), modified: time(g.modified) };
      const name = where.name.toLowerCase();
      if (!b || b.length < 4) return null;
      if (isLink(b, 0)) return ways.shortcut(b, where);
      if (b.length >= 512 && u32(b, 0) === 0xe011cfd0 && u32(b, 4) === 0xe11ab1a1) return name.endsWith(".automaticdestinations-ms") || hasDestList(b) ? ways.jumpList(b, where) : null;
      if (name.endsWith(".customdestinations-ms") || (b.length >= 100 && u32(b, b.length - 4) === 0xbabffbab)) return ways.customList(b, where);
      if (name === "consolehost_history.txt" || (name.endsWith("_history.txt") && /(?:^|\\)PSReadLine$/i.test(where.folder))) return ways.history(b, where);
      return ways.task(b, where);
    }
    function read(bytes, given) {
      const out = sorted(bytes, given, { shortcut: readShortcut, jumpList: readJumpList, customList: readCustomList, history: readHistory, task: readTask });
      if (out && out.notes && !out.notes.length) delete out.notes;
      return out;
    }
    function look(bytes, given) {
      const view = sorted(bytes, given, { shortcut: lookShortcut, jumpList: lookJumpList, customList: lookCustomList, history: lookHistory, task: lookTask });
      return view ? { view } : null;
    }
    // A compound file with another name is a jump list only when it has the stream every jump list has.
    function hasDestList(b) {
      try { return compound(b).streams.some((s) => s.name.toLowerCase() === "destlist"); } catch (e) { return false; }
    }
    return { read, look };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).links = reader;
})(typeof window !== "undefined" ? window : globalThis);
